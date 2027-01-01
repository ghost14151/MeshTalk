import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'package:cryptography/cryptography.dart';
import 'package:http/http.dart' as http;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() => runApp(const MeshTalkApp());

class MeshTalkApp extends StatelessWidget {
  const MeshTalkApp({super.key});

  @override
  Widget build(BuildContext context) {
    const cyan = Color(0xFF36D6FF);
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'MeshTalk',
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: const Color(0xFF080B14),
        colorScheme: ColorScheme.fromSeed(seedColor: cyan, brightness: Brightness.dark),
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  static const _nearby = MethodChannel('meshtalk/nearby');
  static const _incoming = EventChannel('meshtalk/messages');
  final _text = TextEditingController();
  final _adminSecret = TextEditingController();
  final _recipientId = TextEditingController();
  String? _relayStatus;
  String? _fingerprint;
  String? _deviceIdLabel;
  Timer? _relayTimer;
  bool _relayBusy = false;
  static const _storage = FlutterSecureStorage();
  static const _relayUrl = 'https://tiny-limit-c8c8.ghost14151611.workers.dev';
  bool _registering = false;
  bool _registered = false;
  String? _registrationMessage;
  String? _keyMessage;
  final List<String> _messages = [];
  StreamSubscription<dynamic>? _subscription;
  bool _scanning = false;
  bool _sending = false;
  List<String> _devices = [];
  String? _scanMessage;
  String? _sendMessage;

  @override
  void initState() {
    super.initState();
    _loadRegistration();
    _relayTimer = Timer.periodic(const Duration(seconds: 12), (_) => _pollRelayInbox());
    _subscription = _incoming.receiveBroadcastStream().listen((event) async {
      if (!mounted || event is! String) return;
      if (event.startsWith('MT1:')) {
        try {
          await _handleIncomingBleEnvelope(event.substring(4));
        } catch (e) {
          if (mounted) setState(() => _sendMessage = 'Encrypted Bluetooth packet could not be processed: $e');
        }
      } else {
        if (mounted) setState(() => _sendMessage = 'Ignored an unencrypted Bluetooth test message.');
      }
    }, onError: (_) {
      if (mounted) setState(() => _sendMessage = 'Message listener unavailable.');
    });
  }

  Future<void> _loadRegistration() async {
    final token = await _storage.read(key: 'meshtalk_token');
    final deviceId = await _storage.read(key: 'meshtalk_device_id');
    if (mounted) setState(() => _registered = token != null && token.isNotEmpty);
    if (token != null && deviceId != null) {
      await _ensureAndPublishPublicKey(token, deviceId);
    }
  }

  Future<void> _ensureAndPublishPublicKey(String token, String deviceId) async {
    try {
      const keyStorageName = 'meshtalk_x25519_private';
      final algorithm = X25519();
      final saved = await _storage.read(key: keyStorageName);
      final pair = saved == null
          ? await algorithm.newKeyPair()
          : await algorithm.newKeyPairFromSeed(base64Decode(saved));
      final privateBytes = await pair.extractPrivateKeyBytes();
      if (saved == null) {
        await _storage.write(key: keyStorageName, value: base64Encode(privateBytes));
      }
      final publicKey = await pair.extractPublicKey();
      final response = await http.post(
        Uri.parse('$_relayUrl/key'),
        headers: {
          'content-type': 'application/json',
          'Authorization': 'Bearer $token',
          'X-Device-Id': deviceId,
        },
        body: jsonEncode({'publicKey': base64Encode(publicKey.bytes)}),
      ).timeout(const Duration(seconds: 20));
      if (response.statusCode != 200) {
        throw Exception('Public key upload failed (' + response.statusCode.toString() + ').');
      }
      if (mounted) setState(() => _keyMessage = 'This phone public key is saved on the relay.');
    } catch (e) {
      if (mounted) setState(() => _keyMessage = 'Key setup failed: $e');
    }
  }

  Future<Map<String, dynamic>> _identity() async {
    final token = await _storage.read(key: 'meshtalk_token');
    final deviceId = await _storage.read(key: 'meshtalk_device_id');
    final saved = await _storage.read(key: 'meshtalk_x25519_private');
    if (token == null || deviceId == null || saved == null) {
      throw Exception('Register this phone and upload its key first.');
    }
    final pair = await X25519().newKeyPairFromSeed(base64Decode(saved));
    final publicKey = await pair.extractPublicKey();
    final digest = await Sha256().hash(publicKey.bytes);
    final fingerprint = digest.bytes.take(16).map((b) => b.toRadixString(16).padLeft(2, '0')).join().toUpperCase();
    if (mounted) setState(() { _fingerprint = fingerprint; _deviceIdLabel = deviceId; });
    return {'token': token, 'deviceId': deviceId, 'pair': pair, 'publicKey': publicKey};
  }

  Future<SecretKey> _messageKey(KeyPair pair, SimplePublicKey remoteKey) async {
    final shared = await X25519().sharedSecretKey(keyPair: pair, remotePublicKey: remoteKey);
    return Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: shared, nonce: const [], info: utf8.encode('MeshTalk E2EE v1'),
    );
  }

  Future<void> _handleIncomingBleEnvelope(String encodedEnvelope) async {
    final identity = await _identity();
    final envelope = jsonDecode(utf8.decode(base64Decode(encodedEnvelope))) as Map<String, dynamic>;
    if (envelope['v'] != 1 || envelope['recipientId'] is! String || envelope['messageId'] is! String) {
      throw Exception('Packet is missing its destination or message ID.');
    }
    final destination = envelope['recipientId'] as String;
    if (destination == identity['deviceId']) {
      final clearText = await _decryptBleEnvelope(encodedEnvelope);
      if (mounted) setState(() => _messages.add('Received encrypted over Bluetooth: $clearText'));
      return;
    }
    final token = identity['token'] as String;
    final relayId = identity['deviceId'] as String;
    final response = await http.post(
      Uri.parse('$_relayUrl/send'),
      headers: {'content-type': 'application/json', 'Authorization': 'Bearer $token', 'X-Device-Id': relayId},
      body: jsonEncode({
        'id': envelope['messageId'],
        'recipientId': destination,
        'ciphertext': base64Encode(utf8.encode(jsonEncode(envelope))),
      }),
    ).timeout(const Duration(seconds: 20));
    if (response.statusCode != 201) throw Exception('Relay upload failed (${response.statusCode}).');
    if (mounted) setState(() => _messages.add('Encrypted packet automatically forwarded to relay for $destination.'));
  }

  Future<String> _decryptBleEnvelope(String encodedEnvelope) async {
    final identity = await _identity();
    final envelope = jsonDecode(utf8.decode(base64Decode(encodedEnvelope))) as Map<String, dynamic>;
    if (envelope['v'] != 1) throw Exception('Unsupported encrypted packet version.');
    final pair = identity['pair'] as KeyPair;
    final remoteKey = SimplePublicKey(base64Decode(envelope['senderPublicKey'] as String), type: KeyPairType.x25519);
    final key = await _messageKey(pair, remoteKey);
    final secretBox = SecretBox(
      base64Decode(envelope['ciphertext'] as String),
      nonce: base64Decode(envelope['nonce'] as String),
      mac: Mac(base64Decode(envelope['mac'] as String)),
    );
    return utf8.decode(await AesGcm.with256bits().decrypt(secretBox, secretKey: key));
  }

  Future<void> _sendRelayMessage() async {
    final text = _text.text.trim();
    final recipient = _recipientId.text.trim().toLowerCase();
    if (text.isEmpty || !RegExp(r'^[a-f0-9]{32}
      return;
    }
    setState(() { _relayBusy = true; _relayStatus = 'Encrypting message…'; });
    try {
      final identity = await _identity();
      final token = identity['token'] as String;
      final deviceId = identity['deviceId'] as String;
      final pair = identity['pair'] as KeyPair;
      final ownPublic = identity['publicKey'] as SimplePublicKey;
      final headers = {'Authorization': 'Bearer $token', 'X-Device-Id': deviceId};
      final cacheName = 'meshtalk_recipient_key_$recipient';
      var cachedKey = await _storage.read(key: cacheName);
      if (cachedKey == null) {
        final keyResponse = await http.get(
          Uri.parse('$_relayUrl/key?deviceId=${Uri.encodeQueryComponent(recipient)}'),
          headers: headers,
        ).timeout(const Duration(seconds: 20));
        if (keyResponse.statusCode != 200) {
          if (keyResponse.statusCode == 404) {
            throw Exception('No public key found for recipient ID $recipient. Check that this is the exact 32-character Device ID shown on the Rajasthan phone, and that its key-saved message is visible.');
          }
          throw Exception('Recipient key request failed (${keyResponse.statusCode}).');
        }
        final keyData = jsonDecode(keyResponse.body) as Map<String, dynamic>;
        cachedKey = keyData['publicKey'] as String;
        await _storage.write(key: cacheName, value: cachedKey);
      }
      final remoteKey = SimplePublicKey(base64Decode(cachedKey), type: KeyPairType.x25519);
      final key = await _messageKey(pair, remoteKey);
      final nonce = List<int>.generate(12, (_) => Random.secure().nextInt(256));
      final box = await AesGcm.with256bits().encrypt(utf8.encode(text), secretKey: key, nonce: nonce);
      final id = List<int>.generate(16, (_) => Random.secure().nextInt(256))
          .map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      final envelope = jsonEncode({
        'v': 1,
        'messageId': id,
        'recipientId': recipient,
        'senderId': deviceId,
        'senderPublicKey': base64Encode(ownPublic.bytes),
        'nonce': base64Encode(nonce),
        'ciphertext': base64Encode(box.cipherText),
        'mac': base64Encode(box.mac.bytes),
      });
      var bleCount = 0;
      try {
        bleCount = await _nearby.invokeMethod<int>('sendMessage', {
          'message': 'MT1:${base64Encode(utf8.encode(envelope))}',
        }) ?? 0;
      } on PlatformException {
        bleCount = 0;
      }
      if (bleCount == 0) {
        final response = await http.post(Uri.parse('$_relayUrl/send'),
          headers: {...headers, 'content-type': 'application/json'},
          body: jsonEncode({
            'id': id,
            'recipientId': recipient,
            'ciphertext': base64Encode(utf8.encode(envelope)),
          }),
        ).timeout(const Duration(seconds: 20));
        if (response.statusCode != 201) throw Exception('Relay send failed (${response.statusCode}).');
      }
      if (mounted) setState(() {
        _messages.add('Encrypted message sent for $recipient');
        _text.clear();
        _relayStatus = bleCount > 0
            ? 'Sent over Bluetooth. A nearby registered relay phone will forward the encrypted packet when its internet is available.'
            : 'Internet Relay accepted. No nearby Bluetooth connection was available.';
      });
    } catch (e) {
      if (mounted) setState(() => _relayStatus = 'Relay error: $e');
    } finally {
      if (mounted) setState(() => _relayBusy = false);
    }
  }

  Future<void> _pollRelayInbox() async {
    if (_relayBusy) return;
    try {
      final identity = await _identity();
      final token = identity['token'] as String;
      final deviceId = identity['deviceId'] as String;
      final headers = {'Authorization': 'Bearer $token', 'X-Device-Id': deviceId};
      final response = await http.get(Uri.parse('$_relayUrl/inbox'), headers: headers)
          .timeout(const Duration(seconds: 15));
      if (response.statusCode != 200) return;
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final rows = (data['messages'] as List<dynamic>? ?? []);
      final acknowledged = <String>[];
      for (final item in rows) {
        if (item is! Map<String, dynamic>) continue;
        try {
          final envelopeText = utf8.decode(base64Decode(item['ciphertext'] as String));
          final envelope = jsonDecode(envelopeText) as Map<String, dynamic>;
          if (envelope['v'] != 1) continue;
          final pair = identity['pair'] as KeyPair;
          final remoteKey = SimplePublicKey(base64Decode(envelope['senderPublicKey'] as String), type: KeyPairType.x25519);
          final key = await _messageKey(pair, remoteKey);
          final secretBox = SecretBox(
            base64Decode(envelope['ciphertext'] as String),
            nonce: base64Decode(envelope['nonce'] as String),
            mac: Mac(base64Decode(envelope['mac'] as String)),
          );
          final clear = await AesGcm.with256bits().decrypt(secretBox, secretKey: key);
          if (mounted) setState(() => _messages.add('Received encrypted: ${utf8.decode(clear)}'));
          acknowledged.add(item['id'] as String);
        } catch (_) {
          if (mounted) setState(() => _relayStatus = 'A message could not be decrypted; it was not acknowledged.');
        }
      }
      if (acknowledged.isNotEmpty) {
        await http.post(Uri.parse('$_relayUrl/ack'),
          headers: {...headers, 'content-type': 'application/json'},
          body: jsonEncode({'messageIds': acknowledged}),
        ).timeout(const Duration(seconds: 15));
      }
    } catch (_) {
      // Keep queued messages for the next foreground poll.
    }
  }

  Future<void> _registerDevice() async {
    final secret = _adminSecret.text.trim();
    if (secret.length < 32 || _registering) {
      setState(() => _registrationMessage = 'Enter the enrollment secret (at least 32 characters).');
      return;
    }
    setState(() { _registering = true; _registrationMessage = null; });
    try {
      final bytes = List<int>.generate(16, (_) => Random.secure().nextInt(256));
      final deviceId = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      final response = await http.post(
        Uri.parse('$_relayUrl/register'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'adminSecret': secret, 'deviceId': deviceId}),
      ).timeout(const Duration(seconds: 20));
      final data = jsonDecode(response.body);
      if (response.statusCode != 200 || data is! Map || data['token'] is! String) {
        throw Exception(data is Map ? (data['error'] ?? 'Registration failed') : 'Registration failed');
      }
      await _storage.write(key: 'meshtalk_token', value: data['token'] as String);
      await _storage.write(key: 'meshtalk_device_id', value: deviceId);
      await _ensureAndPublishPublicKey(data['token'] as String, deviceId);
      if (mounted) setState(() { _registered = true; _registrationMessage = 'This phone is registered. Keep its token private.'; });
      _adminSecret.clear();
    } catch (e) {
      if (mounted) setState(() => _registrationMessage = 'Registration failed: $e');
    } finally {
      if (mounted) setState(() => _registering = false);
    }
  }

  @override
  void dispose() {
    _subscription?.cancel();
    _relayTimer?.cancel();
    _recipientId.dispose();
    _adminSecret.dispose();
    _text.dispose();
    super.dispose();
  }

  Future<void> _scanNearby() async {
    setState(() {
      _scanning = true;
      _devices = [];
      _scanMessage = 'Searching for MeshTalk phones for 12 seconds…';
    });
    try {
      final devices = await _nearby.invokeMethod<List<dynamic>>('scan');
      if (!mounted) return;
      setState(() {
        _devices = (devices ?? []).whereType<String>().toList();
        _scanMessage = _devices.isEmpty ? 'No MeshTalk phones found. Keep the other phone open and scan again.' : 'Nearby MeshTalk phones:';
      });
    } on PlatformException catch (e) {
      if (mounted) setState(() => _scanMessage = e.message ?? 'Could not scan nearby devices.');
    } catch (_) {
      if (mounted) setState(() => _scanMessage = 'Bluetooth scan is unavailable.');
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  Future<void> _send() async {
    final message = _text.text.trim();
    if (message.isNotEmpty) {
      setState(() => _sendMessage = 'Plain Bluetooth test is disabled here. Use Send encrypted over Internet while both phones are connected.');
      return;
    }
    if (message.isEmpty || _sending) return;
    setState(() { _sending = true; _sendMessage = null; });
    try {
      final count = await _nearby.invokeMethod<int>('sendMessage', {'message': message});
      if (!mounted) return;
      if ((count ?? 0) > 0) {
        setState(() {
          _messages.add('Sent: $message');
          _text.clear();
          _sendMessage = 'Message sent to ${count} connected phone(s).';
        });
      } else {
        setState(() => _sendMessage = 'No connected phone. Scan on both phones first.');
      }
    } on PlatformException catch (e) {
      if (mounted) setState(() => _sendMessage = e.message ?? 'Message could not be sent.');
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('MeshTalk', style: TextStyle(fontWeight: FontWeight.bold))),
      body: ListView(
        padding: const EdgeInsets.all(18),
        children: [
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(22),
              gradient: const LinearGradient(colors: [Color(0xFF123B55), Color(0xFF241B49)]),
              border: Border.all(color: const Color(0xFF36D6FF).withValues(alpha: .35)),
            ),
            child: const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Icon(Icons.hub_rounded, size: 38, color: Color(0xFF36D6FF)),
              SizedBox(height: 12),
              Text('MeshTalk', style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold)),
              SizedBox(height: 6),
              Text('Nearby Bluetooth message test', style: TextStyle(color: Colors.white70)),
            ]),
          ),
          const SizedBox(height: 16),
          Card(child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('DEVICE REGISTRATION', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              Text(_registered ? 'This phone is registered.' : 'Register this phone once to receive its private access token.'),
              if (!_registered) ...[
                const SizedBox(height: 8),
                TextField(controller: _adminSecret, obscureText: true, decoration: const InputDecoration(labelText: 'Enrollment secret', border: OutlineInputBorder())),
                const SizedBox(height: 8),
                FilledButton(onPressed: _registering ? null : _registerDevice, child: Text(_registering ? 'Registering…' : 'Register this phone')),
              ],
              if (_keyMessage != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(_keyMessage!, style: const TextStyle(color: Colors.white70))),
              if (_registrationMessage != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(_registrationMessage!, style: const TextStyle(color: Colors.white70))),
            ]),
          )),
          Card(child: ListTile(
            leading: const Icon(Icons.bluetooth_searching, color: Color(0xFF36D6FF)),
            title: const Text('Nearby devices'),
            subtitle: Text(_scanning ? 'Scanning…' : 'Scan on both phones'),
            trailing: _scanning ? const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2)) : TextButton(onPressed: _scanNearby, child: const Text('Scan')),
          )),
          if (_scanMessage != null) Card(child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(_scanMessage!, style: const TextStyle(color: Colors.white70)),
              for (final device in _devices) ListTile(
                dense: true,
                leading: const Icon(Icons.phone_android, color: Color(0xFF36D6FF)),
                title: Text(device),
              ),
            ]),
          )),
          const SizedBox(height: 8),
          Card(child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('ENCRYPTED INTERNET RELAY (BETA)', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              const Text('Enter the other registered phone Device ID. Messages are encrypted on this phone before upload.'),
              TextField(controller: _recipientId, decoration: const InputDecoration(labelText: 'Recipient Device ID', border: OutlineInputBorder())),
              if (_deviceIdLabel != null) SelectableText('This phone Device ID: $_deviceIdLabel'),
              if (_fingerprint != null) SelectableText('This phone fingerprint: $_fingerprint'),
              if (_relayStatus != null) Text(_relayStatus!, style: const TextStyle(color: Colors.white70)),
              const SizedBox(height: 8),
              FilledButton(onPressed: _relayBusy ? null : _sendRelayMessage, child: Text(_relayBusy ? 'Working…' : 'Send encrypted over Internet')),
            ]),
          )),
          const Text('TEST CHAT', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold, letterSpacing: 1)),
          const SizedBox(height: 8),
          Container(
            constraints: const BoxConstraints(minHeight: 120, maxHeight: 260),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(color: const Color(0xFF121827), borderRadius: BorderRadius.circular(16)),
            child: _messages.isEmpty
                ? const Center(child: Text('Messages will appear here.', style: TextStyle(color: Colors.white54)))
                : ListView.builder(shrinkWrap: true, itemCount: _messages.length, itemBuilder: (_, i) => Padding(
                    padding: const EdgeInsets.symmetric(vertical: 5),
                    child: Text(_messages[i], style: const TextStyle(color: Colors.white)),
                  )),
          ),
          const SizedBox(height: 10),
          Row(children: [
            Expanded(child: TextField(
              controller: _text,
              maxLength: 180,
              decoration: const InputDecoration(counterText: '', hintText: 'Type a test message…', border: OutlineInputBorder()),
              onSubmitted: (_) => _send(),
            )),
            const SizedBox(width: 8),
            IconButton.filled(onPressed: _sending ? null : _send, icon: _sending ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.send)),
          ]),
          if (_sendMessage != null) Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(_sendMessage!, style: const TextStyle(color: Colors.white70)),
          ),
          const SizedBox(height: 12),
          const Text('Bluetooth accepts AES-GCM encrypted envelopes from the encrypted relay flow. This is still a foreground/manual test: both phones must be open, nearby, connected, and sender needs internet to fetch the recipient key. Identity fingerprint verification and automatic background forwarding are not ready.',
            style: TextStyle(color: Colors.orangeAccent, fontSize: 12, height: 1.4)),
        ],
      ),
    );
  }
}
).hasMatch(recipient) || _relayBusy) {
      setState(() => _relayStatus = 'Enter the exact 32-character Device ID and a message.');
      return;
    }
    setState(() { _relayBusy = true; _relayStatus = 'Encrypting message…'; });
    try {
      final identity = await _identity();
      final token = identity['token'] as String;
      final deviceId = identity['deviceId'] as String;
      final pair = identity['pair'] as KeyPair;
      final ownPublic = identity['publicKey'] as SimplePublicKey;
      final headers = {'Authorization': 'Bearer $token', 'X-Device-Id': deviceId};
      final cacheName = 'meshtalk_recipient_key_$recipient';
      var cachedKey = await _storage.read(key: cacheName);
      if (cachedKey == null) {
        final keyResponse = await http.get(
          Uri.parse('$_relayUrl/key?deviceId=${Uri.encodeQueryComponent(recipient)}'),
          headers: headers,
        ).timeout(const Duration(seconds: 20));
        if (keyResponse.statusCode != 200) {
          throw Exception('Recipient key unavailable (${keyResponse.statusCode}). Connect to internet once to save this recipient key.');
        }
        final keyData = jsonDecode(keyResponse.body) as Map<String, dynamic>;
        cachedKey = keyData['publicKey'] as String;
        await _storage.write(key: cacheName, value: cachedKey);
      }
      final remoteKey = SimplePublicKey(base64Decode(cachedKey), type: KeyPairType.x25519);
      final key = await _messageKey(pair, remoteKey);
      final nonce = List<int>.generate(12, (_) => Random.secure().nextInt(256));
      final box = await AesGcm.with256bits().encrypt(utf8.encode(text), secretKey: key, nonce: nonce);
      final id = List<int>.generate(16, (_) => Random.secure().nextInt(256))
          .map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      final envelope = jsonEncode({
        'v': 1,
        'messageId': id,
        'recipientId': recipient,
        'senderId': deviceId,
        'senderPublicKey': base64Encode(ownPublic.bytes),
        'nonce': base64Encode(nonce),
        'ciphertext': base64Encode(box.cipherText),
        'mac': base64Encode(box.mac.bytes),
      });
      var bleCount = 0;
      try {
        bleCount = await _nearby.invokeMethod<int>('sendMessage', {
          'message': 'MT1:${base64Encode(utf8.encode(envelope))}',
        }) ?? 0;
      } on PlatformException {
        bleCount = 0;
      }
      if (bleCount == 0) {
        final response = await http.post(Uri.parse('$_relayUrl/send'),
          headers: {...headers, 'content-type': 'application/json'},
          body: jsonEncode({
            'id': id,
            'recipientId': recipient,
            'ciphertext': base64Encode(utf8.encode(envelope)),
          }),
        ).timeout(const Duration(seconds: 20));
        if (response.statusCode != 201) throw Exception('Relay send failed (${response.statusCode}).');
      }
      if (mounted) setState(() {
        _messages.add('Encrypted message sent for $recipient');
        _text.clear();
        _relayStatus = bleCount > 0
            ? 'Sent over Bluetooth. A nearby registered relay phone will forward the encrypted packet when its internet is available.'
            : 'Internet Relay accepted. No nearby Bluetooth connection was available.';
      });
    } catch (e) {
      if (mounted) setState(() => _relayStatus = 'Relay error: $e');
    } finally {
      if (mounted) setState(() => _relayBusy = false);
    }
  }

  Future<void> _pollRelayInbox() async {
    if (_relayBusy) return;
    try {
      final identity = await _identity();
      final token = identity['token'] as String;
      final deviceId = identity['deviceId'] as String;
      final headers = {'Authorization': 'Bearer $token', 'X-Device-Id': deviceId};
      final response = await http.get(Uri.parse('$_relayUrl/inbox'), headers: headers)
          .timeout(const Duration(seconds: 15));
      if (response.statusCode != 200) return;
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final rows = (data['messages'] as List<dynamic>? ?? []);
      final acknowledged = <String>[];
      for (final item in rows) {
        if (item is! Map<String, dynamic>) continue;
        try {
          final envelopeText = utf8.decode(base64Decode(item['ciphertext'] as String));
          final envelope = jsonDecode(envelopeText) as Map<String, dynamic>;
          if (envelope['v'] != 1) continue;
          final pair = identity['pair'] as KeyPair;
          final remoteKey = SimplePublicKey(base64Decode(envelope['senderPublicKey'] as String), type: KeyPairType.x25519);
          final key = await _messageKey(pair, remoteKey);
          final secretBox = SecretBox(
            base64Decode(envelope['ciphertext'] as String),
            nonce: base64Decode(envelope['nonce'] as String),
            mac: Mac(base64Decode(envelope['mac'] as String)),
          );
          final clear = await AesGcm.with256bits().decrypt(secretBox, secretKey: key);
          if (mounted) setState(() => _messages.add('Received encrypted: ${utf8.decode(clear)}'));
          acknowledged.add(item['id'] as String);
        } catch (_) {
          if (mounted) setState(() => _relayStatus = 'A message could not be decrypted; it was not acknowledged.');
        }
      }
      if (acknowledged.isNotEmpty) {
        await http.post(Uri.parse('$_relayUrl/ack'),
          headers: {...headers, 'content-type': 'application/json'},
          body: jsonEncode({'messageIds': acknowledged}),
        ).timeout(const Duration(seconds: 15));
      }
    } catch (_) {
      // Keep queued messages for the next foreground poll.
    }
  }

  Future<void> _registerDevice() async {
    final secret = _adminSecret.text.trim();
    if (secret.length < 32 || _registering) {
      setState(() => _registrationMessage = 'Enter the enrollment secret (at least 32 characters).');
      return;
    }
    setState(() { _registering = true; _registrationMessage = null; });
    try {
      final bytes = List<int>.generate(16, (_) => Random.secure().nextInt(256));
      final deviceId = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      final response = await http.post(
        Uri.parse('$_relayUrl/register'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'adminSecret': secret, 'deviceId': deviceId}),
      ).timeout(const Duration(seconds: 20));
      final data = jsonDecode(response.body);
      if (response.statusCode != 200 || data is! Map || data['token'] is! String) {
        throw Exception(data is Map ? (data['error'] ?? 'Registration failed') : 'Registration failed');
      }
      await _storage.write(key: 'meshtalk_token', value: data['token'] as String);
      await _storage.write(key: 'meshtalk_device_id', value: deviceId);
      await _ensureAndPublishPublicKey(data['token'] as String, deviceId);
      if (mounted) setState(() { _registered = true; _registrationMessage = 'This phone is registered. Keep its token private.'; });
      _adminSecret.clear();
    } catch (e) {
      if (mounted) setState(() => _registrationMessage = 'Registration failed: $e');
    } finally {
      if (mounted) setState(() => _registering = false);
    }
  }

  @override
  void dispose() {
    _subscription?.cancel();
    _relayTimer?.cancel();
    _recipientId.dispose();
    _adminSecret.dispose();
    _text.dispose();
    super.dispose();
  }

  Future<void> _scanNearby() async {
    setState(() {
      _scanning = true;
      _devices = [];
      _scanMessage = 'Searching for MeshTalk phones for 12 seconds…';
    });
    try {
      final devices = await _nearby.invokeMethod<List<dynamic>>('scan');
      if (!mounted) return;
      setState(() {
        _devices = (devices ?? []).whereType<String>().toList();
        _scanMessage = _devices.isEmpty ? 'No MeshTalk phones found. Keep the other phone open and scan again.' : 'Nearby MeshTalk phones:';
      });
    } on PlatformException catch (e) {
      if (mounted) setState(() => _scanMessage = e.message ?? 'Could not scan nearby devices.');
    } catch (_) {
      if (mounted) setState(() => _scanMessage = 'Bluetooth scan is unavailable.');
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  Future<void> _send() async {
    final message = _text.text.trim();
    if (message.isNotEmpty) {
      setState(() => _sendMessage = 'Plain Bluetooth test is disabled here. Use Send encrypted over Internet while both phones are connected.');
      return;
    }
    if (message.isEmpty || _sending) return;
    setState(() { _sending = true; _sendMessage = null; });
    try {
      final count = await _nearby.invokeMethod<int>('sendMessage', {'message': message});
      if (!mounted) return;
      if ((count ?? 0) > 0) {
        setState(() {
          _messages.add('Sent: $message');
          _text.clear();
          _sendMessage = 'Message sent to ${count} connected phone(s).';
        });
      } else {
        setState(() => _sendMessage = 'No connected phone. Scan on both phones first.');
      }
    } on PlatformException catch (e) {
      if (mounted) setState(() => _sendMessage = e.message ?? 'Message could not be sent.');
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('MeshTalk', style: TextStyle(fontWeight: FontWeight.bold))),
      body: ListView(
        padding: const EdgeInsets.all(18),
        children: [
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(22),
              gradient: const LinearGradient(colors: [Color(0xFF123B55), Color(0xFF241B49)]),
              border: Border.all(color: const Color(0xFF36D6FF).withValues(alpha: .35)),
            ),
            child: const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Icon(Icons.hub_rounded, size: 38, color: Color(0xFF36D6FF)),
              SizedBox(height: 12),
              Text('MeshTalk', style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold)),
              SizedBox(height: 6),
              Text('Nearby Bluetooth message test', style: TextStyle(color: Colors.white70)),
            ]),
          ),
          const SizedBox(height: 16),
          Card(child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('DEVICE REGISTRATION', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              Text(_registered ? 'This phone is registered.' : 'Register this phone once to receive its private access token.'),
              if (!_registered) ...[
                const SizedBox(height: 8),
                TextField(controller: _adminSecret, obscureText: true, decoration: const InputDecoration(labelText: 'Enrollment secret', border: OutlineInputBorder())),
                const SizedBox(height: 8),
                FilledButton(onPressed: _registering ? null : _registerDevice, child: Text(_registering ? 'Registering…' : 'Register this phone')),
              ],
              if (_keyMessage != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(_keyMessage!, style: const TextStyle(color: Colors.white70))),
              if (_registrationMessage != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(_registrationMessage!, style: const TextStyle(color: Colors.white70))),
            ]),
          )),
          Card(child: ListTile(
            leading: const Icon(Icons.bluetooth_searching, color: Color(0xFF36D6FF)),
            title: const Text('Nearby devices'),
            subtitle: Text(_scanning ? 'Scanning…' : 'Scan on both phones'),
            trailing: _scanning ? const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2)) : TextButton(onPressed: _scanNearby, child: const Text('Scan')),
          )),
          if (_scanMessage != null) Card(child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(_scanMessage!, style: const TextStyle(color: Colors.white70)),
              for (final device in _devices) ListTile(
                dense: true,
                leading: const Icon(Icons.phone_android, color: Color(0xFF36D6FF)),
                title: Text(device),
              ),
            ]),
          )),
          const SizedBox(height: 8),
          Card(child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('ENCRYPTED INTERNET RELAY (BETA)', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              const Text('Enter the other registered phone Device ID. Messages are encrypted on this phone before upload.'),
              TextField(controller: _recipientId, decoration: const InputDecoration(labelText: 'Recipient Device ID', border: OutlineInputBorder())),
              if (_deviceIdLabel != null) SelectableText('This phone Device ID: $_deviceIdLabel'),
              if (_fingerprint != null) SelectableText('This phone fingerprint: $_fingerprint'),
              if (_relayStatus != null) Text(_relayStatus!, style: const TextStyle(color: Colors.white70)),
              const SizedBox(height: 8),
              FilledButton(onPressed: _relayBusy ? null : _sendRelayMessage, child: Text(_relayBusy ? 'Working…' : 'Send encrypted over Internet')),
            ]),
          )),
          const Text('TEST CHAT', style: TextStyle(color: Color(0xFF36D6FF), fontWeight: FontWeight.bold, letterSpacing: 1)),
          const SizedBox(height: 8),
          Container(
            constraints: const BoxConstraints(minHeight: 120, maxHeight: 260),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(color: const Color(0xFF121827), borderRadius: BorderRadius.circular(16)),
            child: _messages.isEmpty
                ? const Center(child: Text('Messages will appear here.', style: TextStyle(color: Colors.white54)))
                : ListView.builder(shrinkWrap: true, itemCount: _messages.length, itemBuilder: (_, i) => Padding(
                    padding: const EdgeInsets.symmetric(vertical: 5),
                    child: Text(_messages[i], style: const TextStyle(color: Colors.white)),
                  )),
          ),
          const SizedBox(height: 10),
          Row(children: [
            Expanded(child: TextField(
              controller: _text,
              maxLength: 180,
              decoration: const InputDecoration(counterText: '', hintText: 'Type a test message…', border: OutlineInputBorder()),
              onSubmitted: (_) => _send(),
            )),
            const SizedBox(width: 8),
            IconButton.filled(onPressed: _sending ? null : _send, icon: _sending ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.send)),
          ]),
          if (_sendMessage != null) Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(_sendMessage!, style: const TextStyle(color: Colors.white70)),
          ),
          const SizedBox(height: 12),
          const Text('Bluetooth accepts AES-GCM encrypted envelopes from the encrypted relay flow. This is still a foreground/manual test: both phones must be open, nearby, connected, and sender needs internet to fetch the recipient key. Identity fingerprint verification and automatic background forwarding are not ready.',
            style: TextStyle(color: Colors.orangeAccent, fontSize: 12, height: 1.4)),
        ],
      ),
    );
  }
}
