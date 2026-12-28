import 'dart:async';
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
    _subscription = _incoming.receiveBroadcastStream().listen((event) {
      if (!mounted || event is! String) return;
      setState(() => _messages.add('Received: $event'));
    }, onError: (_) {
      if (mounted) setState(() => _sendMessage = 'Message listener unavailable.');
    });
  }

  @override
  void dispose() {
    _subscription?.cancel();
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
          const Text('Important: this is an unencrypted Bluetooth test. Do not send private information. Both phones must keep MeshTalk open. Internet relay, background forwarding, and end-to-end encryption are not ready yet.',
            style: TextStyle(color: Colors.orangeAccent, fontSize: 12, height: 1.4)),
        ],
      ),
    );
  }
}
