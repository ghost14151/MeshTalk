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
  bool _scanning = false;
  List<String> _devices = [];
  String? _scanMessage;

  Future<void> _scanNearby() async {
    setState(() {
      _scanning = true;
      _devices = [];
      _scanMessage = 'Searching for MeshTalk phones for 10 seconds…';
    });
    try {
      final devices = await _nearby.invokeMethod<List<dynamic>>('scan');
      if (!mounted) return;
      setState(() {
        _devices = (devices ?? []).whereType<String>().toList();
        _scanMessage = _devices.isEmpty
            ? 'No MeshTalk phones found. Keep MeshTalk open on the other phone and scan again.'
            : 'Nearby MeshTalk phones found:';
      });
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() => _scanMessage = e.message ?? 'Could not scan nearby devices.');
    } catch (_) {
      if (!mounted) return;
      setState(() => _scanMessage = 'Bluetooth scan is unavailable on this phone.');
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('MeshTalk', style: TextStyle(fontWeight: FontWeight.bold)),
        actions: [
          IconButton(onPressed: () {}, icon: const Icon(Icons.settings_outlined), tooltip: 'Settings'),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          Container(
            padding: const EdgeInsets.all(22),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(24),
              gradient: const LinearGradient(
                colors: [Color(0xFF123B55), Color(0xFF241B49)],
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
              ),
              border: Border.all(color: const Color(0xFF36D6FF).withValues(alpha: .35)),
            ),
            child: const Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.hub_rounded, size: 42, color: Color(0xFF36D6FF)),
                SizedBox(height: 18),
                Text('Stay connected, even when your internet is not',
                    style: TextStyle(fontSize: 23, fontWeight: FontWeight.bold)),
                SizedBox(height: 8),
                Text('Nearby phones can help relay encrypted messages when relay is enabled.',
                    style: TextStyle(color: Colors.white70, height: 1.4)),
              ],
            ),
          ),
          const SizedBox(height: 22),
          Card(
            color: const Color(0xFF121827),
            margin: const EdgeInsets.only(bottom: 12),
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
            child: ListTile(
              contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 10),
              leading: const CircleAvatar(
                backgroundColor: Color(0x1F36D6FF),
                child: Icon(Icons.bluetooth_searching, color: Color(0xFF36D6FF)),
              ),
              title: const Text('Nearby devices', style: TextStyle(fontWeight: FontWeight.w600)),
              subtitle: Text(_scanning ? 'Scanning…' : 'Find nearby MeshTalk devices',
                  style: const TextStyle(color: Colors.white60)),
              trailing: _scanning
                  ? const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2))
                  : TextButton(onPressed: _scanNearby, child: const Text('Scan')),
            ),
          ),
          if (_scanMessage != null)
            Card(
              color: const Color(0xFF121827),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(_scanMessage!, style: const TextStyle(color: Colors.white70)),
                    for (final device in _devices)
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.phone_android, color: Color(0xFF36D6FF)),
                        title: Text(device),
                        subtitle: const Text('Bluetooth LE device discovered'),
                      ),
                  ],
                ),
              ),
            ),
          _FeatureCard(
            icon: Icons.router_outlined,
            title: 'Automatic relay',
            subtitle: 'Allow this phone to forward encrypted messages',
            trailing: 'Off',
          ),
          _FeatureCard(
            icon: Icons.chat_bubble_outline,
            title: 'Start a chat',
            subtitle: 'Your conversations will appear here',
            trailing: 'Soon',
          ),
          const SizedBox(height: 16),
          const Text(
            'Nearby discovery uses Bluetooth LE. Message transfer, secure key exchange, Wi-Fi Direct, and automatic relay are not implemented yet. Long-distance delivery still needs an internet-connected route at the recipient end.',
            style: TextStyle(color: Colors.white54, fontSize: 12, height: 1.45),
          ),
        ],
      ),
      bottomNavigationBar: const NavigationBar(
        selectedIndex: 0,
        destinations: [
          NavigationDestination(icon: Icon(Icons.home_outlined), label: 'Home'),
          NavigationDestination(icon: Icon(Icons.forum_outlined), label: 'Chats'),
          NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'Settings'),
        ],
      ),
    );
  }
}

class _FeatureCard extends StatelessWidget {
  const _FeatureCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.trailing,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final String trailing;

  @override
  Widget build(BuildContext context) {
    return Card(
      color: const Color(0xFF121827),
      margin: const EdgeInsets.only(bottom: 12),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 10),
        leading: CircleAvatar(
          backgroundColor: const Color(0x1F36D6FF),
          child: Icon(icon, color: const Color(0xFF36D6FF)),
        ),
        title: Text(title, style: const TextStyle(fontWeight: FontWeight.w600)),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 4),
          child: Text(subtitle, style: const TextStyle(color: Colors.white60)),
        ),
        trailing: Text(trailing, style: const TextStyle(color: Color(0xFF36D6FF), fontSize: 11)),
      ),
    );
  }
}
