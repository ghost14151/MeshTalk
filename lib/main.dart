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
    const purple = Color(0xFFB46CFF);
    final pages = <Widget>[_chatPage(purple), _friendsPage(purple), _relayPage(purple), _profilePage(purple)];
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF090711),
        title: const Row(children: [Icon(Icons.hub_rounded, color: purple), SizedBox(width: 9), Text('MeshTalk', style: TextStyle(fontWeight: FontWeight.bold))]),
        actions: [Padding(padding: const EdgeInsets.only(right: 16), child: Icon(Icons.circle, size: 10, color: _registered ? Colors.greenAccent : Colors.orangeAccent))],
      ),
      body: SafeArea(child: IndexedStack(index: _tabIndex, children: pages)),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex, onDestinationSelected: (value) => setState(() => _tabIndex = value),
        backgroundColor: const Color(0xFF120D1C), indicatorColor: purple.withValues(alpha: .22),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.chat_bubble_outline), selectedIcon: Icon(Icons.chat_bubble), label: 'Chat'),
          NavigationDestination(icon: Icon(Icons.people_outline), selectedIcon: Icon(Icons.people), label: 'Friends'),
          NavigationDestination(icon: Icon(Icons.router_outlined), selectedIcon: Icon(Icons.router), label: 'Relay'),
          NavigationDestination(icon: Icon(Icons.person_outline), selectedIcon: Icon(Icons.person), label: 'Profile'),
        ],
      ),
    );
  }

  Widget _panel(Color purple, Widget child) => Container(
    width: double.infinity, padding: const EdgeInsets.all(16),
    decoration: BoxDecoration(color: const Color(0xFF171222), borderRadius: BorderRadius.circular(20), border: Border.all(color: purple.withValues(alpha: .25))),
    child: child,
  );

  Widget _chatPage(Color purple) => Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    _panel(purple, const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('PRIVATE MESSAGING', style: TextStyle(color: purple, fontWeight: FontWeight.bold, letterSpacing: 1)),
      SizedBox(height: 6), Text('Chat with nearby friends or send through an internet relay.', style: TextStyle(color: Colors.white70)),
    ])),
    const SizedBox(height: 14),
    Expanded(child: _panel(purple, _messages.isEmpty
      ? const Center(child: Text('Your conversations will appear here.', style: TextStyle(color: Colors.white54)))
      : ListView.builder(itemCount: _messages.length, itemBuilder: (_, i) => Align(alignment: Alignment.centerLeft, child: Container(
          margin: const EdgeInsets.symmetric(vertical: 5), padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(color: purple.withValues(alpha: .14), borderRadius: BorderRadius.circular(14)), child: Text(_messages[i]),
        ))))),
    const SizedBox(height: 12),
    Row(children: [
      Expanded(child: TextField(controller: _text, maxLength: 180, decoration: const InputDecoration(counterText: '', hintText: 'Write a message…', filled: true, border: OutlineInputBorder()))),
      const SizedBox(width: 8), IconButton.filled(onPressed: () => setState(() => _tabIndex = 2), icon: const Icon(Icons.send_rounded), tooltip: 'Open Relay to send'),
    ]),
    if (_sendMessage != null) Padding(padding: const EdgeInsets.only(top: 6), child: Text(_sendMessage!, style: const TextStyle(color: Colors.white70))),
  ]));

  Widget _friendsPage(Color purple) => ListView(padding: const EdgeInsets.all(16), children: [
    _panel(purple, const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('FRIENDS', style: TextStyle(color: purple, fontWeight: FontWeight.bold, letterSpacing: 1)),
      SizedBox(height: 6), Text('Find nearby MeshTalk phones using Bluetooth.', style: TextStyle(color: Colors.white70)),
    ])),
    const SizedBox(height: 14),
    _panel(purple, Column(children: [
      ListTile(contentPadding: EdgeInsets.zero, leading: const Icon(Icons.bluetooth_searching, color: purple), title: const Text('Nearby phones'),
        subtitle: Text(_scanning ? 'Searching…' : (_scanMessage ?? 'Scan to discover nearby friends')),
        trailing: IconButton(onPressed: _scanning ? null : _scanNearby, icon: const Icon(Icons.search, color: purple))),
      for (final device in _devices) ListTile(leading: const Icon(Icons.phone_android, color: Colors.white70), title: Text(device, maxLines: 1, overflow: TextOverflow.ellipsis), subtitle: const Text('Nearby MeshTalk device')),
      if (_devices.isEmpty && !_scanning) const Padding(padding: EdgeInsets.only(bottom: 8), child: Text('No nearby phones listed yet.', style: TextStyle(color: Colors.white54))),
    ])),
  ]);

  Widget _relayPage(Color purple) => ListView(padding: const EdgeInsets.all(16), children: [
    _panel(purple, const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('RELAY STATUS', style: TextStyle(color: purple, fontWeight: FontWeight.bold, letterSpacing: 1)),
      SizedBox(height: 6), Text('Connection and encrypted delivery controls.', style: TextStyle(color: Colors.white70)),
    ])),
    const SizedBox(height: 14),
    _panel(purple, Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const ListTile(contentPadding: EdgeInsets.zero, leading: Icon(Icons.bluetooth, color: purple), title: Text('Bluetooth'), subtitle: Text('Nearby connection uses the current foreground test flow.')),
      const Divider(color: Colors.white12),
      ListTile(contentPadding: EdgeInsets.zero, leading: const Icon(Icons.wifi_tethering, color: purple), title: const Text('Internet relay'), subtitle: Text(_registered ? 'This phone is registered' : 'This phone is not registered')),
      if (_keyMessage != null) Text(_keyMessage!, style: const TextStyle(color: Colors.white70)),
      if (_registrationMessage != null) Text(_registrationMessage!, style: const TextStyle(color: Colors.white70)),
    ])),
    const SizedBox(height: 14),
    _panel(purple, Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('SEND ENCRYPTED MESSAGE', style: TextStyle(color: purple, fontWeight: FontWeight.bold)),
      const SizedBox(height: 10), TextField(controller: _recipientId, decoration: const InputDecoration(labelText: 'Recipient Device ID', border: OutlineInputBorder())),
      const SizedBox(height: 10), if (_relayStatus != null) Text(_relayStatus!, style: const TextStyle(color: Colors.white70)),
      const SizedBox(height: 10),
      SizedBox(width: double.infinity, child: FilledButton.icon(onPressed: _relayBusy ? null : _sendRelayMessage,
        icon: _relayBusy ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.lock_outline),
        label: Text(_relayBusy ? 'Sending…' : 'Send encrypted message'))),
      const SizedBox(height: 8), const Text('Bluetooth relay currently needs both apps open and nearby. Background forwarding is not ready.', style: TextStyle(color: Colors.orangeAccent, fontSize: 12)),
    ])),
  ]);

  Widget _profilePage(Color purple) => ListView(padding: const EdgeInsets.all(16), children: [
    _panel(purple, const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('PROFILE', style: TextStyle(color: purple, fontWeight: FontWeight.bold, letterSpacing: 1)),
      SizedBox(height: 6), Text('Your MeshTalk device identity.', style: TextStyle(color: Colors.white70)),
    ])),
    const SizedBox(height: 14),
    _panel(purple, Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      ListTile(contentPadding: EdgeInsets.zero, leading: const Icon(Icons.verified_user_outlined, color: purple), title: const Text('Device registration'), subtitle: Text(_registered ? 'Registered' : 'Not registered')),
      if (_deviceIdLabel != null) SelectableText('Device ID: $_deviceIdLabel'),
      if (_fingerprint != null) SelectableText('Key fingerprint: $_fingerprint'),
      if (!_registered) ...[
        const SizedBox(height: 12), TextField(controller: _adminSecret, obscureText: true, decoration: const InputDecoration(labelText: 'Enrollment secret', border: OutlineInputBorder())),
        const SizedBox(height: 10), SizedBox(width: double.infinity, child: FilledButton(onPressed: _registering ? null : _registerDevice, child: Text(_registering ? 'Registering…' : 'Register this phone'))),
      ],
      if (_keyMessage != null) Padding(padding: const EdgeInsets.only(top: 10), child: Text(_keyMessage!, style: const TextStyle(color: Colors.white70))),
      if (_registrationMessage != null) Padding(padding: const EdgeInsets.only(top: 6), child: Text(_registrationMessage!, style: const TextStyle(color: Colors.white70))),
    ])),
  ]);
