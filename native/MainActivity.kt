package com.meshtalk.meshtalk

import android.Manifest
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import androidx.core.app.ActivityCompat
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.UUID

class MainActivity : FlutterActivity() {
    private val channelName = "meshtalk/nearby"
    private val eventChannelName = "meshtalk/messages"
    private val requestCode = 7412
    private val serviceId = UUID.fromString("7f2a9b10-6d4c-4e8a-9f31-2b6c8d0e4a51")
    private val messageId = UUID.fromString("7f2a9b11-6d4c-4e8a-9f31-2b6c8d0e4a51")
    private var pendingResult: MethodChannel.Result? = null
    private var scanCallback: ScanCallback? = null
    private var advertiseCallback: AdvertiseCallback? = null
    private var gattServer: BluetoothGattServer? = null
    private val clientConnections = linkedMapOf<String, BluetoothGatt>()
    private val writeQueues = mutableMapOf<String, ArrayDeque<ByteArray>>()
    private val receiveBuffers = mutableMapOf<String, ByteArrayOutputStream>()
    private val found = linkedMapOf<String, String>()
    private val connected = mutableSetOf<String>()
    private val handler = Handler(Looper.getMainLooper())
    private var timeout: Runnable? = null
    private var eventSink: EventChannel.EventSink? = null

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                connected.remove(device.address)
                receiveBuffers.remove(device.address)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray
        ) {
            if (characteristic.uuid == messageId) {
                val buffer = receiveBuffers.getOrPut(device.address) { ByteArrayOutputStream() }
                buffer.write(value)
                val data = buffer.toByteArray()
                if (data.size >= 4) {
                    val expected = ByteBuffer.wrap(data, 0, 4).int
                    if (expected in 1..4096 && data.size >= expected + 4) {
                        val message = String(data, 4, expected, Charsets.UTF_8)
                        runOnUiThread { eventSink?.success(message) }
                        receiveBuffers.remove(device.address)
                    } else if (expected !in 1..4096 || data.size > 4100) {
                        receiveBuffers.remove(device.address)
                    }
                }
            }
            if (responseNeeded) gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        EventChannel(flutterEngine.dartExecutor.binaryMessenger, eventChannelName)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) { eventSink = events }
                override fun onCancel(arguments: Any?) { eventSink = null }
            })
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "scan" -> startNearbyScan(result)
                    "sendMessage" -> {
                        val message = call.argument<String>("message")?.trim().orEmpty()
                        if (message.isEmpty()) result.error("EMPTY", "Type a message first.", null)
                        else result.success(sendMessage(message))
                    }
                    "stop" -> { stopNearbyScan(); result.success(null) }
                    else -> result.notImplemented()
                }
            }
    }

    private fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) arrayOf(
            Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT
        ) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    private fun startNearbyScan(result: MethodChannel.Result) {
        if (pendingResult != null) { result.error("BUSY", "A scan is already running.", null); return }
        val missing = requiredPermissions().filter {
            ActivityCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            pendingResult = result
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), requestCode)
            return
        }
        beginScan(result)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == this.requestCode) {
            val result = pendingResult
            pendingResult = null
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                if (result != null) beginScan(result)
            } else result?.error("PERMISSION_DENIED", "Bluetooth permissions are required.", null)
        }
    }

    private fun beginScan(result: MethodChannel.Result) {
        val manager = getSystemService(BLUETOOTH_SERVICE) as BluetoothManager
        val adapter = manager.adapter
        if (adapter == null || !adapter.isEnabled) {
            result.error("BLUETOOTH_OFF", "Turn on Bluetooth and try again.", null); return
        }
        val scanner = adapter.bluetoothLeScanner
        val advertiser = adapter.bluetoothLeAdvertiser
        if (scanner == null || advertiser == null) {
            result.error("BLE_UNAVAILABLE", "Bluetooth LE scanning and advertising are unavailable.", null); return
        }
        found.clear()
        val parcelUuid = ParcelUuid(serviceId)
        try {
            if (gattServer == null) {
                gattServer = manager.openGattServer(this, serverCallback)
                val service = BluetoothGattService(serviceId, BluetoothGattService.SERVICE_TYPE_PRIMARY)
                val characteristic = BluetoothGattCharacteristic(
                    messageId,
                    BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_READ,
                    BluetoothGattCharacteristic.PERMISSION_WRITE or BluetoothGattCharacteristic.PERMISSION_READ
                )
                service.addCharacteristic(characteristic)
                gattServer?.addService(service)
            }

            scanCallback = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, scanResult: ScanResult) {
                    val device = scanResult.device
                    val id = device.address
                    if (id == adapter.address || found.containsKey(id)) return
                    found[id] = try { device.name ?: "MeshTalk phone" } catch (_: SecurityException) { "MeshTalk phone" }
                    if (clientConnections.containsKey(id)) return
                    try {
                        val gatt = device.connectGatt(this@MainActivity, false, object : BluetoothGattCallback() {
                            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                                if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                                    g.discoverServices()
                                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                                    clientConnections.remove(id)
                                    connected.remove(id)
                                    g.close()
                                }
                            }
                            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                                if (status != BluetoothGatt.GATT_SUCCESS) return
                                val c = g.getService(serviceId)?.getCharacteristic(messageId) ?: return
                                c.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                                c.value = "MESHTALK_PING".toByteArray()
                                g.writeCharacteristic(c)
                            }
                            override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
                                if (status == BluetoothGatt.GATT_SUCCESS) {
                                    if (c.value?.contentEquals("MESHTALK_PING".toByteArray()) == true) {
                                        connected.add(id)
                                        clientConnections[id] = g
                                    } else {
                                        writeNext(id, g, c)
                                    }
                                }
                            }
                        })
                        clientConnections[id] = gatt
                    } catch (_: SecurityException) { }
                }
            }
            advertiseCallback = object : AdvertiseCallback() {}
            advertiser.startAdvertising(
                AdvertiseSettings.Builder().setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                    .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM).setConnectable(true).build(),
                AdvertiseData.Builder().addServiceUuid(parcelUuid).setIncludeDeviceName(false).build(),
                advertiseCallback
            )
            scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(parcelUuid).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                scanCallback
            )
            timeout = Runnable {
                stopDiscoveryOnly(adapter)
                val labels = found.map { (id, name) ->
                    if (connected.contains(id)) "$name — BLE connected" else name
                }
                result.success(labels)
            }
            handler.postDelayed(timeout!!, 12000)
        } catch (e: SecurityException) {
            stopDiscoveryOnly(adapter); result.error("PERMISSION_DENIED", "Bluetooth permission was not granted.", null)
        } catch (e: Exception) {
            stopDiscoveryOnly(adapter); result.error("SCAN_FAILED", e.message ?: "Bluetooth scan failed.", null)
        }
    }

    private fun sendMessage(message: String): Int {
        val bytes = message.toByteArray(Charsets.UTF_8)
        if (bytes.size > 4096) return 0
        val packet = ByteBuffer.allocate(4 + bytes.size).putInt(bytes.size).put(bytes).array()
        var started = 0
        for ((id, gatt) in clientConnections.toMap()) {
            if (!connected.contains(id)) continue
            val queue = writeQueues.getOrPut(id) { ArrayDeque() }
            var offset = 0
            while (offset < packet.size) {
                val end = minOf(offset + 20, packet.size)
                queue.addLast(packet.copyOfRange(offset, end))
                offset = end
            }
            val characteristic = gatt.getService(serviceId)?.getCharacteristic(messageId)
            if (characteristic != null) {
                writeNext(id, gatt, characteristic)
                started++
            }
        }
        return started
    }

    private fun writeNext(id: String, gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        val queue = writeQueues[id] ?: return
        if (queue.isEmpty()) { writeQueues.remove(id); return }
        characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        characteristic.value = queue.removeFirst()
        if (!gatt.writeCharacteristic(characteristic)) {
            queue.clear()
            writeQueues.remove(id)
        }
    }

    private fun stopNearbyScan() {
        val manager = getSystemService(BLUETOOTH_SERVICE) as BluetoothManager
        stopDiscoveryOnly(manager.adapter)
    }

    private fun stopDiscoveryOnly(adapter: BluetoothAdapter?) {
        timeout?.let { handler.removeCallbacks(it) }
        timeout = null
        try {
            scanCallback?.let { adapter?.bluetoothLeScanner?.stopScan(it) }
            advertiseCallback?.let { adapter?.bluetoothLeAdvertiser?.stopAdvertising(it) }
        } catch (_: SecurityException) { }
        scanCallback = null
        advertiseCallback = null
    }

    override fun onDestroy() {
        stopNearbyScan()
        clientConnections.values.forEach { try { it.disconnect(); it.close() } catch (_: Exception) {} }
        clientConnections.clear()
        try { gattServer?.close() } catch (_: Exception) {}
        gattServer = null
        super.onDestroy()
    }
}
