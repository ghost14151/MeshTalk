package com.meshtalk.meshtalk

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import androidx.core.app.ActivityCompat
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.UUID

class MainActivity : FlutterActivity() {
    private val channelName = "meshtalk/nearby"
    private val requestCode = 7412
    private val serviceId = UUID.fromString("7f2a9b10-6d4c-4e8a-9f31-2b6c8d0e4a51")
    private var pendingResult: MethodChannel.Result? = null
    private var scanCallback: ScanCallback? = null
    private var advertiseCallback: AdvertiseCallback? = null
    private val found = linkedMapOf<String, String>()
    private val handler = Handler(Looper.getMainLooper())
    private var timeout: Runnable? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "scan" -> startNearbyScan(result)
                    "stop" -> {
                        stopNearbyScan()
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun requiredPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun startNearbyScan(result: MethodChannel.Result) {
        if (pendingResult != null) {
            result.error("BUSY", "A scan is already running.", null)
            return
        }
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

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == this.requestCode) {
            val result = pendingResult
            pendingResult = null
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                if (result != null) beginScan(result)
            } else {
                result?.error("PERMISSION_DENIED", "Bluetooth permissions are required to find nearby MeshTalk phones.", null)
            }
        }
    }

    private fun beginScan(result: MethodChannel.Result) {
        val manager = getSystemService(BLUETOOTH_SERVICE) as BluetoothManager
        val adapter: BluetoothAdapter? = manager.adapter
        if (adapter == null || !adapter.isEnabled) {
            result.error("BLUETOOTH_OFF", "Turn on Bluetooth and try again.", null)
            return
        }
        val scanner = adapter.bluetoothLeScanner
        val advertiser = adapter.bluetoothLeAdvertiser
        if (scanner == null || advertiser == null) {
            result.error("BLE_UNAVAILABLE", "This phone does not support Bluetooth LE scanning and advertising.", null)
            return
        }

        found.clear()
        val parcelUuid = ParcelUuid(serviceId)
        scanCallback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, scanResult: ScanResult) {
                val device = scanResult.device
                val id = device.address
                val label = try {
                    device.name ?: "MeshTalk phone"
                } catch (_: SecurityException) {
                    "MeshTalk phone"
                }
                found[id] = label
            }
        }
        advertiseCallback = object : AdvertiseCallback() {}
        try {
            advertiser.startAdvertising(
                AdvertiseSettings.Builder()
                    .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                    .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                    .setConnectable(true)
                    .build(),
                AdvertiseData.Builder().addServiceUuid(parcelUuid).setIncludeDeviceName(false).build(),
                advertiseCallback
            )
            scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(parcelUuid).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                scanCallback
            )
            timeout = Runnable {
                stopRadio(adapter)
                result.success(found.values.distinct().toList())
            }
            handler.postDelayed(timeout!!, 10000)
        } catch (e: SecurityException) {
            stopRadio(adapter)
            result.error("PERMISSION_DENIED", "Bluetooth permission was not granted.", null)
        } catch (e: Exception) {
            stopRadio(adapter)
            result.error("SCAN_FAILED", e.message ?: "Bluetooth scan failed.", null)
        }
    }

    private fun stopNearbyScan() {
        val manager = getSystemService(BLUETOOTH_SERVICE) as BluetoothManager
        stopRadio(manager.adapter)
        pendingResult = null
    }

    private fun stopRadio(adapter: BluetoothAdapter?) {
        timeout?.let { handler.removeCallbacks(it) }
        timeout = null
        try {
            scanCallback?.let { adapter?.bluetoothLeScanner?.stopScan(it) }
            advertiseCallback?.let { adapter?.bluetoothLeAdvertiser?.stopAdvertising(it) }
        } catch (_: SecurityException) { }
        scanCallback = null
        advertiseCallback = null
    }
}
