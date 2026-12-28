package com.aidlp.ai_dlp_mobile

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.UUID

class MainActivity : FlutterActivity() {
    private val permRequestCode = 9412
    private var pendingPermResult: MethodChannel.Result? = null
    private val sppUuid: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")

    private fun permissionStatusMap(): Map<String, Boolean> {
        val locOk = ContextCompat.checkSelfPermission(
            this, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED || ContextCompat.checkSelfPermission(
            this, Manifest.permission.ACCESS_COARSE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        val storageOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.READ_MEDIA_IMAGES
            ) == PackageManager.PERMISSION_GRANTED || ContextCompat.checkSelfPermission(
                this, Manifest.permission.READ_MEDIA_AUDIO
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.READ_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
        }

        val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

        val btOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.BLUETOOTH_CONNECT
            ) == PackageManager.PERMISSION_GRANTED && ContextCompat.checkSelfPermission(
                this, Manifest.permission.BLUETOOTH_SCAN
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.BLUETOOTH
            ) == PackageManager.PERMISSION_GRANTED
        }

        return mapOf(
            "location" to locOk,
            "storage" to storageOk,
            "notifications" to notifOk,
            "bluetooth" to btOk,
        )
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == permRequestCode) {
            pendingPermResult?.success(permissionStatusMap())
            pendingPermResult = null
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.aidlp.ai_dlp_mobile/device_info")
            .setMethodCallHandler { call, result ->
                if (call.method == "getDeviceInfo") {
                    val settingsName = try {
                        Settings.Global.getString(contentResolver, "device_name")
                            ?: Settings.Secure.getString(contentResolver, "bluetooth_name")
                            ?: ""
                    } catch (_: Exception) {
                        ""
                    }
                    result.success(
                        mapOf(
                            "device_name" to settingsName.trim(),
                            "manufacturer" to (Build.MANUFACTURER ?: "").trim(),
                            "brand" to (Build.BRAND ?: "").trim(),
                            "model" to (Build.MODEL ?: "").trim(),
                            "os_version" to (Build.VERSION.RELEASE ?: "").trim(),
                        )
                    )
                } else {
                    result.notImplemented()
                }
            }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.aidlp.ai_dlp_mobile/platform_bridge")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getPermissionStatus" -> {
                        result.success(permissionStatusMap())
                    }
                    "requestRequiredPermissions" -> {
                        val toRequest = mutableListOf(
                            Manifest.permission.ACCESS_FINE_LOCATION,
                            Manifest.permission.ACCESS_COARSE_LOCATION,
                        )
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            toRequest.add(Manifest.permission.POST_NOTIFICATIONS)
                            toRequest.add(Manifest.permission.READ_MEDIA_IMAGES)
                            toRequest.add(Manifest.permission.READ_MEDIA_VIDEO)
                            toRequest.add(Manifest.permission.READ_MEDIA_AUDIO)
                        } else {
                            toRequest.add(Manifest.permission.READ_EXTERNAL_STORAGE)
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            toRequest.add(Manifest.permission.BLUETOOTH_CONNECT)
                            toRequest.add(Manifest.permission.BLUETOOTH_SCAN)
                        } else {
                            toRequest.add(Manifest.permission.BLUETOOTH)
                        }
                        val missing = toRequest.filter {
                            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
                        }
                        if (missing.isEmpty()) {
                            result.success(permissionStatusMap())
                        } else {
                            pendingPermResult = result
                            ActivityCompat.requestPermissions(this, missing.toTypedArray(), permRequestCode)
                        }
                    }
                    "getBluetoothStatus" -> {
                        val btMgr = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
                        val adapter: BluetoothAdapter? = btMgr?.adapter
                        if (adapter == null) {
                            result.success(mapOf("supported" to false, "enabled" to false, "peers" to emptyList<Map<String, String>>()))
                            return@setMethodCallHandler
                        }
                        val hasBtPerm = permissionStatusMap()["bluetooth"] == true
                        if (!hasBtPerm) {
                            result.success(mapOf("supported" to true, "enabled" to adapter.isEnabled, "permission_required" to true, "peers" to emptyList<Map<String, String>>()))
                            return@setMethodCallHandler
                        }
                        val peers = try {
                            adapter.bondedDevices?.map { dev: BluetoothDevice ->
                                mapOf("name" to (dev.name ?: "Paired Device"), "address" to (dev.address ?: ""))
                            } ?: emptyList()
                        } catch (_: SecurityException) {
                            emptyList()
                        }
                        result.success(mapOf("supported" to true, "enabled" to adapter.isEnabled, "permission_required" to false, "peers" to peers))
                    }
                    "sendBluetoothFallback" -> {
                        val address = call.argument<String>("address") ?: ""
                        val payload = call.argument<String>("payload") ?: "{}"
                        val btMgr = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
                        val adapter: BluetoothAdapter? = btMgr?.adapter
                        if (adapter == null || !adapter.isEnabled) {
                            result.success(mapOf("ok" to false, "reason" to "bluetooth_disabled_or_unsupported"))
                            return@setMethodCallHandler
                        }
                        if (permissionStatusMap()["bluetooth"] != true) {
                            result.success(mapOf("ok" to false, "reason" to "bluetooth_permission_denied"))
                            return@setMethodCallHandler
                        }
                        Thread {
                            try {
                                val target = adapter.getRemoteDevice(address)
                                val socket = target.createRfcommSocketToServiceRecord(sppUuid)
                                adapter.cancelDiscovery()
                                socket.connect()
                                val out = socket.outputStream
                                out.write((payload + "\n").toByteArray(Charsets.UTF_8))
                                out.flush()
                                val reader = BufferedReader(InputStreamReader(socket.inputStream))
                                val ack = reader.readLine() ?: "{\"ok\":true}"
                                socket.close()
                                runOnUiThread {
                                    result.success(mapOf("ok" to true, "ack" to ack))
                                }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.success(mapOf("ok" to false, "reason" to (e.message ?: "peer_unreachable")))
                                }
                            }
                        }.start()
                    }
                    "openUrl" -> {
                        val url = call.argument<String>("url")?.trim() ?: ""
                        if (url.startsWith("http://") || url.startsWith("https://")) {
                            try {
                                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                startActivity(intent)
                                result.success(mapOf("opened" to true))
                            } catch (e: Exception) {
                                result.success(mapOf("opened" to false, "error" to (e.message ?: "open_failed")))
                            }
                        } else {
                            result.success(mapOf("opened" to false, "error" to "invalid_url"))
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }
}
