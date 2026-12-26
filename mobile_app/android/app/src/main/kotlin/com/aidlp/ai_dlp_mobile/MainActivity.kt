package com.aidlp.ai_dlp_mobile

import android.os.Build
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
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
                            "model" to (Build.MODEL ?: "").trim(),
                            "os_version" to (Build.VERSION.RELEASE ?: "").trim(),
                        )
                    )
                } else {
                    result.notImplemented()
                }
            }
    }
}
