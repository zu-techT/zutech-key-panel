package com.example.zutechkey

import android.content.Context
import android.provider.Settings
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Zutech License Panel - Android client example (no external libraries needed).
 *
 * 1) Copy this file into your Android app and change the package above.
 * 2) Set BASE_URL to your deployed panel URL, e.g. https://zutech-key-panel.onrender.com
 *    (no trailing slash, no /api/verify).
 * 3) If you set API_SECRET on the server, put the same value in API_SECRET below.
 * 4) Add to AndroidManifest.xml:
 *      <uses-permission android:name="android.permission.INTERNET" />
 * 5) Call verify() from a background thread (it already switches to its own
 *    thread internally; the callback runs on that background thread, so post
 *    UI updates to the main thread yourself).
 */
object KeyVerifier {

    // TODO: change to your real deployed URL
    private const val BASE_URL = "https://zutech-key-panel.onrender.com"

    // TODO: leave empty unless you set API_SECRET env var on the server
    private const val API_SECRET = ""

    data class Result(
        val valid: Boolean,
        val status: String,      // active | expired | disabled | device_limit | not_found | unauthorized | network_error | error
        val message: String,
        val expiresAt: String? = null,
        val devicesUsed: Int = 0,
        val devicesMax: Int = 0
    )

    /** Stable per-device ID based on ANDROID_ID, hashed so the raw ID is never sent. */
    fun deviceId(context: Context): String {
        val androidId = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ANDROID_ID
        ) ?: "unknown-device"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(("zutech-panel:" + androidId).toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun verify(context: Context, key: String, callback: (Result) -> Unit) {
        Thread {
            val result = try {
                val url = URL("$BASE_URL/api/verify")
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 15000
                    readTimeout = 15000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    if (API_SECRET.isNotEmpty()) {
                        setRequestProperty("X-API-Key", API_SECRET)
                    }
                }
                val body = JSONObject()
                    .put("key", key.trim())
                    .put("hwid", deviceId(context))
                    .toString()
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }

                val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.readText() ?: ""
                conn.disconnect()

                val json = JSONObject(text)
                Result(
                    valid = json.optBoolean("success", false) && json.optBoolean("valid", false),
                    status = json.optString("status", "error"),
                    message = json.optString("message", ""),
                    expiresAt = if (json.isNull("expires_at")) null else json.optString("expires_at"),
                    devicesUsed = json.optInt("devices_used", 0),
                    devicesMax = json.optInt("devices_max", 0)
                )
            } catch (e: Exception) {
                Result(false, "network_error", e.message ?: "network_error")
            }
            callback(result)
        }.start()
    }
}
