// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 InstallerX Revived contributors
package com.rosan.installer.data.security.virustotal

import java.io.File
import java.io.IOException
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import org.json.JSONObject

sealed interface VirusTotalScanResult {
    /** The file was analysed and no engine flagged it. */
    data object Clean : VirusTotalScanResult

    /** One or more engines flagged the file. */
    data class Detected(val malicious: Int, val suspicious: Int) : VirusTotalScanResult

    /** The scan could not be completed; [reason] is user-presentable. */
    data class Skipped(val reason: String) : VirusTotalScanResult
}

/**
 * Scans a file with the VirusTotal v3 API.
 *
 * Flow: look up the file's SHA-256. If VirusTotal already has a report, use it.
 * Otherwise upload the file and poll the analysis until it completes.
 * Never throws for network or API failures; those return [VirusTotalScanResult.Skipped].
 */
class VirusTotalScanner(private val client: OkHttpClient) {
    companion object {
        private const val BASE_URL = "https://www.virustotal.com/api/v3"
        private const val DIRECT_UPLOAD_LIMIT = 32L * 1024 * 1024
        private const val POLL_INTERVAL_MS = 5_000L
        private const val MAX_POLLS = 36
    }

    suspend fun scan(file: File, apiKey: String): VirusTotalScanResult = withContext(Dispatchers.IO) {
        if (apiKey.isBlank()) return@withContext VirusTotalScanResult.Skipped("No API key configured")
        if (!file.isFile) return@withContext VirusTotalScanResult.Skipped("File not found")
        try {
            scanInternal(file, apiKey)
        } catch (e: CancellationException) {
            throw e
        } catch (e: IOException) {
            VirusTotalScanResult.Skipped("Network error: ${e.message ?: "unknown"}")
        } catch (e: Exception) {
            VirusTotalScanResult.Skipped("Scan failed: ${e.message ?: "unknown"}")
        }
    }

    private suspend fun scanInternal(file: File, apiKey: String): VirusTotalScanResult {
        val sha256 = sha256Of(file)

        val lookup = get("$BASE_URL/files/$sha256", apiKey)
        if (lookup.code == 200) {
            val stats = JSONObject(lookup.body)
                .optJSONObject("data")?.optJSONObject("attributes")?.optJSONObject("last_analysis_stats")
                ?: return VirusTotalScanResult.Skipped("No analysis stats returned")
            return toResult(stats)
        }
        if (lookup.code != 404) {
            // 404 means unknown to VirusTotal, so the file is uploaded below
            return VirusTotalScanResult.Skipped(lookupFailureReason(lookup.code))
        }

        val uploadUrl = if (file.length() > DIRECT_UPLOAD_LIMIT) requestLargeUploadUrl(apiKey) else "$BASE_URL/files"
        val analysisId = upload(uploadUrl, file, apiKey)
            ?: return VirusTotalScanResult.Skipped("Upload failed")

        return pollAnalysis(analysisId, apiKey)
    }

    private fun requestLargeUploadUrl(apiKey: String): String? {
        val response = get("$BASE_URL/files/upload_url", apiKey)
        if (response.code != 200) return null
        return JSONObject(response.body).optString("data").takeIf { it.isNotBlank() }
    }

    private fun upload(url: String?, file: File, apiKey: String): String? {
        if (url == null) return null
        val body = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("file", file.name, file.asRequestBody("application/octet-stream".toMediaType()))
            .build()
        val request = Request.Builder()
            .url(url)
            .header("x-apikey", apiKey)
            .post(body)
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) return null
            return JSONObject(response.body?.string().orEmpty())
                .optJSONObject("data")?.optString("id")?.takeIf { it.isNotBlank() }
        }
    }

    private suspend fun pollAnalysis(analysisId: String, apiKey: String): VirusTotalScanResult {
        repeat(MAX_POLLS) {
            delay(POLL_INTERVAL_MS)
            val response = get("$BASE_URL/analyses/$analysisId", apiKey)
            if (response.code != 200) return VirusTotalScanResult.Skipped("Analysis lookup failed (HTTP ${response.code})")
            val attributes = JSONObject(response.body)
                .optJSONObject("data")?.optJSONObject("attributes")
                ?: return VirusTotalScanResult.Skipped("Malformed analysis response")
            if (attributes.optString("status") == "completed") {
                val stats = attributes.optJSONObject("stats")
                    ?: return VirusTotalScanResult.Skipped("No analysis stats returned")
                return toResult(stats)
            }
        }
        return VirusTotalScanResult.Skipped("Analysis did not finish in time")
    }

    private fun lookupFailureReason(code: Int): String = when (code) {
        401, 403 -> "VirusTotal rejected the API key (HTTP $code)"
        429 -> "VirusTotal rate limit reached, try again later"
        else -> "VirusTotal lookup failed (HTTP $code)"
    }

    private fun toResult(stats: JSONObject): VirusTotalScanResult {
        val malicious = stats.optInt("malicious", 0)
        val suspicious = stats.optInt("suspicious", 0)
        return if (malicious + suspicious > 0) {
            VirusTotalScanResult.Detected(malicious, suspicious)
        } else {
            VirusTotalScanResult.Clean
        }
    }

    private class HttpResult(val code: Int, val body: String)

    private fun get(url: String, apiKey: String): HttpResult {
        val request = Request.Builder()
            .url(url)
            .header("x-apikey", apiKey)
            .get()
            .build()
        client.newCall(request).execute().use { response ->
            return HttpResult(response.code, response.body?.string().orEmpty())
        }
    }

    private fun sha256Of(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
