package com.daewings.android

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class WingsApiClient(private val store: PrefsStore) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .build()

    private val jsonType = "application/json; charset=utf-8".toMediaType()

    private fun baseUrl(): String {
        val url = store.activeBaseUrl()
        require(WingsProtocol.isAllowedServerUrl(url)) {
            "仅支持本机内核、HTTPS 或局域网 / Tailscale 内网 HTTP 地址"
        }
        return url
    }

    private fun buildRequest(path: String, target: RequestTarget? = null): Request.Builder {
        val url = target?.serverUrl?.also {
            require(WingsProtocol.isAllowedServerUrl(it)) {
                "仅支持本机内核、HTTPS 或局域网 / Tailscale 内网 HTTP 地址"
            }
        } ?: baseUrl()
        val token = target?.token ?: store.activeToken()
        val builder = Request.Builder().url(url + path)
        if (token.isNotBlank()) {
            builder.header("Authorization", "Bearer $token")
        }
        return builder
    }

    fun getStatus(): JSONObject? {
        return try {
            val req = buildRequest("/api/dots/mobile/status").get().build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                JSONObject(resp.body?.string() ?: "{}")
            }
        } catch (_: Exception) {
            null
        }
    }

    fun postShare(
        title: String,
        text: String,
        url: String,
        sourceApp: String,
        autoChat: Boolean = true,
        clientShareId: String = "",
    ): Boolean {
        return try {
            val trimmedText = text.trim()
            val textCodePoints = WingsProtocol.codePointCount(trimmedText)
            val boundedText = if (textCodePoints > WingsProtocol.MAX_SHARE_TEXT_CHARS) {
                val notice = "\n\n[已截断：原文共 $textCodePoints 字，超过单次文本上限仅保留前 ${WingsProtocol.MAX_SHARE_TEXT_CHARS} 字]"
                val keep = (WingsProtocol.MAX_SHARE_TEXT_CHARS - WingsProtocol.codePointCount(notice)).coerceAtLeast(0)
                WingsProtocol.takeCodePoints(trimmedText, keep) + notice
            } else {
                trimmedText
            }
            val payload = JSONObject()
                .put("title", WingsProtocol.takeCodePoints(title.trim(), WingsProtocol.MAX_SHARE_TITLE_CHARS))
                .put("text", boundedText)
                .put("url", WingsProtocol.takeCodePoints(url.trim(), WingsProtocol.MAX_SHARE_URL_CHARS))
                .put("source_app", WingsProtocol.takeCodePoints(sourceApp.trim(), WingsProtocol.MAX_SHARE_SOURCE_APP_CHARS))
                .put("auto_chat", autoChat)
            val cleanShareId = WingsProtocol.takeCodePoints(clientShareId.trim(), 120)
            if (cleanShareId.isNotEmpty()) {
                payload.put("client_share_id", cleanShareId)
            }
            val req = buildRequest("/api/dots/mobile/share")
                .post(payload.toString().toRequestBody(jsonType))
                .build()
            client.newCall(req).execute().use { it.isSuccessful }
        } catch (_: Exception) {
            false
        }
    }

    fun postNotification(
        appPackage: String,
        appLabel: String,
        title: String,
        body: String,
    ): Boolean {
        return try {
            val payload = JSONObject()
                .put("device_id", WingsProtocol.takeCodePoints(store.effectiveDeviceId().trim(), WingsProtocol.MAX_NOTIF_DEVICE_ID_CHARS))
                .put("app_package", WingsProtocol.takeCodePoints(appPackage.trim(), WingsProtocol.MAX_NOTIF_APP_PACKAGE_CHARS))
                .put("app_label", WingsProtocol.takeCodePoints(appLabel.trim(), WingsProtocol.MAX_NOTIF_APP_LABEL_CHARS))
                .put("title", WingsProtocol.takeCodePoints(title.trim(), WingsProtocol.MAX_NOTIF_TITLE_CHARS))
                .put("body", WingsProtocol.takeCodePoints(body.trim(), WingsProtocol.MAX_NOTIF_BODY_CHARS))
            val req = buildRequest("/api/dots/mobile/notifications")
                .post(payload.toString().toRequestBody(jsonType))
                .build()
            client.newCall(req).execute().use { it.isSuccessful }
        } catch (_: Exception) {
            false
        }
    }

    fun claimApprovedActions(
        deviceId: String,
        limit: Int = 4,
        leaseSec: Int = 90,
        target: RequestTarget? = null,
    ): JSONArray {
        return try {
            val payload = JSONObject()
                .put("device_id", target?.deviceId ?: deviceId)
                .put("limit", limit)
                .put("lease_sec", leaseSec)
            val req = buildRequest("/api/dots/mobile/actions/claim", target)
                .post(payload.toString().toRequestBody(jsonType))
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return JSONArray()
                val obj = JSONObject(resp.body?.string() ?: "{}")
                obj.optJSONArray("actions") ?: JSONArray()
            }
        } catch (_: Exception) {
            JSONArray()
        }
    }

    fun reportActionResult(
        actionId: String,
        ok: Boolean,
        resultSummary: String,
        error: String = "",
        claimToken: String = "",
        deviceId: String = "",
        attemptId: String = "",
        target: RequestTarget? = null,
    ): ActionReportResult {
        return try {
            val clean = WingsProtocol.sanitizeActionResult(
                ok = ok,
                resultSummary = resultSummary,
                error = error,
            )
            val reportDeviceId = WingsProtocol.resolveReportDeviceId(
                recordDeviceId = deviceId,
                targetDeviceId = target?.deviceId ?: "",
            )
            val payload = JSONObject()
                .put("ok", clean.ok)
                .put("result_summary", clean.resultSummary)
                .put("error", clean.error)
                .put("claim_token", claimToken)
                .put("device_id", reportDeviceId)
                .put("attempt_id", attemptId)
            val req = buildRequest("/api/dots/mobile/actions/$actionId/result", target)
                .post(payload.toString().toRequestBody(jsonType))
                .build()
            client.newCall(req).execute().use { resp ->
                ActionReportResult(
                    outcome = WingsProtocol.classifyReportHttpStatus(resp.code),
                    httpCode = resp.code,
                )
            }
        } catch (_: Exception) {
            ActionReportResult(outcome = ReportOutcome.RETRYABLE_FAILURE, httpCode = 0)
        }
    }
}
