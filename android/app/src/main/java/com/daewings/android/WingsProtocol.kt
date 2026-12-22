package com.daewings.android

import java.net.InetAddress
import java.net.URI

data class PairingInfo(
    val serverUrl: String,
    val token: String,
    val deviceName: String,
    val deviceId: String = "",
)

data class PairValidationResult(
    val allowed: Boolean,
    val info: PairingInfo? = null,
    val reason: String = "",
)

interface TokenKeyValueBackend {
    fun get(key: String): String
    fun put(key: String, value: String)
    fun remove(key: String)
}

data class TokenMigrationResult(
    val migratedToSecure: Boolean,
    val clearedPlaintext: Boolean,
    val requiresRepair: Boolean = false,
)

/** Frozen per-cycle transport & identity context so mid-cycle server switches cannot cross-deliver results. */
data class RequestTarget(
    val serverUrl: String,
    val token: String,
    val deviceId: String,
)

enum class ReportOutcome {
    CONFIRMED,
    RETRYABLE_FAILURE,
    CONFLICT_NEEDS_RECONCILE,
}

data class ActionReportResult(
    val outcome: ReportOutcome,
    val httpCode: Int = 0,
)

data class SanitizedActionPayload(
    val ok: Boolean,
    val resultSummary: String,
    val error: String,
)

data class PendingActionRecord(
    val serverUrl: String,
    val actionId: String,
    val deviceId: String,
    val claimToken: String,
    val ok: Boolean,
    val resultSummary: String,
    val error: String,
    val attemptId: String = "",
    val attemptKey: String = WingsProtocol.attemptKey(actionId, attemptId, claimToken),
    val state: String = WingsProtocol.STATE_PENDING_UPLOAD,
    val attemptCount: Int = 0,
    val lastHttpCode: Int = 0,
    val createdAtMs: Long = 0L,
    val updatedAtMs: Long = 0L,
)

data class ClaimedActionItem(
    val actionId: String,
    val claimToken: String,
    val actionKind: String,
    val targetApp: String,
    val payloadJson: String,
    val attemptId: String = "",
)

interface ActionResultQueueStorage {
    fun listPendingUpload(serverUrl: String): List<PendingActionRecord>
    fun knownAttemptKeys(serverUrl: String): Set<String>
    fun upsert(record: PendingActionRecord)
    fun markConfirmed(serverUrl: String, actionId: String, attemptKey: String)
    fun markRetryAttempt(serverUrl: String, actionId: String, attemptKey: String, httpCode: Int, updatedAtMs: Long)
    fun markConflict(serverUrl: String, actionId: String, attemptKey: String, httpCode: Int, updatedAtMs: Long)
}

object WingsProtocol {
    const val MAX_RESULT_SUMMARY_CHARS = 500
    const val MAX_ERROR_CHARS = 300
    const val MAX_SHARE_TITLE_CHARS = 200
    const val MAX_SHARE_TEXT_CHARS = 32_000
    const val MAX_SHARE_URL_CHARS = 1_000
    const val MAX_SHARE_SOURCE_APP_CHARS = 60
    const val MAX_NOTIF_DEVICE_ID_CHARS = 64
    const val MAX_NOTIF_APP_PACKAGE_CHARS = 120
    const val MAX_NOTIF_APP_LABEL_CHARS = 48
    const val MAX_NOTIF_TITLE_CHARS = 160
    const val MAX_NOTIF_BODY_CHARS = 400
    const val STATE_PENDING_UPLOAD = "PENDING_UPLOAD"
    const val STATE_CONFLICT = "CONFLICT_NEEDS_RECONCILE"

    /** Unicode code-point length matching Python `len(str)` even for supplementary emoji / surrogate pairs (`P2`). */
    fun codePointCount(text: String): Int = text.codePointCount(0, text.length)

    /** Safe Unicode code-point prefix truncation that never splits UTF-16 surrogate pairs (`P2`). */
    fun takeCodePoints(text: String, maxCodePoints: Int): String {
        if (maxCodePoints <= 0 || text.isEmpty()) return ""
        if (codePointCount(text) <= maxCodePoints) return text
        val endIndex = text.offsetByCodePoints(0, maxCodePoints)
        return text.substring(0, endIndex)
    }

    val DEFAULT_WHITELIST_PACKAGES = setOf(
        "com.ss.android.lark",        // 飞书
        "com.tencent.wework",         // 企业微信
        "com.alibaba.android.rimet",  // 钉钉
        "com.tencent.mm",             // 微信
        "com.google.android.calendar",
        "com.android.calendar",
    )

    fun parsePairUri(rawUri: String): PairingInfo? {
        return try {
            val uri = URI(rawUri.trim())
            if (!"daewings".equals(uri.scheme, ignoreCase = true) || !"pair".equals(uri.host, ignoreCase = true)) {
                return null
            }
            val params = mutableMapOf<String, String>()
            (uri.rawQuery ?: "").split("&").forEach { pair ->
                val idx = pair.indexOf('=')
                if (idx > 0) {
                    val k = java.net.URLDecoder.decode(pair.substring(0, idx), "UTF-8")
                    val v = java.net.URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                    params[k] = v
                }
            }
            val server = (params["server"] ?: "").trim().trimEnd('/')
            val token = (params["token"] ?: "").trim()
            val name = (params["name"] ?: "我的安卓手机").trim().ifEmpty { "我的安卓手机" }
            val devId = (params["device_id"] ?: "").trim()
            if (server.isEmpty() || token.isEmpty()) return null
            PairingInfo(serverUrl = server, token = token, deviceName = name, deviceId = devId)
        } catch (_: Exception) {
            null
        }
    }

    /** Validate a `daewings://pair` deep link before prompting the user for explicit confirmation. */
    fun validatePairUri(rawUri: String): PairValidationResult {
        val parsed = parsePairUri(rawUri)
            ?: return PairValidationResult(allowed = false, info = null, reason = "invalid_pair_uri")
        if (!isAllowedServerUrl(parsed.serverUrl)) {
            return PairValidationResult(allowed = false, info = null, reason = "disallowed_server_url")
        }
        return PairValidationResult(allowed = true, info = parsed, reason = "ok")
    }

    /** Apply a validated pairing update strictly when the user explicitly confirms; cancel leaves state untouched. */
    fun applyPairingDecision(
        confirmed: Boolean,
        info: PairingInfo,
        applyFn: (PairingInfo) -> Unit,
    ): Boolean {
        if (!confirmed || info.token.isBlank() || !isAllowedServerUrl(info.serverUrl)) return false
        applyFn(info)
        return true
    }

    /** Migrate legacy plaintext token into encrypted storage and always remove plaintext residue. */
    fun migratePlaintextToken(
        plainStore: TokenKeyValueBackend,
        secureStore: TokenKeyValueBackend?,
        key: String = "device_token",
    ): TokenMigrationResult {
        val legacy = try {
            plainStore.get(key).trim()
        } catch (_: Exception) {
            ""
        }
        if (legacy.isEmpty()) {
            return TokenMigrationResult(migratedToSecure = false, clearedPlaintext = false, requiresRepair = false)
        }
        var migrated = false
        if (secureStore != null) {
            try {
                if (secureStore.get(key).trim().isEmpty()) {
                    secureStore.put(key, legacy)
                }
                migrated = true
            } catch (_: Exception) {
                // Smoothly degrade to re-pairing without crashing or retaining plaintext on disk.
                migrated = false
            }
        }
        var cleared = false
        try {
            plainStore.remove(key)
            cleared = true
        } catch (_: Exception) {
            cleared = false
        }
        return TokenMigrationResult(
            migratedToSecure = migrated,
            clearedPlaintext = cleared,
            requiresRepair = !migrated,
        )
    }

    private fun parseIpv4Octets(host: String): IntArray? {
        val parts = host.split(".")
        if (parts.size != 4) return null
        val octets = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
            val num = part.toIntOrNull() ?: return null
            if (num !in 0..255) return null
            octets[i] = num
        }
        return octets
    }

    private fun isControlledLocalDomain(host: String): Boolean {
        val suffixes = arrayOf(".local", ".lan", ".home.arpa", ".ts.net")
        for (suffix in suffixes) {
            if (host.endsWith(suffix) && host.length > suffix.length) {
                val prefix = host.substring(0, host.length - suffix.length)
                if (prefix.isNotEmpty() && !prefix.startsWith(".") && !prefix.endsWith(".")) {
                    return prefix.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' }
                }
            }
        }
        return false
    }

    /**
     * Enforce transport & address policy aligned with `network_security_config.xml`:
     * - Reject non-http(s) schemes, missing host, embedded credentials (`userinfo`), or invalid ports.
     * - Permit `https://` to any valid host.
     * - Permit cleartext `http://` strictly for loopback (`127.0.0.0/8`, `localhost`, `::1`, `10.0.2.2`),
     *   RFC1918 LAN (`10/8`, `172.16/12`, `192.168/16`), Tailscale CGNAT (`100.64.0.0/10`),
     *   or controlled local/mesh domains (`.local`, `.lan`, `.home.arpa`, `.ts.net`).
     */
    fun isAllowedServerUrl(rawUrl: String): Boolean {
        return try {
            val trimmed = rawUrl.trim()
            if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 }) return false
            val uri = URI(trimmed)
            val scheme = (uri.scheme ?: "").lowercase()
            if (scheme != "https" && scheme != "http") return false
            if (uri.userInfo != null) return false
            if (uri.port != -1 && uri.port !in 1..65535) return false
            val rawHost = (uri.host ?: "").trim().lowercase()
            val host = rawHost.removePrefix("[").removeSuffix("]")
            if (host.isEmpty()) return false
            if (scheme == "https") return true
            if (host == "localhost" || host == "10.0.2.2" || host == "::1") return true
            if (isControlledLocalDomain(host)) return true
            val octets = parseIpv4Octets(host)
            if (octets != null) {
                val b0 = octets[0]
                val b1 = octets[1]
                val isLoopback = b0 == 127
                val isRfc1918 = b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
                val isTailscaleCgnat = b0 == 100 && b1 in 64..127
                return isLoopback || isRfc1918 || isTailscaleCgnat
            }
            // Also recognize IPv6 loopback literal forms without performing public DNS lookups.
            if (host.contains(":")) {
                return InetAddress.getByName(host).isLoopbackAddress
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    fun shouldCaptureNotification(
        packageName: String,
        whitelistCsv: String,
        title: String,
        text: String,
        isOngoing: Boolean,
    ): Boolean {
        if (isOngoing) return false
        val allowed = parseWhitelist(whitelistCsv)
        if (!allowed.contains(packageName.trim())) return false
        return codePointCount(title.trim() + text.trim()) >= 4
    }

    fun parseWhitelist(csv: String): Set<String> {
        val parsed = csv.split(",", "\n", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()
        return parsed.ifEmpty { DEFAULT_WHITELIST_PACKAGES }
    }

    /** Enforce client-server wire bounds so valid screen summaries never fail HTTP 422 validation. */
    fun sanitizeActionResult(
        ok: Boolean,
        resultSummary: String,
        error: String,
    ): SanitizedActionPayload {
        val cleanSummary = if (ok) takeCodePoints(resultSummary.trim(), MAX_RESULT_SUMMARY_CHARS) else ""
        val cleanError = if (!ok) takeCodePoints(error.trim(), MAX_ERROR_CHARS) else ""
        return SanitizedActionPayload(
            ok = ok,
            resultSummary = cleanSummary,
            error = cleanError,
        )
    }

    /** Distinguish confirmed 2xx, transient retryable failures, and permanent conflicts needing reconcile. */
    fun classifyReportHttpStatus(httpCode: Int): ReportOutcome {
        return when {
            httpCode in 200..299 -> ReportOutcome.CONFIRMED
            httpCode == 0 || httpCode == 408 || httpCode == 429 || httpCode == 401 || httpCode == 403 || httpCode >= 500 ->
                ReportOutcome.RETRYABLE_FAILURE
            httpCode in 400..499 -> ReportOutcome.CONFLICT_NEEDS_RECONCILE
            else -> ReportOutcome.RETRYABLE_FAILURE
        }
    }

    /** Canonical per-attempt identity key separating business action_id from owner-reapproved attempts. */
    fun attemptKey(actionId: String, attemptId: String, claimToken: String): String {
        val cleanAtt = attemptId.trim()
        if (cleanAtt.isNotEmpty()) return cleanAtt
        val cleanTok = claimToken.trim()
        if (cleanTok.isNotEmpty()) return "${actionId.trim()}:$cleanTok"
        return "${actionId.trim()}:att1"
    }

    /** Preserve the original claiming device_id on queued result retries even after re-pairing. */
    fun resolveReportDeviceId(recordDeviceId: String, targetDeviceId: String): String {
        val original = recordDeviceId.trim()
        if (original.isNotEmpty()) return original
        return targetDeviceId.trim()
    }

    /** Verify current foreground app matches the user-approved targetApp before UI inspection/mutation. */
    fun matchesTargetApp(
        foregroundPackage: String,
        foregroundLabel: String,
        requestedTargetApp: String,
    ): Boolean {
        val req = requestedTargetApp.trim()
        if (req.isEmpty()) return false
        val fgPkg = foregroundPackage.trim()
        val fgLbl = foregroundLabel.trim()
        if (fgPkg.isEmpty() && fgLbl.isEmpty()) return false
        return fgPkg.equals(req, ignoreCase = true) || fgLbl.equals(req, ignoreCase = true)
    }
}

/**
 * Pure-JVM authoritative action delivery coordinator shared by WingsAccessibilityService and unit tests.
 * Guarantees: flush server-scoped queue first, persist locally before network report, never re-execute
 * an already-executed attemptKey (while allowing explicit owner REAPPROVE new attempt_id), preserve
 * conflicts for audit, and isolate queues by serverUrl.
 */
class ActionDeliveryCoordinator(private val storage: ActionResultQueueStorage) {
    fun flushPending(
        serverUrl: String,
        reportFn: (PendingActionRecord) -> ActionReportResult,
        nowMs: () -> Long = { System.currentTimeMillis() },
    ): Set<String> {
        val pending = storage.listPendingUpload(serverUrl)
        for (rec in pending) {
            if (rec.actionId.isBlank()) continue
            val res = reportFn(rec)
            when (res.outcome) {
                ReportOutcome.CONFIRMED -> storage.markConfirmed(serverUrl, rec.actionId, rec.attemptKey)
                ReportOutcome.CONFLICT_NEEDS_RECONCILE ->
                    storage.markConflict(serverUrl, rec.actionId, rec.attemptKey, res.httpCode, nowMs())
                ReportOutcome.RETRYABLE_FAILURE ->
                    storage.markRetryAttempt(serverUrl, rec.actionId, rec.attemptKey, res.httpCode, nowMs())
            }
        }
        return storage.knownAttemptKeys(serverUrl)
    }

    fun processCycle(
        serverUrl: String,
        deviceId: String,
        claimFn: (String) -> List<ClaimedActionItem>,
        executeFn: (ClaimedActionItem) -> Pair<Boolean, String>,
        reportFn: (PendingActionRecord) -> ActionReportResult,
        nowMs: () -> Long = { System.currentTimeMillis() },
    ) {
        val knownKeys = flushPending(serverUrl, reportFn, nowMs).toMutableSet()
        val claimed = claimFn(deviceId)
        for (item in claimed) {
            if (item.actionId.isBlank()) continue
            val attKey = WingsProtocol.attemptKey(item.actionId, item.attemptId, item.claimToken)
            if (attKey in knownKeys) continue
            val (ok, rawSummary) = executeFn(item)
            val sanitized = WingsProtocol.sanitizeActionResult(
                ok = ok,
                resultSummary = if (ok) rawSummary else "",
                error = if (ok) "" else rawSummary,
            )
            val ts = nowMs()
            val record = PendingActionRecord(
                serverUrl = serverUrl,
                actionId = item.actionId,
                deviceId = deviceId,
                claimToken = item.claimToken,
                ok = sanitized.ok,
                resultSummary = sanitized.resultSummary,
                error = sanitized.error,
                attemptId = item.attemptId,
                attemptKey = attKey,
                state = WingsProtocol.STATE_PENDING_UPLOAD,
                attemptCount = 0,
                lastHttpCode = 0,
                createdAtMs = ts,
                updatedAtMs = ts,
            )
            // Persist locally BEFORE uploading so crashes/timeouts only retry delivery, never UI execution
            storage.upsert(record)
            knownKeys.add(attKey)

            val res = reportFn(record)
            when (res.outcome) {
                ReportOutcome.CONFIRMED -> storage.markConfirmed(serverUrl, record.actionId, record.attemptKey)
                ReportOutcome.CONFLICT_NEEDS_RECONCILE ->
                    storage.markConflict(serverUrl, record.actionId, record.attemptKey, res.httpCode, nowMs())
                ReportOutcome.RETRYABLE_FAILURE ->
                    storage.markRetryAttempt(serverUrl, record.actionId, record.attemptKey, res.httpCode, nowMs())
            }
        }
    }
}
