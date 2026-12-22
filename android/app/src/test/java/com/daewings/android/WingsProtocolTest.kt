package com.daewings.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WingsProtocolTest {
    private class InMemoryQueueStore : ActionResultQueueStorage {
        val rows = linkedMapOf<Triple<String, String, String>, PendingActionRecord>()

        override fun listPendingUpload(serverUrl: String): List<PendingActionRecord> =
            rows.values.filter { it.serverUrl == serverUrl && it.state == WingsProtocol.STATE_PENDING_UPLOAD }

        override fun knownAttemptKeys(serverUrl: String): Set<String> =
            rows.values.filter { it.serverUrl == serverUrl }.map { it.attemptKey }.toSet()

        override fun upsert(record: PendingActionRecord) {
            rows[Triple(record.serverUrl, record.actionId, record.attemptKey)] = record
        }

        override fun markConfirmed(serverUrl: String, actionId: String, attemptKey: String) {
            rows.remove(Triple(serverUrl, actionId, attemptKey))
        }

        override fun markRetryAttempt(
            serverUrl: String,
            actionId: String,
            attemptKey: String,
            httpCode: Int,
            updatedAtMs: Long,
        ) {
            val k = Triple(serverUrl, actionId, attemptKey)
            val cur = rows[k] ?: return
            rows[k] = cur.copy(
                attemptCount = cur.attemptCount + 1,
                lastHttpCode = httpCode,
                updatedAtMs = updatedAtMs,
            )
        }

        override fun markConflict(
            serverUrl: String,
            actionId: String,
            attemptKey: String,
            httpCode: Int,
            updatedAtMs: Long,
        ) {
            val k = Triple(serverUrl, actionId, attemptKey)
            val cur = rows[k] ?: return
            rows[k] = cur.copy(
                state = WingsProtocol.STATE_CONFLICT,
                attemptCount = cur.attemptCount + 1,
                lastHttpCode = httpCode,
                updatedAtMs = updatedAtMs,
            )
        }
    }

    @Test
    fun parsePairUriValidatesSchemeAndParams() {
        val parsed = WingsProtocol.parsePairUri(
            "daewings://pair?server=http%3A%2F%2F100.88.1.5%3A13475&token=dwdev_abc123&name=Pixel9&device_id=dev_pixel9"
        )
        assertNotNull(parsed)
        assertEquals("http://100.88.1.5:13475", parsed?.serverUrl)
        assertEquals("dwdev_abc123", parsed?.token)
        assertEquals("Pixel9", parsed?.deviceName)
        assertEquals("dev_pixel9", parsed?.deviceId)

        assertNull(WingsProtocol.parsePairUri("https://evil.example/pair?token=x"))
    }

    @Test
    fun serverUrlPolicyAllowsTailscaleAndLanButBlocksPublicHttp() {
        assertTrue(WingsProtocol.isAllowedServerUrl("http://100.64.12.34:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://192.168.1.20:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://127.0.0.1:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://localhost:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://[::1]:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://mac.local:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://box.tailnet.ts.net:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("https://wings.tailnet.ts.net"))
        assertFalse(WingsProtocol.isAllowedServerUrl("http://93.184.216.34:13475"))
        assertFalse(WingsProtocol.isAllowedServerUrl("http://example.com:13475"))
        assertFalse(WingsProtocol.isAllowedServerUrl("http://169.254.169.254/latest/meta-data"))
        assertFalse(WingsProtocol.isAllowedServerUrl("http://0.0.0.0:13475"))
        assertFalse(WingsProtocol.isAllowedServerUrl("file:///etc/passwd"))
        assertFalse(WingsProtocol.isAllowedServerUrl("javascript:alert(1)"))
        assertFalse(WingsProtocol.isAllowedServerUrl("https://user:pass@wings.tailnet.ts.net"))
    }

    @Test
    fun notificationCaptureRespectsWhitelistAndNoiseFilter() {
        assertTrue(
            WingsProtocol.shouldCaptureNotification(
                packageName = "com.ss.android.lark",
                whitelistCsv = "com.ss.android.lark,com.tencent.wework",
                title = "李明",
                text = "下午三点评审纪要麻烦确认",
                isOngoing = false,
            )
        )
        assertFalse(
            WingsProtocol.shouldCaptureNotification(
                packageName = "com.random.game",
                whitelistCsv = "com.ss.android.lark",
                title = "游戏体力已满",
                text = "快来领取奖励",
                isOngoing = false,
            )
        )
        assertFalse(
            WingsProtocol.shouldCaptureNotification(
                packageName = "com.ss.android.lark",
                whitelistCsv = "com.ss.android.lark",
                title = "ok",
                text = "",
                isOngoing = false,
            )
        )
    }

    @Test
    fun sanitizeActionResultAndHttpStatusClassificationStayAlignedWithServer() {
        val longScreen = "屏幕内容".repeat(200)
        val okPayload = WingsProtocol.sanitizeActionResult(ok = true, resultSummary = longScreen, error = "ignored")
        assertTrue(okPayload.ok)
        assertEquals(WingsProtocol.MAX_RESULT_SUMMARY_CHARS, okPayload.resultSummary.length)
        assertEquals("", okPayload.error)

        val errPayload = WingsProtocol.sanitizeActionResult(ok = false, resultSummary = "ignored", error = "E".repeat(500))
        assertFalse(errPayload.ok)
        assertEquals("", errPayload.resultSummary)
        assertEquals(WingsProtocol.MAX_ERROR_CHARS, errPayload.error.length)

        assertEquals(ReportOutcome.CONFIRMED, WingsProtocol.classifyReportHttpStatus(200))
        assertEquals(ReportOutcome.RETRYABLE_FAILURE, WingsProtocol.classifyReportHttpStatus(0))
        assertEquals(ReportOutcome.RETRYABLE_FAILURE, WingsProtocol.classifyReportHttpStatus(503))
        assertEquals(ReportOutcome.RETRYABLE_FAILURE, WingsProtocol.classifyReportHttpStatus(429))
        assertEquals(ReportOutcome.CONFLICT_NEEDS_RECONCILE, WingsProtocol.classifyReportHttpStatus(404))
        assertEquals(ReportOutcome.CONFLICT_NEEDS_RECONCILE, WingsProtocol.classifyReportHttpStatus(409))
        assertEquals(ReportOutcome.CONFLICT_NEEDS_RECONCILE, WingsProtocol.classifyReportHttpStatus(422))
    }

    @Test
    fun actionDeliveryCoordinatorRetriesWithoutReexecutionIsolatesServersAndUnblocksExplicitReapprove() {
        val memStore = InMemoryQueueStore()
        val rows = memStore.rows

        val coordinator = ActionDeliveryCoordinator(memStore)
        var execCount = 0
        val att1 = ClaimedActionItem("mact_1", "mclaim_1", "tap_text", "WeChat", "{\"text\":\"Send\"}", "mact_1:att1")

        // Cycle 1: network times out after execution -> persisted locally under attempt 1, NOT lost
        coordinator.processCycle(
            serverUrl = "http://127.0.0.1:13475",
            deviceId = "dev_phone1",
            claimFn = { listOf(att1) },
            executeFn = {
                execCount += 1
                true to "ok"
            },
            reportFn = { ActionReportResult(ReportOutcome.RETRYABLE_FAILURE, 503) },
        )
        assertEquals(1, execCount)
        assertEquals(1, memStore.listPendingUpload("http://127.0.0.1:13475").size)

        // Switching to another server does NOT leak server A's pending results
        val reportedServers = mutableListOf<String>()
        coordinator.processCycle(
            serverUrl = "http://100.88.1.5:13475",
            deviceId = "dev_phone1",
            claimFn = { emptyList() },
            executeFn = { error("should not execute") },
            reportFn = { rec ->
                reportedServers.add(rec.serverUrl)
                ActionReportResult(ReportOutcome.CONFIRMED, 200)
            },
        )
        assertTrue(reportedServers.isEmpty())
        assertEquals(1, memStore.listPendingUpload("http://127.0.0.1:13475").size)

        // Cycle 2 on Server A: att1 conflicts with 409 (preserved as CONFLICT) and NEVER re-executes att1!
        coordinator.processCycle(
            serverUrl = "http://127.0.0.1:13475",
            deviceId = "dev_phone1",
            claimFn = { listOf(att1) },
            executeFn = {
                execCount += 1
                true to "should never happen"
            },
            reportFn = { ActionReportResult(ReportOutcome.CONFLICT_NEEDS_RECONCILE, 409) },
        )
        assertEquals(1, execCount)
        assertTrue(memStore.listPendingUpload("http://127.0.0.1:13475").isEmpty())
        assertEquals(WingsProtocol.STATE_CONFLICT, rows[Triple("http://127.0.0.1:13475", "mact_1", "mact_1:att1")]?.state)

        // Cycle 3: Owner explicitly REAPPROVEs mact_1 -> server issues brand-new attempt_id "mact_1:att2"!
        // Client executes att2 ONCE without deadlocking on att1's old conflict record.
        val att2 = ClaimedActionItem("mact_1", "mclaim_2", "tap_text", "WeChat", "{\"text\":\"Send\"}", "mact_1:att2")
        coordinator.processCycle(
            serverUrl = "http://127.0.0.1:13475",
            deviceId = "dev_phone1",
            claimFn = { listOf(att2) },
            executeFn = {
                execCount += 1
                true to "executed_att2"
            },
            reportFn = { ActionReportResult(ReportOutcome.CONFIRMED, 200) },
        )
        assertEquals(2, execCount)
        assertTrue("mact_1:att1" in memStore.knownAttemptKeys("http://127.0.0.1:13475"))

        // Target app foreground verification guard
        assertTrue(WingsProtocol.matchesTargetApp("com.tencent.mm", "微信", "微信"))
        assertTrue(WingsProtocol.matchesTargetApp("com.tencent.mm", "微信", "com.tencent.mm"))
        assertFalse(WingsProtocol.matchesTargetApp("com.android.settings", "设置", "微信"))

        // Queue supports > 60 pending results without silent 50-item truncation
        val batch = (1..65).map { idx ->
            ClaimedActionItem("mact_bulk_$idx", "tok_$idx", "read_screen_summary", "Notes", "{}", "mact_bulk_$idx:att1")
        }
        coordinator.processCycle(
            serverUrl = "http://100.88.1.5:13475",
            deviceId = "dev_phone1",
            claimFn = { batch },
            executeFn = { true to "ok" },
            reportFn = { ActionReportResult(ReportOutcome.RETRYABLE_FAILURE, 0) },
        )
        assertEquals(65, memStore.listPendingUpload("http://100.88.1.5:13475").size)

        // Re-pairing continuity: offline result claimed by dev_old preserves dev_old on flush
        // even after phone re-pairs to dev_new on the same server!
        assertEquals("dev_old", WingsProtocol.resolveReportDeviceId("dev_old", "dev_new"))
        assertEquals("dev_new", WingsProtocol.resolveReportDeviceId("", "dev_new"))
        val repairStore = InMemoryQueueStore()
        val repairCoord = ActionDeliveryCoordinator(repairStore)
        val reportedDeviceIds = mutableListOf<String>()
        repairCoord.processCycle(
            serverUrl = "http://100.88.1.9:13475",
            deviceId = "dev_old",
            claimFn = { listOf(ClaimedActionItem("mact_repair", "tok_old", "read_screen_summary", "Notes", "{}", "mact_repair:att1")) },
            executeFn = { true to "offline ok" },
            reportFn = { ActionReportResult(ReportOutcome.RETRYABLE_FAILURE, 0) },
        )
        // Phone re-pairs on same server -> active deviceId becomes dev_new
        repairCoord.processCycle(
            serverUrl = "http://100.88.1.9:13475",
            deviceId = "dev_new",
            claimFn = { emptyList() },
            executeFn = { true to "should_not_run" },
            reportFn = { rec ->
                reportedDeviceIds.add(WingsProtocol.resolveReportDeviceId(rec.deviceId, "dev_new"))
                ActionReportResult(ReportOutcome.CONFIRMED, 200)
            },
        )
        assertEquals(listOf("dev_old"), reportedDeviceIds)
        assertEquals(0, repairStore.listPendingUpload("http://100.88.1.9:13475").size)

        // Unicode code-point counting & truncation matches Python len(str) without splitting UTF-16 surrogates
        val emoji = "\uD83D\uDE00" // U+1F600 (2 UTF-16 chars, 1 Unicode code point)
        assertEquals(3, WingsProtocol.codePointCount(emoji + "a" + emoji))
        val cut = WingsProtocol.takeCodePoints(emoji + emoji + emoji, 2)
        assertEquals(emoji + emoji, cut)
        assertEquals(2, WingsProtocol.codePointCount(cut))
        assertFalse(Character.isHighSurrogate(cut.last()))
        val sanitizedEmoji = WingsProtocol.sanitizeActionResult(true, emoji.repeat(510), "")
        assertEquals(500, WingsProtocol.codePointCount(sanitizedEmoji.resultSummary))
    }

    private class MapTokenBackend(
        initial: Map<String, String> = emptyMap(),
        private val failOnPut: Boolean = false,
    ) : TokenKeyValueBackend {
        val data = initial.toMutableMap()
        override fun get(key: String): String = data[key] ?: ""
        override fun put(key: String, value: String) {
            if (failOnPut) throw IllegalStateException("keystore unavailable")
            data[key] = value
        }
        override fun remove(key: String) {
            data.remove(key)
        }
    }

    @Test
    fun deepLinkPairingRequiresExplicitConfirmationAndRejectsDisallowedTargets() {
        val bad = WingsProtocol.validatePairUri(
            "daewings://pair?server=http%3A%2F%2F93.184.216.34%3A13475&token=dwdev_evil&name=Evil"
        )
        assertFalse(bad.allowed)
        assertNull(bad.info)
        assertEquals("disallowed_server_url", bad.reason)

        val badScheme = WingsProtocol.validatePairUri(
            "daewings://pair?server=file%3A%2F%2F%2Fetc%2Fpasswd&token=dwdev_evil&name=Evil"
        )
        assertFalse(badScheme.allowed)
        assertNull(badScheme.info)
        assertEquals("disallowed_server_url", badScheme.reason)

        val good = WingsProtocol.validatePairUri(
            "daewings://pair?server=https%3A%2F%2Fwings.tailnet.ts.net&token=dwdev_valid123&name=Pixel&device_id=dev_1"
        )
        assertTrue(good.allowed)
        assertNotNull(good.info)

        var appliedServer = "http://127.0.0.1:13475"
        var appliedToken = ""
        val cancelled = WingsProtocol.applyPairingDecision(confirmed = false, info = good.info!!) { info ->
            appliedServer = info.serverUrl
            appliedToken = info.token
        }
        assertFalse(cancelled)
        assertEquals("http://127.0.0.1:13475", appliedServer)
        assertEquals("", appliedToken)

        val disallowedConfirmed = WingsProtocol.applyPairingDecision(
            confirmed = true,
            info = PairingInfo(serverUrl = "http://93.184.216.34:13475", token = "dwdev_evil", deviceName = "Evil"),
        ) { info ->
            appliedServer = info.serverUrl
            appliedToken = info.token
        }
        assertFalse(disallowedConfirmed)
        assertEquals("http://127.0.0.1:13475", appliedServer)
        assertEquals("", appliedToken)

        val confirmed = WingsProtocol.applyPairingDecision(confirmed = true, info = good.info!!) { info ->
            appliedServer = info.serverUrl
            appliedToken = info.token
        }
        assertTrue(confirmed)
        assertEquals("https://wings.tailnet.ts.net", appliedServer)
        assertEquals("dwdev_valid123", appliedToken)
    }

    @Test
    fun legacyPlaintextTokenMigratesToEncryptedStoreAndNeverRemainsInPlainPrefs() {
        val plain = MapTokenBackend(mapOf("device_token" to "dwdev_legacy_secret"))
        val secure = MapTokenBackend()
        val ok = WingsProtocol.migratePlaintextToken(plainStore = plain, secureStore = secure)
        assertTrue(ok.migratedToSecure)
        assertTrue(ok.clearedPlaintext)
        assertFalse(ok.requiresRepair)
        assertEquals("", plain.get("device_token"))
        assertEquals("dwdev_legacy_secret", secure.get("device_token"))

        // Degraded/corrupted encrypted store: must not crash, must erase plaintext residue, and require re-pair
        val plain2 = MapTokenBackend(mapOf("device_token" to "dwdev_legacy_2"))
        val broken = MapTokenBackend(failOnPut = true)
        val degraded = WingsProtocol.migratePlaintextToken(plainStore = plain2, secureStore = broken)
        assertFalse(degraded.migratedToSecure)
        assertTrue(degraded.clearedPlaintext)
        assertTrue(degraded.requiresRepair)
        assertEquals("", plain2.get("device_token"))

        // Unavailable keystore (null secureStore): must erase plaintext and degrade to re-pair
        val plain3 = MapTokenBackend(mapOf("device_token" to "dwdev_legacy_3"))
        val unavailable = WingsProtocol.migratePlaintextToken(plainStore = plain3, secureStore = null)
        assertFalse(unavailable.migratedToSecure)
        assertTrue(unavailable.clearedPlaintext)
        assertTrue(unavailable.requiresRepair)
        assertEquals("", plain3.get("device_token"))
    }
}
