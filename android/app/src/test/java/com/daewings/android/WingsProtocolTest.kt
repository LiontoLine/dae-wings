package com.daewings.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WingsProtocolTest {
    @Test
    fun parsePairUriValidatesSchemeAndParams() {
        val parsed = WingsProtocol.parsePairUri(
            "daewings://pair?server=http%3A%2F%2F100.88.1.5%3A13475&token=dwdev_abc123&name=Pixel9"
        )
        assertNotNull(parsed)
        assertEquals("http://100.88.1.5:13475", parsed?.serverUrl)
        assertEquals("dwdev_abc123", parsed?.token)
        assertEquals("Pixel9", parsed?.deviceName)

        assertNull(WingsProtocol.parsePairUri("https://evil.example/pair?token=x"))
    }

    @Test
    fun serverUrlPolicyAllowsTailscaleAndLanButBlocksPublicHttp() {
        assertTrue(WingsProtocol.isAllowedServerUrl("http://100.64.12.34:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://192.168.1.20:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("http://127.0.0.1:13475"))
        assertTrue(WingsProtocol.isAllowedServerUrl("https://wings.tailnet.ts.net"))
        assertFalse(WingsProtocol.isAllowedServerUrl("http://93.184.216.34:13475"))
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
    fun actionDeliveryCoordinatorRetriesWithoutReexecutionIsolatesServersAndPreservesConflicts() {
        val rows = linkedMapOf<Pair<String, String>, PendingActionRecord>()
        val memStore = object : ActionResultQueueStorage {
            override fun listPendingUpload(serverUrl: String): List<PendingActionRecord> =
                rows.values.filter { it.serverUrl == serverUrl && it.state == WingsProtocol.STATE_PENDING_UPLOAD }

            override fun knownActionIds(serverUrl: String): Set<String> =
                rows.values.filter { it.serverUrl == serverUrl }.map { it.actionId }.toSet()

            override fun upsert(record: PendingActionRecord) {
                rows[record.serverUrl to record.actionId] = record
            }

            override fun markConfirmed(serverUrl: String, actionId: String) {
                rows.remove(serverUrl to actionId)
            }

            override fun markRetryAttempt(serverUrl: String, actionId: String, httpCode: Int, updatedAtMs: Long) {
                val cur = rows[serverUrl to actionId] ?: return
                rows[serverUrl to actionId] = cur.copy(
                    attemptCount = cur.attemptCount + 1,
                    lastHttpCode = httpCode,
                    updatedAtMs = updatedAtMs,
                )
            }

            override fun markConflict(serverUrl: String, actionId: String, httpCode: Int, updatedAtMs: Long) {
                val cur = rows[serverUrl to actionId] ?: return
                rows[serverUrl to actionId] = cur.copy(
                    state = WingsProtocol.STATE_CONFLICT,
                    attemptCount = cur.attemptCount + 1,
                    lastHttpCode = httpCode,
                    updatedAtMs = updatedAtMs,
                )
            }
        }

        val coordinator = ActionDeliveryCoordinator(memStore)
        var execCount = 0
        val actionA = ClaimedActionItem("mact_1", "mclaim_1", "tap_text", "WeChat", "{\"text\":\"Send\"}")

        // Cycle 1: network times out after execution -> persisted locally, NOT lost
        coordinator.processCycle(
            serverUrl = "http://127.0.0.1:13475",
            deviceId = "and_dev1",
            claimFn = { listOf(actionA) },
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
            deviceId = "and_dev1",
            claimFn = { emptyList() },
            executeFn = { error("should not execute") },
            reportFn = { rec ->
                reportedServers.add(rec.serverUrl)
                ActionReportResult(ReportOutcome.CONFIRMED, 200)
            },
        )
        assertTrue(reportedServers.isEmpty())
        assertEquals(1, memStore.listPendingUpload("http://127.0.0.1:13475").size)

        // Cycle 2 on Server A: retries delivery -> 409 conflict is preserved as CONFLICT (not silently deleted),
        // AND even if server returns actionA again it is NEVER re-executed!
        coordinator.processCycle(
            serverUrl = "http://127.0.0.1:13475",
            deviceId = "and_dev1",
            claimFn = { listOf(actionA) },
            executeFn = {
                execCount += 1
                true to "should never happen"
            },
            reportFn = { ActionReportResult(ReportOutcome.CONFLICT_NEEDS_RECONCILE, 409) },
        )
        assertEquals(1, execCount)
        assertTrue(memStore.listPendingUpload("http://127.0.0.1:13475").isEmpty())
        assertEquals(WingsProtocol.STATE_CONFLICT, rows["http://127.0.0.1:13475" to "mact_1"]?.state)
        assertTrue("mact_1" in memStore.knownActionIds("http://127.0.0.1:13475"))

        // Queue supports > 60 pending results without silent 50-item truncation
        val batch = (1..65).map { idx ->
            ClaimedActionItem("mact_bulk_$idx", "tok_$idx", "read_screen_summary", "Notes", "{}")
        }
        coordinator.processCycle(
            serverUrl = "http://100.88.1.5:13475",
            deviceId = "and_dev1",
            claimFn = { batch },
            executeFn = { true to "ok" },
            reportFn = { ActionReportResult(ReportOutcome.RETRYABLE_FAILURE, 0) },
        )
        assertEquals(65, memStore.listPendingUpload("http://100.88.1.5:13475").size)
    }
}
