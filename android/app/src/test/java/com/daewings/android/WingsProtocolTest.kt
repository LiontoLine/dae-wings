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
}
