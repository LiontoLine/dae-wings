package com.daewings.android

import java.net.InetAddress
import java.net.URI

data class PairingInfo(
    val serverUrl: String,
    val token: String,
    val deviceName: String,
)

object WingsProtocol {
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
            if (uri.scheme != "daewings" || uri.host != "pair") return null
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
            val name = (params["name"] ?: "我的安卓手机").trim()
            if (server.isEmpty() || token.isEmpty()) return null
            PairingInfo(serverUrl = server, token = token, deviceName = name)
        } catch (_: Exception) {
            null
        }
    }

    /** Allow cleartext HTTP strictly for loopback, RFC1918 LAN, or Tailscale 100.64.0.0/10 mesh. */
    fun isAllowedServerUrl(rawUrl: String): Boolean {
        return try {
            val uri = URI(rawUrl.trim())
            val scheme = (uri.scheme ?: "").lowercase()
            val host = (uri.host ?: "").lowercase()
            if (host.isEmpty()) return false
            if (scheme == "https") return true
            if (scheme != "http") return false
            if (host == "localhost" || host == "10.0.2.2") return true
            val addr = InetAddress.getByName(host).address
            if (addr.size != 4) return false
            val b0 = addr[0].toInt() and 0xFF
            val b1 = addr[1].toInt() and 0xFF
            val isLoopback = b0 == 127
            val isRfc1918 = b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
            val isTailscaleCgnat = b0 == 100 && b1 in 64..127
            isLoopback || isRfc1918 || isTailscaleCgnat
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
        return (title.trim() + text.trim()).length >= 4
    }

    fun parseWhitelist(csv: String): Set<String> {
        val parsed = csv.split(",", "\n", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()
        return parsed.ifEmpty { DEFAULT_WHITELIST_PACKAGES }
    }
}
