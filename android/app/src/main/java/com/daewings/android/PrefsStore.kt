package com.daewings.android

import android.content.Context

class PrefsStore(context: Context) {
    private val prefs = context.getSharedPreferences("dae_wings_companion", Context.MODE_PRIVATE)

    var serverUrl: String
        get() = prefs.getString("server_url", "http://10.0.2.2:13475") ?: "http://10.0.2.2:13475"
        set(value) = prefs.edit().putString("server_url", value.trim().trimEnd('/')).apply()

    var deviceToken: String
        get() = prefs.getString("device_token", "") ?: ""
        set(value) = prefs.edit().putString("device_token", value.trim()).apply()

    var deviceName: String
        get() = prefs.getString("device_name", "我的安卓手机") ?: "我的安卓手机"
        set(value) = prefs.edit().putString("device_name", value.trim()).apply()

    var notifWhitelistCsv: String
        get() = prefs.getString(
            "notif_whitelist",
            WingsProtocol.DEFAULT_WHITELIST_PACKAGES.joinToString(",")
        ) ?: WingsProtocol.DEFAULT_WHITELIST_PACKAGES.joinToString(",")
        set(value) = prefs.edit().putString("notif_whitelist", value.trim()).apply()

    var bubbleEnabled: Boolean
        get() = prefs.getBoolean("bubble_enabled", false)
        set(value) = prefs.edit().putBoolean("bubble_enabled", value).apply()

    var bubbleEdgeRight: Boolean
        get() = prefs.getBoolean("bubble_edge_right", true)
        set(value) = prefs.edit().putBoolean("bubble_edge_right", value).apply()

    var bubblePosY: Int
        get() = prefs.getInt("bubble_pos_y", 520)
        set(value) = prefs.edit().putInt("bubble_pos_y", value).apply()

    fun isConfigured(): Boolean = serverUrl.isNotBlank() && WingsProtocol.isAllowedServerUrl(serverUrl)
}
