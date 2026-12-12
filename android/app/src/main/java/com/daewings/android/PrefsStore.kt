package com.daewings.android

import android.content.Context
import java.util.UUID

class PrefsStore(context: Context) {
    private val prefs = context.getSharedPreferences("dae_wings_companion", Context.MODE_PRIVATE)

    /** Standalone isomorphic mode (default true): runs full daedalus runtime on-device with no PC required. */
    var standaloneMode: Boolean
        get() = prefs.getBoolean("standalone_mode", true)
        set(value) = prefs.edit().putBoolean("standalone_mode", value).apply()

    var serverUrl: String
        get() = prefs.getString("server_url", "") ?: ""
        set(value) = prefs.edit().putString("server_url", value.trim().trimEnd('/')).apply()

    var deviceToken: String
        get() = prefs.getString("device_token", "") ?: ""
        set(value) = prefs.edit().putString("device_token", value.trim()).apply()

    var deviceName: String
        get() = prefs.getString("device_name", "我的安卓手机") ?: "我的安卓手机"
        set(value) = prefs.edit().putString("device_name", value.trim()).apply()

    /** Server-issued paired device ID (e.g. `dev_...`) unified across pairing & action claiming. */
    var pairedDeviceId: String
        get() = prefs.getString("paired_device_id", "") ?: ""
        set(value) = prefs.edit().putString("paired_device_id", value.trim()).apply()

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

    /** Stable per-installation device identifier for atomic mobile action claiming. */
    val installationId: String
        get() {
            val existing = prefs.getString("installation_id", "") ?: ""
            if (existing.isNotBlank()) return existing
            val created = "and_${UUID.randomUUID().toString().replace("-", "").take(12)}"
            prefs.edit().putString("installation_id", created).apply()
            return created
        }

    /** Local durable journal of executed action results awaiting server 2xx confirmation. */
    var pendingActionResultsJson: String
        get() = prefs.getString("pending_action_results_json", "[]") ?: "[]"
        set(value) = prefs.edit().putString("pending_action_results_json", value).commit().let { }

    fun activeBaseUrl(): String = if (standaloneMode) EmbeddedRuntimeState.localBaseUrl() else serverUrl

    fun activeToken(): String = if (standaloneMode) "" else deviceToken

    /** Unified execution device identity: server paired `dev_...` in remote mode, stable `installationId` locally. */
    fun effectiveDeviceId(): String =
        if (!standaloneMode && pairedDeviceId.isNotBlank()) pairedDeviceId else installationId

    fun isConfigured(): Boolean = standaloneMode || (serverUrl.isNotBlank() && WingsProtocol.isAllowedServerUrl(serverUrl))
}
