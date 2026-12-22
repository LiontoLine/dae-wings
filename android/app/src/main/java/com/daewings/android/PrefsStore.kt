package com.daewings.android

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.util.UUID

class PrefsStore(context: Context) {
    private val appContext = context.applicationContext ?: context
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PLAIN_PREFS_NAME, Context.MODE_PRIVATE)
    private val securePrefs: SharedPreferences? = openEncryptedPrefs(appContext)
    @Volatile
    private var memoryFallbackToken: String = ""

    init {
        migrateLegacyPlaintextToken()
    }

    private fun openEncryptedPrefs(ctx: Context): SharedPreferences? {
        fun build(): SharedPreferences {
            val masterKey = MasterKey.Builder(ctx)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                ctx,
                SECURE_PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }
        return try {
            build()
        } catch (_: Exception) {
            // Smoothly recover from corrupted keystore/backup artifacts by resetting encrypted store once.
            try {
                ctx.deleteSharedPreferences(SECURE_PREFS_NAME)
                build()
            } catch (_: Exception) {
                // Fail closed on disk: never fall back to persisting plaintext tokens in plain prefs.
                null
            }
        }
    }

    private fun migrateLegacyPlaintextToken() {
        val plainBackend = SharedPrefsTokenBackend(prefs)
        val secureBackend = securePrefs?.let { SharedPrefsTokenBackend(it) }
        val result = WingsProtocol.migratePlaintextToken(
            plainStore = plainBackend,
            secureStore = secureBackend,
            key = KEY_DEVICE_TOKEN,
        )
        if (result.inMemoryFallback.isNotEmpty() && securePrefs == null) {
            memoryFallbackToken = result.inMemoryFallback
        }
    }

    /** Standalone isomorphic mode (default true): runs full daedalus runtime on-device with no PC required. */
    var standaloneMode: Boolean
        get() = prefs.getBoolean("standalone_mode", true)
        set(value) = prefs.edit().putBoolean("standalone_mode", value).apply()

    var serverUrl: String
        get() = prefs.getString("server_url", "") ?: ""
        set(value) = prefs.edit().putString("server_url", value.trim().trimEnd('/')).apply()

    /** Companion device bearer token persisted exclusively in EncryptedSharedPreferences (never plaintext prefs). */
    var deviceToken: String
        get() {
            val sec = securePrefs
            if (sec != null) {
                return try {
                    sec.getString(KEY_DEVICE_TOKEN, "") ?: ""
                } catch (_: Exception) {
                    ""
                }
            }
            return memoryFallbackToken
        }
        set(value) {
            val clean = value.trim()
            if (prefs.contains(KEY_DEVICE_TOKEN)) {
                prefs.edit().remove(KEY_DEVICE_TOKEN).apply()
            }
            val sec = securePrefs
            if (sec != null) {
                try {
                    if (clean.isEmpty()) {
                        sec.edit().remove(KEY_DEVICE_TOKEN).apply()
                    } else {
                        sec.edit().putString(KEY_DEVICE_TOKEN, clean).apply()
                    }
                    memoryFallbackToken = ""
                    return
                } catch (_: Exception) {
                    // Do not write plaintext on encrypted store error; degrade smoothly to re-pair.
                }
            }
            memoryFallbackToken = clean
        }

    val isSecureTokenStorageAvailable: Boolean
        get() = securePrefs != null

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

    private class SharedPrefsTokenBackend(private val sp: SharedPreferences) : TokenKeyValueBackend {
        override fun get(key: String): String = sp.getString(key, "") ?: ""
        override fun put(key: String, value: String) {
            sp.edit().putString(key, value).apply()
        }
        override fun remove(key: String) {
            sp.edit().remove(key).apply()
        }
    }

    companion object {
        const val PLAIN_PREFS_NAME = "dae_wings_companion"
        const val SECURE_PREFS_NAME = "dae_wings_companion_secure"
        const val KEY_DEVICE_TOKEN = "device_token"
    }
}
