package com.daewings.android

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.KeyStore
import java.util.UUID

class PrefsStore(context: Context) {
    private val appContext = context.applicationContext ?: context
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PLAIN_PREFS_NAME, Context.MODE_PRIVATE)
    private var recoveredFromCorruptedStore: Boolean = false
    private val securePrefs: SharedPreferences? = openEncryptedPrefs(appContext)
    @Volatile
    private var credentialDegradedToRepair: Boolean = securePrefs == null || recoveredFromCorruptedStore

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
            // Smoothly recover from corrupted keystore/backup artifacts by resetting key + encrypted store once.
            try {
                try {
                    val ks = KeyStore.getInstance("AndroidKeyStore")
                    ks.load(null)
                    if (ks.containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS)) {
                        ks.deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
                    }
                } catch (_: Exception) {
                    // Best-effort keystore cleanup before resetting encrypted prefs file.
                }
                ctx.deleteSharedPreferences(SECURE_PREFS_NAME)
                recoveredFromCorruptedStore = true
                build()
            } catch (_: Exception) {
                // Fail closed on disk: never fall back to persisting credentials in plain SharedPreferences.
                null
            }
        }
    }

    private fun purgePlaintextTokenResidue() {
        try {
            if (prefs.contains("device_token")) {
                prefs.edit().remove("device_token").commit()
            }
        } catch (_: Exception) {
            // Never crash startup or token updates when wiping legacy plaintext residue.
        }
    }

    private fun migrateLegacyPlaintextToken() {
        val hasLegacy = try {
            prefs.contains(KEY_DEVICE_TOKEN)
        } catch (_: Exception) {
            false
        }
        if (!hasLegacy) {
            return
        }
        val legacy = try {
            (prefs.getString(KEY_DEVICE_TOKEN, "") ?: "").trim()
        } catch (_: Exception) {
            ""
        }
        if (legacy.isEmpty()) {
            purgePlaintextTokenResidue()
            return
        }
        if (securePrefs != null) {
            try {
                val existing = (securePrefs.getString("device_token", "") ?: "").trim()
                if (existing.isEmpty()) {
                    securePrefs.edit().putString("device_token", legacy).commit()
                }
                credentialDegradedToRepair = false
            } catch (_: Exception) {
                // Smoothly degrade to re-pair without crashing or retaining plaintext on disk.
                credentialDegradedToRepair = true
            }
        } else {
            credentialDegradedToRepair = true
        }
        // Unconditionally erase legacy plaintext token from plain SharedPreferences.
        try {
            prefs.edit().remove("device_token").commit()
        } catch (_: Exception) {
            // Ignore cleanup failure while degrading safely.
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
            if (securePrefs == null) return ""
            return try {
                securePrefs.getString("device_token", "") ?: ""
            } catch (_: Exception) {
                // Smoothly degrade to re-pair instead of crashing or reading plaintext prefs.
                credentialDegradedToRepair = true
                ""
            }
        }
        set(value) {
            val clean = value.trim()
            purgePlaintextTokenResidue()
            if (securePrefs == null) {
                // Keystore unavailable: fail closed by clearing credential state and requiring re-pair.
                credentialDegradedToRepair = true
                return
            }
            try {
                if (clean.isEmpty()) {
                    securePrefs.edit().remove("device_token").commit()
                } else {
                    securePrefs.edit().putString("device_token", clean).commit()
                }
                credentialDegradedToRepair = false
            } catch (_: Exception) {
                // Never fall back to plain prefs; clear encrypted entry if possible and degrade to re-pair.
                credentialDegradedToRepair = true
                try {
                    securePrefs.edit().remove("device_token").commit()
                } catch (_: Exception) {
                    // Ignore secondary keystore error during degraded cleanup.
                }
            }
        }

    fun clearDeviceToken() {
        deviceToken = ""
        pairedDeviceId = ""
    }

    val isSecureTokenStorageAvailable: Boolean
        get() = securePrefs != null

    val requiresRepair: Boolean
        get() = credentialDegradedToRepair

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

    fun isConfigured(): Boolean =
        standaloneMode || (!credentialDegradedToRepair && isSecureTokenStorageAvailable && serverUrl.isNotBlank() && WingsProtocol.isAllowedServerUrl(serverUrl))

    companion object {
        const val PLAIN_PREFS_NAME = "dae_wings_companion"
        const val SECURE_PREFS_NAME = "dae_wings_companion_secure"
        const val KEY_DEVICE_TOKEN = "device_token"
    }
}
