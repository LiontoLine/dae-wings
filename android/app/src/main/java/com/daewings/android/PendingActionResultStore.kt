package com.daewings.android

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray

/**
 * Durable SQLite queue for executed Android cross-app action results.
 * Keyed by (server_url, action_id, attempt_key) so switching workspaces/servers never leaks
 * results across backends, explicit owner REAPPROVE (new attempt_id) is never deadlocked by
 * a prior attempt's conflict record, and there is no silent 50-item truncation.
 */
class PendingActionResultStore(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION),
    ActionResultQueueStorage {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_NAME (
                server_url TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_key TEXT NOT NULL,
                attempt_id TEXT NOT NULL DEFAULT '',
                device_id TEXT NOT NULL,
                claim_token TEXT NOT NULL,
                ok INTEGER NOT NULL,
                result_summary TEXT NOT NULL,
                error TEXT NOT NULL,
                state TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                last_http_code INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (server_url, action_id, attempt_key)
            )
            """.trimIndent()
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_pending_server_state ON $TABLE_NAME (server_url, state, created_at_ms)"
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE $TABLE_NAME RENAME TO ${TABLE_NAME}_v1")
            onCreate(db)
            db.execSQL(
                """
                INSERT OR IGNORE INTO $TABLE_NAME (
                    server_url, action_id, attempt_key, attempt_id, device_id, claim_token,
                    ok, result_summary, error, state, attempt_count, last_http_code,
                    created_at_ms, updated_at_ms
                )
                SELECT
                    server_url,
                    action_id,
                    CASE WHEN claim_token != '' THEN action_id || ':' || claim_token ELSE action_id || ':att1' END,
                    '',
                    device_id,
                    claim_token,
                    ok,
                    result_summary,
                    error,
                    state,
                    attempt_count,
                    last_http_code,
                    created_at_ms,
                    updated_at_ms
                FROM ${TABLE_NAME}_v1
                """.trimIndent()
            )
            db.execSQL("DROP TABLE IF EXISTS ${TABLE_NAME}_v1")
        }
    }

    /** One-time lossless migration from legacy SharedPreferences JSON array. */
    @Synchronized
    fun migrateLegacyJournalIfNeeded(prefs: PrefsStore) {
        val raw = prefs.pendingActionResultsJson.trim()
        if (raw.isEmpty() || raw == "[]") return
        val serverUrl = prefs.activeBaseUrl()
        val deviceId = prefs.effectiveDeviceId()
        val now = System.currentTimeMillis()
        try {
            val arr = JSONArray(raw)
            val db = writableDatabase
            db.beginTransaction()
            try {
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val aid = obj.optString("action_id").trim()
                    if (aid.isEmpty()) continue
                    val tok = obj.optString("claim_token").trim()
                    val attId = obj.optString("attempt_id").trim()
                    val attKey = WingsProtocol.attemptKey(aid, attId, tok)
                    val ok = obj.optBoolean("ok", false)
                    val clean = WingsProtocol.sanitizeActionResult(
                        ok = ok,
                        resultSummary = obj.optString("result_summary"),
                        error = obj.optString("error"),
                    )
                    val cv = ContentValues().apply {
                        put("server_url", serverUrl)
                        put("action_id", aid)
                        put("attempt_key", attKey)
                        put("attempt_id", attId)
                        put("device_id", deviceId)
                        put("claim_token", tok)
                        put("ok", if (clean.ok) 1 else 0)
                        put("result_summary", clean.resultSummary)
                        put("error", clean.error)
                        put("state", WingsProtocol.STATE_PENDING_UPLOAD)
                        put("attempt_count", 0)
                        put("last_http_code", 0)
                        put("created_at_ms", now)
                        put("updated_at_ms", now)
                    }
                    db.insertWithOnConflict(TABLE_NAME, null, cv, SQLiteDatabase.CONFLICT_IGNORE)
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            prefs.pendingActionResultsJson = "[]"
        } catch (_: Exception) {
            // Leave legacy JSON untouched if migration fails so nothing is lost
        }
    }

    @Synchronized
    override fun listPendingUpload(serverUrl: String): List<PendingActionRecord> {
        val out = mutableListOf<PendingActionRecord>()
        readableDatabase.query(
            TABLE_NAME,
            null,
            "server_url = ? AND state = ?",
            arrayOf(serverUrl, WingsProtocol.STATE_PENDING_UPLOAD),
            null,
            null,
            "created_at_ms ASC",
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    PendingActionRecord(
                        serverUrl = c.getString(c.getColumnIndexOrThrow("server_url")),
                        actionId = c.getString(c.getColumnIndexOrThrow("action_id")),
                        deviceId = c.getString(c.getColumnIndexOrThrow("device_id")),
                        claimToken = c.getString(c.getColumnIndexOrThrow("claim_token")),
                        ok = c.getInt(c.getColumnIndexOrThrow("ok")) == 1,
                        resultSummary = c.getString(c.getColumnIndexOrThrow("result_summary")),
                        error = c.getString(c.getColumnIndexOrThrow("error")),
                        attemptId = c.getString(c.getColumnIndexOrThrow("attempt_id")),
                        attemptKey = c.getString(c.getColumnIndexOrThrow("attempt_key")),
                        state = c.getString(c.getColumnIndexOrThrow("state")),
                        attemptCount = c.getInt(c.getColumnIndexOrThrow("attempt_count")),
                        lastHttpCode = c.getInt(c.getColumnIndexOrThrow("last_http_code")),
                        createdAtMs = c.getLong(c.getColumnIndexOrThrow("created_at_ms")),
                        updatedAtMs = c.getLong(c.getColumnIndexOrThrow("updated_at_ms")),
                    )
                )
            }
        }
        return out
    }

    @Synchronized
    override fun knownAttemptKeys(serverUrl: String): Set<String> {
        val keys = mutableSetOf<String>()
        readableDatabase.query(
            TABLE_NAME,
            arrayOf("attempt_key"),
            "server_url = ?",
            arrayOf(serverUrl),
            null,
            null,
            null,
        ).use { c ->
            while (c.moveToNext()) {
                keys.add(c.getString(0))
            }
        }
        return keys
    }

    @Synchronized
    override fun upsert(record: PendingActionRecord) {
        val cv = ContentValues().apply {
            put("server_url", record.serverUrl)
            put("action_id", record.actionId)
            put("attempt_key", record.attemptKey)
            put("attempt_id", record.attemptId)
            put("device_id", record.deviceId)
            put("claim_token", record.claimToken)
            put("ok", if (record.ok) 1 else 0)
            put("result_summary", record.resultSummary)
            put("error", record.error)
            put("state", record.state)
            put("attempt_count", record.attemptCount)
            put("last_http_code", record.lastHttpCode)
            put("created_at_ms", record.createdAtMs)
            put("updated_at_ms", record.updatedAtMs)
        }
        val rowId = writableDatabase.insertWithOnConflict(
            TABLE_NAME,
            null,
            cv,
            SQLiteDatabase.CONFLICT_REPLACE,
        )
        check(rowId >= 0L) { "Failed to persist pending action result ${record.actionId} (${record.attemptKey})" }
    }

    @Synchronized
    override fun markConfirmed(serverUrl: String, actionId: String, attemptKey: String) {
        writableDatabase.delete(
            TABLE_NAME,
            "server_url = ? AND action_id = ? AND attempt_key = ?",
            arrayOf(serverUrl, actionId, attemptKey),
        )
    }

    @Synchronized
    override fun markRetryAttempt(
        serverUrl: String,
        actionId: String,
        attemptKey: String,
        httpCode: Int,
        updatedAtMs: Long,
    ) {
        writableDatabase.execSQL(
            """
            UPDATE $TABLE_NAME
            SET attempt_count = attempt_count + 1,
                last_http_code = ?,
                updated_at_ms = ?
            WHERE server_url = ? AND action_id = ? AND attempt_key = ?
            """.trimIndent(),
            arrayOf<Any>(httpCode, updatedAtMs, serverUrl, actionId, attemptKey),
        )
    }

    @Synchronized
    override fun markConflict(
        serverUrl: String,
        actionId: String,
        attemptKey: String,
        httpCode: Int,
        updatedAtMs: Long,
    ) {
        writableDatabase.execSQL(
            """
            UPDATE $TABLE_NAME
            SET state = ?,
                attempt_count = attempt_count + 1,
                last_http_code = ?,
                updated_at_ms = ?
            WHERE server_url = ? AND action_id = ? AND attempt_key = ?
            """.trimIndent(),
            arrayOf<Any>(WingsProtocol.STATE_CONFLICT, httpCode, updatedAtMs, serverUrl, actionId, attemptKey),
        )
    }

    companion object {
        private const val DB_NAME = "wings_pending_actions.db"
        private const val DB_VERSION = 2
        private const val TABLE_NAME = "pending_action_results"
    }
}
