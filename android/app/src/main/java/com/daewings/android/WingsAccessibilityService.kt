package com.daewings.android

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Capability 4: Approval-Gated Cross-App Accessibility Assistant.
 * Atomically claims `/api/dots/mobile/actions/claim` with per-device lease,
 * persists local execution results before reporting so network failures retry
 * delivery ONLY (never re-executing the UI mutation), and skips password fields.
 */
class WingsAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private val polling = AtomicBoolean(false)
    private lateinit var store: PrefsStore
    private lateinit var api: WingsApiClient

    private val pollRunnable = object : Runnable {
        override fun run() {
            val canConnect = store.isConfigured() && (store.standaloneMode || store.deviceToken.isNotBlank())
            if (canConnect && polling.compareAndSet(false, true)) {
                thread {
                    try {
                        pollAndExecuteApprovedActions()
                    } finally {
                        polling.set(false)
                    }
                }
            }
            handler.postDelayed(this, 6_000L)
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        store = PrefsStore(applicationContext)
        api = WingsApiClient(store)
        handler.postDelayed(pollRunnable, 2_500L)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Passive listener: actions run strictly via explicit approved queue
    }

    override fun onInterrupt() = Unit

    private fun loadPendingResults(): MutableList<JSONObject> {
        val out = mutableListOf<JSONObject>()
        try {
            val arr = JSONArray(store.pendingActionResultsJson)
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { out.add(it) }
            }
        } catch (_: Exception) {
            // Reset corrupted journal cleanly
        }
        return out
    }

    private fun savePendingResults(items: List<JSONObject>) {
        val arr = JSONArray()
        items.takeLast(50).forEach { arr.put(it) }
        store.pendingActionResultsJson = arr.toString()
    }

    private fun flushPendingActionResults(deviceId: String): Set<String> {
        val pending = loadPendingResults()
        if (pending.isEmpty()) return emptySet()
        val remaining = mutableListOf<JSONObject>()
        val deliveredOrKnown = mutableSetOf<String>()
        for (item in pending) {
            val actionId = item.optString("action_id")
            if (actionId.isBlank()) continue
            deliveredOrKnown.add(actionId)
            val confirmed = api.reportActionResult(
                actionId = actionId,
                ok = item.optBoolean("ok", false),
                resultSummary = item.optString("result_summary"),
                error = item.optString("error"),
                claimToken = item.optString("claim_token"),
                deviceId = deviceId,
            )
            if (!confirmed) {
                remaining.add(item)
            }
        }
        savePendingResults(remaining)
        return deliveredOrKnown
    }

    private fun pollAndExecuteApprovedActions() {
        val deviceId = store.installationId
        // 1. Always retry undelivered local results FIRST (never re-execute!)
        val alreadyExecutedIds = flushPendingActionResults(deviceId)

        // 2. Atomically claim new APPROVED actions bound to this device
        val actions = api.claimApprovedActions(deviceId = deviceId)
        for (i in 0 until actions.length()) {
            val act = actions.getJSONObject(i)
            val actionId = act.optString("action_id")
            val claimToken = act.optString("claim_token")
            if (actionId.isBlank() || actionId in alreadyExecutedIds) continue
            val kind = act.optString("action_kind")
            val targetApp = act.optString("target_app")
            val payload = act.optJSONObject("payload") ?: JSONObject()

            val (ok, summary) = executeAction(kind, targetApp, payload)
            val record = JSONObject()
                .put("action_id", actionId)
                .put("claim_token", claimToken)
                .put("ok", ok)
                .put("result_summary", if (ok) summary else "")
                .put("error", if (ok) "" else summary)

            // Persist locally BEFORE network report so a failed callback never causes re-execution
            val journal = loadPendingResults()
            journal.add(record)
            savePendingResults(journal)

            val confirmed = api.reportActionResult(
                actionId = actionId,
                ok = ok,
                resultSummary = if (ok) summary else "",
                error = if (ok) "" else summary,
                claimToken = claimToken,
                deviceId = deviceId,
            )
            if (confirmed) {
                savePendingResults(loadPendingResults().filterNot { it.optString("action_id") == actionId })
            }
        }
    }

    private fun executeAction(kind: String, targetApp: String, payload: JSONObject): Pair<Boolean, String> {
        return when (kind) {
            "open_app" -> {
                val launch = packageManager.getLaunchIntentForPackage(targetApp)
                    ?: findLaunchIntentByLabel(targetApp)
                if (launch != null) {
                    launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                    startActivity(launch)
                    true to "已打开 $targetApp"
                } else {
                    false to "未找到可启动应用：$targetApp"
                }
            }
            "global_back" -> {
                val ok = performGlobalAction(GLOBAL_ACTION_BACK)
                ok to if (ok) "已执行返回" else "返回操作失败"
            }
            "read_screen_summary" -> {
                val root = rootInActiveWindow ?: return false to "当前无活跃窗口"
                val snippets = mutableListOf<String>()
                collectVisibleText(root, snippets)
                val joined = snippets.take(15).joinToString(" | ").take(500)
                true to (joined.ifEmpty { "当前界面暂无可读取文本" })
            }
            "tap_text" -> {
                val targetText = payload.optString("text").trim()
                val root = rootInActiveWindow ?: return false to "当前无活跃窗口"
                if (targetText.isEmpty()) return false to "缺少目标文字"
                val nodes = root.findAccessibilityNodeInfosByText(targetText)
                val clicked = nodes?.firstOrNull()?.let { clickNodeOrParent(it) } == true
                clicked to if (clicked) "已点击「$targetText」" else "未找到可点击文字「$targetText」"
            }
            "input_text" -> {
                val text = payload.optString("text")
                val root = rootInActiveWindow ?: return false to "当前无活跃窗口"
                val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                if (focused != null && !focused.isPassword && focused.isEditable) {
                    val args = Bundle().apply {
                        putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
                    }
                    val ok = focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                    ok to if (ok) "已写入核准文本（${text.length} 字）" else "写入文本失败"
                } else {
                    false to "未找到可编辑（非密码）输入框"
                }
            }
            else -> false to "不支持的无障碍动作：$kind"
        }
    }

    private fun findLaunchIntentByLabel(appLabel: String) =
        packageManager.getInstalledApplications(0).firstNotNullOfOrNull { info ->
            val label = packageManager.getApplicationLabel(info).toString()
            if (label.equals(appLabel, ignoreCase = true)) {
                packageManager.getLaunchIntentForPackage(info.packageName)
            } else {
                null
            }
        }

    private fun clickNodeOrParent(node: AccessibilityNodeInfo): Boolean {
        var cur: AccessibilityNodeInfo? = node
        repeat(4) {
            if (cur == null) return false
            if (cur!!.isClickable) return cur!!.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            cur = cur!!.parent
        }
        return false
    }

    private fun collectVisibleText(node: AccessibilityNodeInfo, out: MutableList<String>) {
        if (out.size >= 20 || node.isPassword) return
        val txt = node.text?.toString()?.trim()
        if (!txt.isNullOrEmpty() && txt !in out) out.add(txt)
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            collectVisibleText(child, out)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }
}
