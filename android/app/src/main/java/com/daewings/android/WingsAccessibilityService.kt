package com.daewings.android

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Capability 4: Approval-Gated Cross-App Accessibility Assistant.
 * Polls `/api/dots/mobile/actions?status=APPROVED` (never runs unapproved mutations)
 * and automatically skips password fields when reading screen summaries or inputting text.
 */
class WingsAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var store: PrefsStore
    private lateinit var api: WingsApiClient

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (store.isConfigured() && store.deviceToken.isNotBlank()) {
                thread { pollAndExecuteApprovedActions() }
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

    private fun pollAndExecuteApprovedActions() {
        val actions = api.getApprovedActions()
        for (i in 0 until actions.length()) {
            val act = actions.getJSONObject(i)
            val actionId = act.optString("action_id")
            val kind = act.optString("action_kind")
            val targetApp = act.optString("target_app")
            val payload = act.optJSONObject("payload") ?: JSONObject()

            val (ok, summary) = executeAction(kind, targetApp, payload)
            api.reportActionResult(
                actionId = actionId,
                ok = ok,
                resultSummary = if (ok) summary else "",
                error = if (ok) "" else summary,
            )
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
