package com.daewings.android

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Capability 4: Approval-Gated Cross-App Accessibility Assistant.
 * Atomically claims `/api/dots/mobile/actions/claim` with per-device lease,
 * persists local execution results in SQLite (scoped by server_url, unbounded)
 * before reporting so network failures retry delivery ONLY (never re-executing
 * the UI mutation), isolates conflicts for reconciliation, and skips password fields.
 */
class WingsAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private val polling = AtomicBoolean(false)
    private lateinit var store: PrefsStore
    private lateinit var api: WingsApiClient
    private lateinit var resultStore: PendingActionResultStore
    private lateinit var coordinator: ActionDeliveryCoordinator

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
        resultStore = PendingActionResultStore(applicationContext)
        resultStore.migrateLegacyJournalIfNeeded(store)
        coordinator = ActionDeliveryCoordinator(resultStore)
        handler.postDelayed(pollRunnable, 2_500L)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Passive listener: actions run strictly via explicit approved queue
    }

    override fun onInterrupt() = Unit

    private fun pollAndExecuteApprovedActions() {
        // Freeze (serverUrl, token, deviceId) for the ENTIRE poll cycle so mid-cycle switches
        // can never claim on Server A and report results to Server B.
        val serverUrl = store.activeBaseUrl()
        if (serverUrl.isBlank()) return
        val frozenTarget = RequestTarget(
            serverUrl = serverUrl,
            token = store.activeToken(),
            deviceId = store.effectiveDeviceId(),
        )
        coordinator.processCycle(
            serverUrl = frozenTarget.serverUrl,
            deviceId = frozenTarget.deviceId,
            claimFn = { devId ->
                val arr = api.claimApprovedActions(deviceId = devId, target = frozenTarget)
                buildList {
                    for (i in 0 until arr.length()) {
                        val act = arr.optJSONObject(i) ?: continue
                        val payloadObj = act.optJSONObject("payload") ?: JSONObject()
                        add(
                            ClaimedActionItem(
                                actionId = act.optString("action_id"),
                                claimToken = act.optString("claim_token"),
                                actionKind = act.optString("action_kind"),
                                targetApp = act.optString("target_app"),
                                payloadJson = payloadObj.toString(),
                                attemptId = act.optString("attempt_id"),
                            )
                        )
                    }
                }
            },
            executeFn = { item ->
                val payload = try {
                    JSONObject(item.payloadJson)
                } catch (_: Exception) {
                    JSONObject()
                }
                executeAction(item.actionKind, item.targetApp, payload)
            },
            reportFn = { rec ->
                api.reportActionResult(
                    actionId = rec.actionId,
                    ok = rec.ok,
                    resultSummary = rec.resultSummary,
                    error = rec.error,
                    claimToken = rec.claimToken,
                    deviceId = rec.deviceId,
                    attemptId = rec.attemptId,
                    target = frozenTarget,
                )
            },
        )
    }

    private fun verifyForegroundTargetApp(root: AccessibilityNodeInfo, targetApp: String): String? {
        val fgPkg = root.packageName?.toString()?.trim() ?: ""
        val fgLabel = try {
            if (fgPkg.isNotEmpty()) {
                val appInfo = packageManager.getApplicationInfo(fgPkg, 0)
                packageManager.getApplicationLabel(appInfo)?.toString()?.trim() ?: ""
            } else {
                ""
            }
        } catch (_: Exception) {
            ""
        }
        if (WingsProtocol.matchesTargetApp(fgPkg, fgLabel, targetApp)) {
            return null
        }
        val actual = fgLabel.ifEmpty { fgPkg.ifEmpty { "未知应用" } }
        return "前台应用「$actual」与核准目标「$targetApp」不一致，已安全中止操作"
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
                verifyForegroundTargetApp(root, targetApp)?.let { return false to it }
                val snippets = mutableListOf<String>()
                collectVisibleText(root, snippets)
                val joined = snippets.take(15).joinToString(" | ").take(500)
                true to (joined.ifEmpty { "当前界面暂无可读取文本" })
            }
            "tap_text" -> {
                val targetText = payload.optString("text").trim()
                val root = rootInActiveWindow ?: return false to "当前无活跃窗口"
                verifyForegroundTargetApp(root, targetApp)?.let { return false to it }
                if (targetText.isEmpty()) return false to "缺少目标文字"
                val nodes = root.findAccessibilityNodeInfosByText(targetText)
                val clicked = nodes?.firstOrNull()?.let { clickNodeOrParent(it) } == true
                clicked to if (clicked) "已点击「$targetText」" else "未找到可点击文字「$targetText」"
            }
            "input_text" -> {
                val text = payload.optString("text")
                val root = rootInActiveWindow ?: return false to "当前无活跃窗口"
                verifyForegroundTargetApp(root, targetApp)?.let { return false to it }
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
        if (::resultStore.isInitialized) {
            resultStore.close()
        }
        super.onDestroy()
    }
}
