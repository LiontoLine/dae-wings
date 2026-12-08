package com.daewings.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.animation.OvershootInterpolator
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import kotlin.concurrent.thread
import kotlin.math.hypot

/** Capability 3: System-wide translucent glass bubble tucked on screen edge with springy peek & drag snap. */
class FloatingBubbleService : Service() {
    private lateinit var wm: WindowManager
    private lateinit var store: PrefsStore
    private lateinit var api: WingsApiClient
    private val handler = Handler(Looper.getMainLooper())

    private var bubbleView: FrameLayout? = null
    private var dotView: View? = null
    private var panelView: LinearLayout? = null
    private var headlineTv: TextView? = null
    private var listTv: TextView? = null
    private var isPoppedOut = false
    private var latestStatus: JSONObject? = null

    private val refreshTick = object : Runnable {
        override fun run() {
            thread {
                val res = api.getStatus()
                if (res != null) {
                    latestStatus = res
                    handler.post { updateBubbleState(res) }
                }
            }
            handler.postDelayed(this, 30_000L)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        wm = getSystemService(WINDOW_SERVICE) as WindowManager
        store = PrefsStore(this)
        if (store.standaloneMode) {
            EmbeddedWingsService.ensureStarted(this)
        }
        api = WingsApiClient(store)
        startForegroundOverlay()
        createBubbleOverlay()
        handler.post(refreshTick)
    }

    private fun startForegroundOverlay() {
        val channelId = "dae_wings_bubble"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(channelId, "Dae-Wings 悬浮泡泡", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val notif = NotificationCompat.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_wings)
            .setContentTitle("Dae-Wings 透明泡泡运行中")
            .setContentText("侧边轻贴，点开查看进行中任务与昨日复盘")
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(9012, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(9012, notif)
        }
    }

    private fun createBubbleOverlay() {
        val dm = resources.displayMetrics
        val sizePx = (52 * dm.density).toInt()
        val screenW = dm.widthPixels

        val params = WindowManager.LayoutParams(
            sizePx,
            sizePx,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = if (store.bubbleEdgeRight) screenW - sizePx else 0
            y = store.bubblePosY.coerceIn(120, (dm.heightPixels - sizePx - 120).coerceAtLeast(140))
        }

        val container = FrameLayout(this).apply {
            setBackgroundResource(R.drawable.bg_glass_bubble)
            alpha = 0.80f
            translationX = if (store.bubbleEdgeRight) sizePx * 0.40f else -sizePx * 0.40f
        }
        val dot = View(this).apply {
            val dSz = (12 * dm.density).toInt()
            layoutParams = FrameLayout.LayoutParams(dSz, dSz, Gravity.CENTER)
            setBackgroundColor(0xFF4C66FF.toInt())
        }
        container.addView(dot)
        dotView = dot

        var startX = 0
        var startY = 0
        var touchX = 0f
        var touchY = 0f
        var moved = false

        container.setOnTouchListener { _, ev ->
            when (ev.action) {
                MotionEvent.ACTION_DOWN -> {
                    startX = params.x
                    startY = params.y
                    touchX = ev.rawX
                    touchY = ev.rawY
                    moved = false
                    container.animate().translationX(0f).scaleX(1.08f).scaleY(1.08f).alpha(1f).setDuration(180).start()
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (ev.rawX - touchX).toInt()
                    val dy = (ev.rawY - touchY).toInt()
                    if (hypot(dx.toDouble(), dy.toDouble()) > 10.0) moved = true
                    if (moved) {
                        params.x = (startX + dx).coerceIn(0, screenW - sizePx)
                        params.y = (startY + dy).coerceIn(80, dm.heightPixels - sizePx - 60)
                        wm.updateViewLayout(container, params)
                    }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    if (moved) {
                        val snapRight = params.x + sizePx / 2 >= screenW / 2
                        params.x = if (snapRight) screenW - sizePx else 0
                        store.bubbleEdgeRight = snapRight
                        store.bubblePosY = params.y
                        wm.updateViewLayout(container, params)
                        val tuck = if (snapRight) sizePx * 0.40f else -sizePx * 0.40f
                        container.animate()
                            .translationX(tuck)
                            .scaleX(1f)
                            .scaleY(1f)
                            .alpha(0.80f)
                            .setInterpolator(OvershootInterpolator(1.2f))
                            .setDuration(260)
                            .start()
                    } else {
                        toggleMiniPanel(params, sizePx)
                    }
                    true
                }
                else -> false
            }
        }

        bubbleView = container
        wm.addView(container, params)
    }

    private fun toggleMiniPanel(orbParams: WindowManager.LayoutParams, sizePx: Int) {
        if (panelView != null) {
            wm.removeView(panelView)
            panelView = null
            isPoppedOut = false
            val tuck = if (store.bubbleEdgeRight) sizePx * 0.40f else -sizePx * 0.40f
            bubbleView?.animate()?.translationX(tuck)?.scaleX(1f)?.scaleY(1f)?.alpha(0.80f)?.setDuration(220)?.start()
            return
        }
        isPoppedOut = true
        bubbleView?.animate()?.translationX(if (store.bubbleEdgeRight) -16f else 16f)?.scaleX(1.08f)?.scaleY(1.08f)?.alpha(1f)?.setDuration(220)?.start()

        val dm = resources.displayMetrics
        val pParams = WindowManager.LayoutParams(
            (dm.widthPixels * 0.82).toInt().coerceAtMost((340 * dm.density).toInt()),
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = (orbParams.y - 120).coerceIn(100, dm.heightPixels / 2)
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 28, 32, 24)
            setBackgroundColor(0xF5FFFFFF.toInt())
        }
        val head = TextView(this).apply {
            text = "🫧 " + (latestStatus?.optString("headline") ?: "正在同步任务与成果…")
            textSize = 15f
            setTextColor(0xFF172033.toInt())
        }
        headlineTv = head
        val body = TextView(this).apply {
            setPadding(0, 12, 0, 16)
            setTextColor(0xFF475569.toInt())
            textSize = 13f
            text = formatItemsSummary(latestStatus)
        }
        listTv = body
        val openBtn = Button(this).apply {
            text = "打开 Dae-Wings 查看详情 / 昨日复盘"
            setOnClickListener {
                startActivity(
                    Intent(this@FloatingBubbleService, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        .putExtra("open_path", "/wings")
                )
                toggleMiniPanel(orbParams, sizePx)
            }
        }
        val closeBtn = Button(this).apply {
            text = "收起泡泡"
            setOnClickListener { toggleMiniPanel(orbParams, sizePx) }
        }
        card.addView(head)
        card.addView(body)
        card.addView(openBtn)
        card.addView(closeBtn)
        panelView = card
        wm.addView(card, pParams)
    }

    private fun updateBubbleState(res: JSONObject) {
        val running = res.optInt("running_count", 0)
        val attn = res.optInt("attention_count", 0)
        dotView?.setBackgroundColor(
            when {
                running > 0 -> 0xFF139A68.toInt()
                attn > 0 -> 0xFFE69B38.toInt()
                else -> 0xFF4C66FF.toInt()
            }
        )
        if (isPoppedOut) {
            headlineTv?.text = "🫧 " + res.optString("headline", "")
            listTv?.text = formatItemsSummary(res)
        }
    }

    private fun formatItemsSummary(res: JSONObject?): String {
        val arr = res?.optJSONArray("top_items") ?: return "暂无进行中动态，点下方打开工作台查看"
        if (arr.length() == 0) return "一切清净，无阻塞事项"
        val sb = StringBuilder()
        for (i in 0 until arr.length().coerceAtMost(4)) {
            val it = arr.getJSONObject(i)
            sb.append("• ").append(it.optString("title"))
            val out = it.optString("outcome")
            if (out.isNotEmpty()) sb.append(" — ").append(out)
            if (i < arr.length().coerceAtMost(4) - 1) sb.append("\n")
        }
        return sb.toString()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        bubbleView?.let { wm.removeView(it) }
        panelView?.let { wm.removeView(it) }
        super.onDestroy()
    }
}
