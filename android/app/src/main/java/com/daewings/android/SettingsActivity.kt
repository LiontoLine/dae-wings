package com.daewings.android

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import kotlin.concurrent.thread

class SettingsActivity : AppCompatActivity() {
    private lateinit var store: PrefsStore

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = PrefsStore(this)

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 48)
        }

        val header = TextView(this).apply {
            text = "📱 Dae-Wings 安卓联动设置"
            textSize = 20f
        }
        val sub = TextView(this).apply {
            text = "在电脑打开 /wings → 高级配置中心 → 「📱 安卓联动」生成配对令牌，支持 Tailscale 或局域网直连。"
            setPadding(0, 8, 0, 24)
        }

        val urlInput = EditText(this).apply {
            hint = "电脑服务地址（如 http://100.x.x.x:13475）"
            setText(store.serverUrl)
        }
        val tokenInput = EditText(this).apply {
            hint = "设备配对令牌（dwdev_...）"
            setText(store.deviceToken)
        }
        val whitelistInput = EditText(this).apply {
            hint = "通知捕捉白名单包名（逗号分隔）"
            setText(store.notifWhitelistCsv)
        }

        val saveBtn = Button(this).apply {
            text = "保存并测试连接"
            setOnClickListener {
                val url = urlInput.text.toString().trim().trimEnd('/')
                if (!WingsProtocol.isAllowedServerUrl(url)) {
                    Toast.makeText(this@SettingsActivity, "仅允许 HTTPS 或局域网/Tailscale 内网地址", Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                store.serverUrl = url
                store.deviceToken = tokenInput.text.toString().trim()
                store.notifWhitelistCsv = whitelistInput.text.toString().trim()
                thread {
                    val status = WingsApiClient(store).getStatus()
                    runOnUiThread {
                        if (status != null) {
                            Toast.makeText(
                                this@SettingsActivity,
                                "连接成功：" + status.optString("headline", "已同步"),
                                Toast.LENGTH_SHORT
                            ).show()
                            finish()
                        } else {
                            Toast.makeText(this@SettingsActivity, "暂未连上主机，请确认服务地址或网络", Toast.LENGTH_LONG).show()
                        }
                    }
                }
            }
        }

        val bubbleBtn = Button(this).apply {
            text = "🫧 开启 / 关闭系统透明贴边泡泡"
            setOnClickListener {
                if (!Settings.canDrawOverlays(this@SettingsActivity)) {
                    startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            Uri.parse("package:$packageName")
                        )
                    )
                    Toast.makeText(this@SettingsActivity, "请先授予悬浮窗权限，再点一次开启泡泡", Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                val svcIntent = Intent(this@SettingsActivity, FloatingBubbleService::class.java)
                if (store.bubbleEnabled) {
                    store.bubbleEnabled = false
                    stopService(svcIntent)
                    Toast.makeText(this@SettingsActivity, "已收起透明泡泡", Toast.LENGTH_SHORT).show()
                } else {
                    store.bubbleEnabled = true
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(svcIntent)
                    } else {
                        startService(svcIntent)
                    }
                    Toast.makeText(this@SettingsActivity, "透明泡泡已贴边浮现", Toast.LENGTH_SHORT).show()
                }
            }
        }

        val notifPermBtn = Button(this).apply {
            text = "🔔 授权白名单通知捕捉"
            setOnClickListener {
                startActivity(Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS"))
            }
        }

        val accPermBtn = Button(this).apply {
            text = "🤖 授权跨 App 无障碍协助（仅执行批准动作）"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        }

        listOf(header, sub, urlInput, tokenInput, whitelistInput, saveBtn, bubbleBtn, notifPermBtn, accPermBtn)
            .forEach { layout.addView(it) }

        val scroll = ScrollView(this).apply { addView(layout) }
        setContentView(scroll)
    }
}
