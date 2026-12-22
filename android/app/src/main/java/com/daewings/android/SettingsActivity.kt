package com.daewings.android

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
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
            text = "🪽 Dae-Wings 运行模式与系统权限"
            textSize = 20f
        }
        val sub = TextView(this).apply {
            text = "默认启用【本机独立运行】：直接在手机内置完整 Python + Dae-Wings 内核工作，无需连接电脑；如需与电脑同步也可切换远程主机。"
            setPadding(0, 8, 0, 20)
        }

        val modeGroup = RadioGroup(this)
        val rbStandalone = RadioButton(this).apply {
            id = 1001
            text = "📱 本机独立运行（完整内核 · 无需电脑）"
        }
        val rbRemote = RadioButton(this).apply {
            id = 1002
            text = "🖥️ 连接电脑主机（Tailscale / 局域网协同）"
        }
        modeGroup.addView(rbStandalone)
        modeGroup.addView(rbRemote)
        modeGroup.check(if (store.standaloneMode) rbStandalone.id else rbRemote.id)

        val urlInput = EditText(this).apply {
            hint = "（可选）电脑主机地址，如 http://100.x.x.x:13475"
            setText(store.serverUrl)
        }
        val tokenInput = EditText(this).apply {
            hint = "（可选）设备配对令牌（dwdev_...）"
            setText(store.deviceToken)
        }
        val whitelistInput = EditText(this).apply {
            hint = "通知捕捉白名单包名（逗号分隔）"
            setText(store.notifWhitelistCsv)
        }

        val saveBtn = Button(this).apply {
            text = "保存配置并检测运行状态"
            setOnClickListener {
                val useStandalone = modeGroup.checkedRadioButtonId == rbStandalone.id
                val rawUrl = urlInput.text.toString().trim()
                val rawToken = tokenInput.text.toString().trim()
                val parsedPair = WingsProtocol.parsePairUri(rawUrl) ?: WingsProtocol.parsePairUri(rawToken)
                val url = (parsedPair?.serverUrl ?: rawUrl).trim().trimEnd('/')
                val tok = (parsedPair?.token ?: rawToken).trim()
                if (!useStandalone && !WingsProtocol.isAllowedServerUrl(url)) {
                    Toast.makeText(
                        this@SettingsActivity,
                        "远程模式仅允许 HTTPS 或局域网/Tailscale 内网地址",
                        Toast.LENGTH_LONG
                    ).show()
                    return@setOnClickListener
                }
                if (!useStandalone && tok.isNotEmpty() && !store.isSecureTokenStorageAvailable) {
                    Toast.makeText(
                        this@SettingsActivity,
                        "设备安全密钥库不可用，无法保存令牌，请重新配对或切换本机独立运行",
                        Toast.LENGTH_LONG
                    ).show()
                    return@setOnClickListener
                }
                val prevUrl = store.serverUrl
                val prevToken = store.deviceToken
                store.standaloneMode = useStandalone
                store.serverUrl = url
                store.deviceToken = tok
                if (parsedPair != null && parsedPair.deviceId.isNotBlank()) {
                    store.pairedDeviceId = parsedPair.deviceId
                    if (parsedPair.deviceName.isNotBlank()) {
                        store.deviceName = parsedPair.deviceName
                    }
                } else if (url != prevUrl || tok != prevToken) {
                    store.pairedDeviceId = ""
                }
                store.notifWhitelistCsv = whitelistInput.text.toString().trim()

                if (useStandalone) {
                    EmbeddedWingsService.ensureStarted(this@SettingsActivity)
                    Toast.makeText(this@SettingsActivity, "已切换为本机独立内核运行", Toast.LENGTH_SHORT).show()
                    finish()
                    return@setOnClickListener
                }

                thread {
                    val status = WingsApiClient(store).getStatus()
                    if (status != null) {
                        val authDevId = status.optString("authenticated_device_id", "").trim()
                        if (authDevId.isNotEmpty()) {
                            store.pairedDeviceId = authDevId
                        }
                    }
                    runOnUiThread {
                        if (status != null) {
                            Toast.makeText(
                                this@SettingsActivity,
                                "远程连接成功：" + status.optString("headline", "已同步"),
                                Toast.LENGTH_SHORT
                            ).show()
                            finish()
                        } else {
                            Toast.makeText(
                                this@SettingsActivity,
                                "暂未连上电脑主机，请检查地址或 Tailscale",
                                Toast.LENGTH_LONG
                            ).show()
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

        listOf(
            header,
            sub,
            modeGroup,
            urlInput,
            tokenInput,
            whitelistInput,
            saveBtn,
            bubbleBtn,
            notifPermBtn,
            accPermBtn
        ).forEach { layout.addView(it) }

        val scroll = ScrollView(this).apply { addView(layout) }
        setContentView(scroll)
    }
}
