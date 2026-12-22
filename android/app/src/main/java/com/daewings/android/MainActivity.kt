package com.daewings.android

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat

class MainActivity : AppCompatActivity() {
    private lateinit var store: PrefsStore
    private lateinit var rootView: FrameLayout
    private lateinit var webView: WebView
    private lateinit var overlayBox: LinearLayout
    private lateinit var statusOverlay: TextView
    private lateinit var retryBtn: Button
    private lateinit var settingsBtn: Button
    private val handler = Handler(Looper.getMainLooper())
    private var fileUploadCallback: ValueCallback<Array<Uri>>? = null
    private var pendingPath: String = "/wings"

    private val fileChooserLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val cb = fileUploadCallback
            fileUploadCallback = null
            if (cb == null) return@registerForActivityResult
            val uris = WebChromeClient.FileChooserParams.parseResult(result.resultCode, result.data)
            cb.onReceiveValue(uris)
        }

    inner class WingsNativeBridge {
        @JavascriptInterface
        fun isAndroidApp(): Boolean = true

        @JavascriptInterface
        fun getMode(): String = if (store.standaloneMode) "standalone" else "remote"

        @JavascriptInterface
        fun openSettings() {
            runOnUiThread {
                startActivity(Intent(this@MainActivity, SettingsActivity::class.java))
            }
        }

        @JavascriptInterface
        fun setTheme(theme: String) {
            runOnUiThread {
                applySystemBarTheme(theme.trim().lowercase() == "dark")
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        store = PrefsStore(this)

        rootView = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        applySystemBarTheme(isDark = false)

        ViewCompat.setOnApplyWindowInsetsListener(rootView) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            @Suppress("DEPRECATION")
            settings.allowFileAccessFromFileURLs = false
            @Suppress("DEPRECATION")
            settings.allowUniversalAccessFromFileURLs = false
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            addJavascriptInterface(WingsNativeBridge(), "DaeWingsNative")

            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?
                ): Boolean {
                    fileUploadCallback?.onReceiveValue(null)
                    fileUploadCallback = filePathCallback
                    val chooser = fileChooserParams?.createIntent() ?: return false
                    return try {
                        fileChooserLauncher.launch(chooser)
                        true
                    } catch (_: Exception) {
                        fileUploadCallback = null
                        false
                    }
                }
            }
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val u = request?.url ?: return false
                    if (u.scheme.equals("file", ignoreCase = true)) {
                        return true
                    }
                    if (u.scheme.equals("daewings", ignoreCase = true)) {
                        handlePairUri(u)
                        return true
                    }
                    return false
                }
            }
        }

        overlayBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(56, 56, 56, 56)
            setBackgroundColor(Color.parseColor("#F5F7FB"))
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            visibility = View.GONE
        }

        statusOverlay = TextView(this).apply {
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#172033"))
            textSize = 15f
            text = "🪽 正在启动本机 Dae-Wings 内核…\n首次加载需解压运行环境，请稍候几秒"
        }

        retryBtn = Button(this).apply {
            text = "重新启动内核"
            visibility = View.GONE
            setOnClickListener { openWorkbenchPath(pendingPath) }
        }

        settingsBtn = Button(this).apply {
            text = "打开设置与权限"
            visibility = View.GONE
            setOnClickListener { startActivity(Intent(this@MainActivity, SettingsActivity::class.java)) }
        }

        overlayBox.addView(statusOverlay)
        overlayBox.addView(retryBtn)
        overlayBox.addView(settingsBtn)

        rootView.addView(webView)
        rootView.addView(overlayBox)
        setContentView(rootView)

        val openPath = intent?.getStringExtra("open_path") ?: "/wings"
        openWorkbenchPath(openPath)
        rootView.post { handlePairIntent(intent) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handlePairIntent(intent)
        val openPath = intent.getStringExtra("open_path")
        if (!openPath.isNullOrBlank()) {
            openWorkbenchPath(openPath)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    private fun applySystemBarTheme(isDark: Boolean) {
        val bgColor = if (isDark) Color.parseColor("#0F131C") else Color.parseColor("#F5F7FB")
        val navColor = if (isDark) Color.parseColor("#151A24") else Color.parseColor("#FFFFFF")
        rootView.setBackgroundColor(bgColor)
        @Suppress("DEPRECATION")
        window.statusBarColor = bgColor
        @Suppress("DEPRECATION")
        window.navigationBarColor = navColor
        val ctrl = WindowInsetsControllerCompat(window, rootView)
        ctrl.isAppearanceLightStatusBars = !isDark
        ctrl.isAppearanceLightNavigationBars = !isDark
    }

    private fun handlePairIntent(intent: Intent?) {
        val data = intent?.data ?: return
        handlePairUri(data)
    }

    private fun handlePairUri(uri: Uri) {
        val raw = uri.toString()
        val parsed = WingsProtocol.parsePairUri(raw)
        if (parsed == null) {
            Toast.makeText(this, "配对链接格式无效，已忽略", Toast.LENGTH_LONG).show()
            return
        }
        if (!WingsProtocol.isAllowedServerUrl(parsed.serverUrl)) {
            Toast.makeText(this, "拒绝非内网/HTTPS 地址", Toast.LENGTH_LONG).show()
            return
        }
        val validation = WingsProtocol.validatePairUri(raw)
        if (!validation.allowed || validation.info == null) {
            Toast.makeText(this, "拒绝非内网/HTTPS 地址", Toast.LENGTH_LONG).show()
            return
        }
        val approvedCandidate = validation.info
        val details = buildString {
            append("目标主机：${approvedCandidate.serverUrl}\n")
            append("设备名称：${approvedCandidate.deviceName}")
            if (approvedCandidate.deviceId.isNotBlank()) {
                append("\n设备标识：${approvedCandidate.deviceId}")
            }
            append("\n\n确认后将切换为远程联动模式，并更新服务端地址与伴侣设备令牌；控制台交互仍需操作员口令登录。若非本人发起，请点击取消。")
        }
        AlertDialog.Builder(this)
            .setTitle("确认远程配对切换")
            .setMessage(details)
            .setCancelable(true)
            .setNegativeButton("取消") { dialog, _ -> dialog.dismiss() }
            .setPositiveButton("确认切换") { _, _ ->
                if (!WingsProtocol.isAllowedServerUrl(approvedCandidate.serverUrl)) {
                    Toast.makeText(this, "拒绝非内网/HTTPS 地址", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                if (!store.isSecureTokenStorageAvailable) {
                    Toast.makeText(this, "设备安全存储不可用，无法保存令牌，请重新配对或使用本机独立模式", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                val applied = WingsProtocol.applyPairingDecision(confirmed = true, info = approvedCandidate) { approved ->
                    store.standaloneMode = false
                    store.serverUrl = approved.serverUrl
                    store.deviceToken = approved.token
                    store.deviceName = approved.deviceName
                    store.pairedDeviceId = approved.deviceId
                }
                if (!applied) {
                    Toast.makeText(this, "拒绝非内网/HTTPS 地址", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                Toast.makeText(this, "已切换为远程联动：${approvedCandidate.serverUrl}", Toast.LENGTH_SHORT).show()
                if (::webView.isInitialized) openWorkbenchPath("/wings")
            }
            .show()
    }

    private fun openWorkbenchPath(path: String) {
        pendingPath = if (path.startsWith("/")) path else "/$path"
        if (store.standaloneMode) {
            EmbeddedWingsService.ensureStarted(this)
            awaitEmbeddedKernelAndLoad(attemptsLeft = 150)
            return
        }
        if (!store.isConfigured()) {
            startActivity(Intent(this, SettingsActivity::class.java))
            return
        }
        overlayBox.visibility = View.GONE
        // Dual-track auth: WebView relies on operator password session cookie (`/auth/login`),
        // while background companion sync (`WingsApiClient`) uses the scoped `dwdev_` token.
        val target = store.activeBaseUrl() + pendingPath
        webView.loadUrl(target)
    }

    private fun awaitEmbeddedKernelAndLoad(attemptsLeft: Int) {
        if (EmbeddedRuntimeState.ready) {
            overlayBox.visibility = View.GONE
            retryBtn.visibility = View.GONE
            settingsBtn.visibility = View.GONE
            val target = EmbeddedRuntimeState.localBaseUrl() + pendingPath
            webView.loadUrl(target)
            return
        }
        val err = EmbeddedRuntimeState.lastError
        if (err.isNotBlank()) {
            overlayBox.visibility = View.VISIBLE
            statusOverlay.text = "⚠️ 本机内核启动失败：\n$err"
            retryBtn.visibility = View.VISIBLE
            settingsBtn.visibility = View.VISIBLE
            return
        }
        overlayBox.visibility = View.VISIBLE
        retryBtn.visibility = View.GONE
        settingsBtn.visibility = View.GONE
        if (attemptsLeft <= 0) {
            statusOverlay.text = "⏳ 本机内核初始化耗时较长，可点击重试或切换模式。"
            retryBtn.visibility = View.VISIBLE
            settingsBtn.visibility = View.VISIBLE
            return
        }
        handler.postDelayed({ awaitEmbeddedKernelAndLoad(attemptsLeft - 1) }, 200L)
    }
}
