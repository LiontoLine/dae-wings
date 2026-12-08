package com.daewings.android

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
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
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private lateinit var store: PrefsStore
    private lateinit var webView: WebView
    private lateinit var titleTv: TextView
    private lateinit var statusOverlay: TextView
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

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = PrefsStore(this)
        handlePairIntent(intent)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(28, 20, 28, 16)
            setBackgroundColor(0xFFF5F7FB.toInt())
        }
        titleTv = TextView(this).apply {
            textSize = 15f
            setTextColor(0xFF172033.toInt())
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        updateHeaderTitle()

        val briefBtn = Button(this).apply {
            text = "昨日复盘"
            setOnClickListener { openWorkbenchPath("/wings#brief") }
        }
        val settingsBtn = Button(this).apply {
            text = "设置与权限"
            setOnClickListener { startActivity(Intent(this@MainActivity, SettingsActivity::class.java)) }
        }
        topBar.addView(titleTv)
        topBar.addView(briefBtn)
        topBar.addView(settingsBtn)

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = true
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
                    if (u.scheme == "daewings") {
                        handlePairUri(u)
                        return true
                    }
                    return false
                }
            }
        }

        statusOverlay = TextView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            setBackgroundColor(0xFFF5F7FB.toInt())
            setTextColor(0xFF334155.toInt())
            textSize = 15f
            text = "🪽 正在唤醒本机 Dae-Wings 独立内核…\n首次加载需解压运行环境，请稍候几秒"
            visibility = View.GONE
        }

        val container = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            addView(webView)
            addView(statusOverlay)
        }

        root.addView(topBar)
        root.addView(container)
        setContentView(root)

        val openPath = intent?.getStringExtra("open_path") ?: "/wings"
        openWorkbenchPath(openPath)
    }

    override fun onResume() {
        super.onResume()
        updateHeaderTitle()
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

    private fun updateHeaderTitle() {
        if (!::titleTv.isInitialized) return
        titleTv.text = if (store.standaloneMode) "🪽 Dae-Wings · 本机独立" else "🪽 Dae-Wings · 远程主机"
    }

    private fun handlePairIntent(intent: Intent?) {
        val data = intent?.data ?: return
        handlePairUri(data)
    }

    private fun handlePairUri(uri: Uri) {
        val parsed = WingsProtocol.parsePairUri(uri.toString()) ?: return
        if (!WingsProtocol.isAllowedServerUrl(parsed.serverUrl)) {
            Toast.makeText(this, "拒绝非内网/HTTPS 地址", Toast.LENGTH_LONG).show()
            return
        }
        store.standaloneMode = false
        store.serverUrl = parsed.serverUrl
        store.deviceToken = parsed.token
        store.deviceName = parsed.deviceName
        updateHeaderTitle()
        Toast.makeText(this, "已切换为远程联动：${parsed.serverUrl}", Toast.LENGTH_SHORT).show()
        if (::webView.isInitialized) openWorkbenchPath("/wings")
    }

    private fun openWorkbenchPath(path: String) {
        pendingPath = if (path.startsWith("/")) path else "/$path"
        updateHeaderTitle()
        if (store.standaloneMode) {
            EmbeddedWingsService.ensureStarted(this)
            awaitEmbeddedKernelAndLoad(attemptsLeft = 150)
            return
        }
        if (!store.isConfigured()) {
            startActivity(Intent(this, SettingsActivity::class.java))
            return
        }
        statusOverlay.visibility = View.GONE
        val target = store.activeBaseUrl() + pendingPath
        val tok = store.activeToken()
        val headers = if (tok.isNotBlank()) mapOf("Authorization" to "Bearer $tok") else emptyMap()
        webView.loadUrl(target, headers)
    }

    private fun awaitEmbeddedKernelAndLoad(attemptsLeft: Int) {
        if (EmbeddedRuntimeState.ready) {
            statusOverlay.visibility = View.GONE
            val target = EmbeddedRuntimeState.localBaseUrl() + pendingPath
            webView.loadUrl(target)
            return
        }
        val err = EmbeddedRuntimeState.lastError
        if (err.isNotBlank()) {
            statusOverlay.visibility = View.VISIBLE
            statusOverlay.text = "⚠️ 本机内核启动失败：\n$err\n\n可点击右上角「设置与权限」重试或切换模式。"
            return
        }
        statusOverlay.visibility = View.VISIBLE
        if (attemptsLeft <= 0) {
            statusOverlay.text = "⏳ 本机内核初始化耗时较长，请点击「设置与权限」或稍后重试。"
            return
        }
        handler.postDelayed({ awaitEmbeddedKernelAndLoad(attemptsLeft - 1) }, 200L)
    }
}
