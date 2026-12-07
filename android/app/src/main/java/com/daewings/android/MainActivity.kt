package com.daewings.android

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private lateinit var store: PrefsStore
    private lateinit var webView: WebView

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
        val titleTv = TextView(this).apply {
            text = "🪽 Dae-Wings"
            textSize = 16f
            setTextColor(0xFF172033.toInt())
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val briefBtn = Button(this).apply {
            text = "昨日复盘"
            setOnClickListener { loadWorkbenchPath("/wings#brief") }
        }
        val settingsBtn = Button(this).apply {
            text = "联动设置"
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
            webChromeClient = WebChromeClient()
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

        val container = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            addView(webView)
        }

        root.addView(topBar)
        root.addView(container)
        setContentView(root)

        val openPath = intent?.getStringExtra("open_path") ?: "/wings"
        loadWorkbenchPath(openPath)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handlePairIntent(intent)
        val openPath = intent.getStringExtra("open_path")
        if (!openPath.isNullOrBlank()) {
            loadWorkbenchPath(openPath)
        }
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
        store.serverUrl = parsed.serverUrl
        store.deviceToken = parsed.token
        store.deviceName = parsed.deviceName
        Toast.makeText(this, "已绑定主机：${parsed.serverUrl}", Toast.LENGTH_SHORT).show()
        if (::webView.isInitialized) loadWorkbenchPath("/wings")
    }

    private fun loadWorkbenchPath(path: String) {
        if (!store.isConfigured()) {
            startActivity(Intent(this, SettingsActivity::class.java))
            return
        }
        val target = store.serverUrl + (if (path.startsWith("/")) path else "/$path")
        val headers = if (store.deviceToken.isNotBlank()) {
            mapOf("Authorization" to "Bearer ${store.deviceToken}")
        } else {
            emptyMap()
        }
        webView.loadUrl(target, headers)
    }
}
