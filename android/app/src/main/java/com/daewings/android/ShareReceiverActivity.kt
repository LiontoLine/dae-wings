package com.daewings.android

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import kotlin.concurrent.thread

/** Capability 1: Receive Android System Share Sheet content and feed it into Dae-Wings. */
class ShareReceiverActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = PrefsStore(this)
        if (store.standaloneMode) {
            EmbeddedWingsService.ensureStarted(this)
        }

        val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT) ?: ""
        val sharedSubject = intent?.getStringExtra(Intent.EXTRA_SUBJECT) ?: ""
        val callingPkg = referrer?.host ?: "Android"

        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(42, 38, 42, 38)
        }
        val titleTv = TextView(this).apply {
            text = "🪽 交给 Dae-Wings 整理"
            textSize = 18f
        }
        val previewTv = TextView(this).apply {
            text = (sharedSubject + "\n" + sharedText).trim().take(240).ifEmpty { "(已附带分享条目)" }
            setPadding(0, 12, 0, 16)
        }
        val autoChatChk = CheckBox(this).apply {
            text = "立刻帮我提炼要点与待办"
            isChecked = true
        }
        val sendBtn = Button(this).apply {
            text = "发送到我的 Dae-Wings"
            setOnClickListener {
                isEnabled = false
                thread {
                    if (store.standaloneMode && !EmbeddedRuntimeState.ready) {
                        val deadline = System.currentTimeMillis() + 15_000L
                        while (!EmbeddedRuntimeState.ready && EmbeddedRuntimeState.lastError.isBlank() && System.currentTimeMillis() < deadline) {
                            Thread.sleep(200)
                        }
                    }
                    val ok = WingsApiClient(store).postShare(
                        title = sharedSubject,
                        text = sharedText,
                        url = extractFirstUrl(sharedText),
                        sourceApp = callingPkg,
                        autoChat = autoChatChk.isChecked,
                    )
                    runOnUiThread {
                        Toast.makeText(
                            this@ShareReceiverActivity,
                            if (ok) "已送达 Dae-Wings 收件箱" else "发送失败，请检查主机连接",
                            Toast.LENGTH_SHORT
                        ).show()
                        finish()
                    }
                }
            }
        }

        box.addView(titleTv)
        box.addView(previewTv)
        box.addView(autoChatChk)
        box.addView(sendBtn)
        setContentView(box)
    }

    private fun extractFirstUrl(text: String): String {
        val m = Regex("https?://[^\\s]+").find(text)
        return m?.value ?: ""
    }
}
