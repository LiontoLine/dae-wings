package com.daewings.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.io.File
import kotlin.concurrent.thread

object EmbeddedRuntimeState {
    @Volatile
    var localPort: Int = 13475

    @Volatile
    var ready: Boolean = false

    @Volatile
    var starting: Boolean = false

    @Volatile
    var lastError: String = ""

    fun localBaseUrl(): String = "http://127.0.0.1:$localPort"
}

/** Foreground Service running the complete isomorphic Dae-Wings Python 3.12 runtime on-device. */
class EmbeddedWingsService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startForegroundKernelNotification()
        bootKernelAsync()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        bootKernelAsync()
        return START_STICKY
    }

    private fun startForegroundKernelNotification() {
        val channelId = "dae_wings_kernel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(
                    channelId,
                    "Dae-Wings 本地独立内核",
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
        val notif = NotificationCompat.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_wings)
            .setContentTitle("Dae-Wings 独立内核运行中")
            .setContentText("本机工作区、记忆星云与动态雷达就绪")
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(9011, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(9011, notif)
        }
    }

    private fun bootKernelAsync() {
        if (EmbeddedRuntimeState.ready || EmbeddedRuntimeState.starting) return
        EmbeddedRuntimeState.starting = true
        EmbeddedRuntimeState.lastError = ""
        thread(start = true, isDaemon = true, name = "dae-wings-kernel-boot") {
            try {
                if (!Python.isStarted()) {
                    Python.start(AndroidPlatform(applicationContext))
                }
                val wsDir = File(filesDir, "dae-wings-workspace")
                wsDir.mkdirs()
                val py = Python.getInstance()
                val mod = py.getModule("wings_android_entry")
                val portObj = mod.callAttr("start_embedded_server", wsDir.absolutePath, 13475)
                EmbeddedRuntimeState.localPort = portObj.toInt()
                EmbeddedRuntimeState.ready = true
            } catch (t: Throwable) {
                EmbeddedRuntimeState.lastError = t.message ?: t.javaClass.simpleName
                EmbeddedRuntimeState.ready = false
            } finally {
                EmbeddedRuntimeState.starting = false
            }
        }
    }

    override fun onDestroy() {
        try {
            if (Python.isStarted()) {
                Python.getInstance().getModule("wings_android_entry").callAttr("stop_embedded_server")
            }
        } catch (_: Throwable) {
            // Best-effort clean shutdown
        }
        EmbeddedRuntimeState.ready = false
        super.onDestroy()
    }

    companion object {
        fun ensureStarted(context: Context) {
            val intent = Intent(context, EmbeddedWingsService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }
}
