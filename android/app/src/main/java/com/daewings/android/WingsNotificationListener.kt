package com.daewings.android

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.Executors

/** Capability 2: Capture whitelisted app notifications and summarize them into Yesterday's Daily Report. */
class WingsNotificationListener : NotificationListenerService() {
    private val executor = Executors.newSingleThreadExecutor()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val item = sbn ?: return
        val store = PrefsStore(applicationContext)
        if (!store.isConfigured()) return

        val extras = item.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val body = (
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT)
                ?: extras.getCharSequence(Notification.EXTRA_TEXT)
            )?.toString() ?: ""
        val pkg = item.packageName ?: return

        if (!WingsProtocol.shouldCaptureNotification(pkg, store.notifWhitelistCsv, title, body, item.isOngoing)) {
            return
        }

        val label = try {
            val ai = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(ai).toString()
        } catch (_: Exception) {
            pkg.substringAfterLast('.')
        }

        executor.execute {
            WingsApiClient(store).postNotification(
                appPackage = pkg,
                appLabel = label,
                title = title,
                body = body,
            )
        }
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
