package com.sans.totf2injector

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder

/**
 * AUTO watch: a foreground service that polls for the game every 2 s and
 * injects the v9 script the moment its process appears. Injects once per
 * game launch (tracked by PID) — relaunch the game and it injects again
 * by itself. Status lines go to [Injector.WATCH_LOG]; the activity shows
 * them with VERIFY.
 */
class WatchService : Service() {

    companion object {
        const val CHANNEL_ID = "totf2-injector-watch"
        const val NOTIF_ID = 1
        const val PREFS = "totf2injector"
        const val KEY_AUTO = "auto_on"
        const val KEY_DEBUG = "debug"
    }

    @Volatile
    private var running = false
    private var lastPid: String? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID, "TOTF2 auto-inject",
                NotificationManager.IMPORTANCE_LOW
            )
        )
        startForeground(NOTIF_ID, buildNotif("Watching for TOTF2..."))
        running = true
        Thread {
            val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            while (running) {
                try {
                    val pid = Injector.findPid(Injector.GAME_PKG)
                    if (pid != null && pid != lastPid) {
                        lastPid = pid
                        val debug = prefs.getBoolean(KEY_DEBUG, false)
                        val lines = StringBuilder()
                        val ok = Injector.inject(
                            applicationContext, Injector.GAME_PKG, debug
                        ) { lines.append(it).append("\n") }
                        val stamp = java.text.SimpleDateFormat(
                            "HH:mm:ss", java.util.Locale.US
                        ).format(java.util.Date())
                        // Write the status via a cache file + su cat — never
                        // interpolate log lines into a shell command.
                        try {
                            val tmp = java.io.File(cacheDir, "watch-status.txt")
                            tmp.writeText("[$stamp] auto-inject pid=$pid ok=$ok\n$lines")
                            Injector.runSu("cat '${tmp.absolutePath}' >> ${Injector.WATCH_LOG}")
                        } catch (e: Throwable) {
                        }
                        updateNotif(if (ok) "Injected into TOTF2 (pid $pid)" else "Auto-inject failed — open the app")
                    } else if (pid == null) {
                        lastPid = null
                    }
                } catch (e: Throwable) {
                    // Never let the watch thread die on one bad poll.
                }
                Thread.sleep(2000)
            }
        }.start()
    }

    private fun buildNotif(text: String): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("TOTF2 Injector — AUTO on")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
    }

    private fun updateNotif(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotif(text))
    }

    override fun onDestroy() {
        running = false
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_AUTO, false).apply()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }
}
