package com.sans.totf2injector

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File

/**
 * TOTF2 Injector — one screen, no libraries.
 *
 * Injects the v9 TOTF2 damage scripts into the ORIGINAL running game with
 * frida-inject (root). The game APK is never touched, so its signature
 * stays original and Meta attestation passes — online works. A re-signed
 * TOTF2 APK gets attestation error 105 and is kicked; that is why this
 * app injects instead of patching.
 *
 * Damage scripts are v9, byte-identical. Nothing in the damage logic was
 * changed — only the delivery: INJECT NOW (launches the game if needed),
 * or AUTO (watches for the game and injects the moment it launches).
 */
class MainActivity : Activity() {

    private lateinit var rootStatus: TextView
    private lateinit var modeButton: Button
    private lateinit var autoButton: Button
    private lateinit var injectButton: Button
    private lateinit var logView: TextView
    private lateinit var scrollView: ScrollView

    private var debug = false
    private var autoOn = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences(WatchService.PREFS, Context.MODE_PRIVATE)
        debug = prefs.getBoolean(WatchService.KEY_DEBUG, false)
        autoOn = prefs.getBoolean(WatchService.KEY_AUTO, false)
        buildUi()
        checkRoot()
    }

    // ---------- UI ----------

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun buildUi() {
        val pad = dp(16)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        root.addView(TextView(this).apply {
            text = "TOTF2 Injector"
            textSize = 26f
            setPadding(0, 0, 0, dp(4))
        })
        root.addView(TextView(this).apply {
            text = "Auto-injects the v9 damage mods into the original game. No re-sign, online still works."
            setPadding(0, 0, 0, dp(12))
        })

        rootStatus = TextView(this).apply {
            text = "Root: checking..."
            textSize = 16f
            setPadding(0, 0, 0, dp(12))
        }
        root.addView(rootStatus)

        modeButton = Button(this).apply {
            text = if (debug) "Mode: Debug (live counters)" else "Mode: Quiet"
            setOnClickListener {
                debug = !debug
                getSharedPreferences(WatchService.PREFS, Context.MODE_PRIVATE).edit()
                    .putBoolean(WatchService.KEY_DEBUG, debug).apply()
                text = if (debug) "Mode: Debug (live counters)" else "Mode: Quiet"
                log(if (debug) "Debug mode — the log shows live counters" else "Quiet mode")
            }
        }
        root.addView(modeButton)

        injectButton = Button(this).apply {
            text = "INJECT NOW"
            textSize = 22f
            gravity = Gravity.CENTER
            setOnClickListener { onInject() }
        }
        val injectParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        injectParams.topMargin = dp(12)
        injectParams.bottomMargin = dp(12)
        root.addView(injectButton, injectParams)

        autoButton = Button(this).apply {
            text = if (autoOn) "AUTO: ON — tap to stop" else "AUTO: OFF — inject when the game launches"
            textSize = 18f
            gravity = Gravity.CENTER
            setOnClickListener { onAutoToggle() }
        }
        root.addView(autoButton, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        val verifyButton = Button(this).apply {
            text = "VERIFY"
            textSize = 18f
            gravity = Gravity.CENTER
            setOnClickListener { onVerify() }
        }
        val verifyParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        verifyParams.topMargin = dp(12)
        root.addView(verifyButton, verifyParams)

        root.addView(TextView(this).apply { text = "Log" })
        logView = TextView(this).apply {
            textSize = 13f
            setTextIsSelectable(true)
        }
        root.addView(logView)

        scrollView = ScrollView(this).apply { addView(root) }
        setContentView(scrollView)
    }

    // ---------- Log ----------

    private fun log(msg: String) {
        runOnUiThread {
            logView.append(msg + "\n")
            scrollView.post { scrollView.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    // ---------- Root ----------

    private fun checkRoot() {
        Thread {
            val (code, out) = Injector.runSu("id")
            runOnUiThread {
                rootStatus.text = if (code == 0 && out.contains("uid=0")) {
                    "Root: OK"
                } else {
                    "Root: not available — the injector needs root"
                }
            }
        }.start()
    }

    // ---------- Actions ----------

    private fun onInject() {
        injectButton.isEnabled = false
        Thread {
            try {
                Injector.inject(this, Injector.GAME_PKG, debug) { log(it) }
                Injector.verify(Injector.GAME_PKG) { log(it) }
            } catch (e: Throwable) {
                log("Inject failed: $e")
            } finally {
                runOnUiThread { injectButton.isEnabled = true }
            }
        }.start()
    }

    private fun onAutoToggle() {
        val prefs = getSharedPreferences(WatchService.PREFS, Context.MODE_PRIVATE)
        if (!autoOn) {
            try {
                startForegroundService(Intent(this, WatchService::class.java))
                autoOn = true
                prefs.edit().putBoolean(WatchService.KEY_AUTO, true).apply()
                autoButton.text = "AUTO: ON — tap to stop"
                log("AUTO on — launch TOTF2 and the mod injects itself. Leave the app open or in the background; the watch keeps running.")
            } catch (e: Throwable) {
                log("Could not start AUTO watch: $e")
            }
        } else {
            stopService(Intent(this, WatchService::class.java))
            autoOn = false
            prefs.edit().putBoolean(WatchService.KEY_AUTO, false).apply()
            autoButton.text = "AUTO: OFF — inject when the game launches"
            log("AUTO off")
        }
    }

    private fun onVerify() {
        Thread {
            try {
                Injector.verify(Injector.GAME_PKG) { log(it) }
                val (_, watch) = Injector.runSu("tail -5 ${Injector.WATCH_LOG}")
                if (watch.isNotBlank()) log("--- auto watch ---\n" + watch.trim())
            } catch (e: Throwable) {
                log("Verify failed: $e")
            }
        }.start()
    }
}
