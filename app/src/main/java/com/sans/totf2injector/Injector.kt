package com.sans.totf2injector

import android.content.Context
import java.io.File
import java.io.FileOutputStream

/**
 * Shared injector: stages the bundled frida-inject + v9 damage scripts,
 * injects them into the running game as root, and verifies the result.
 *
 * The game APK is NEVER touched — the original signature stays intact, so
 * Meta attestation passes and online works. (A re-signed TOTF2 APK gets
 * error 105 and is kicked — proven. That is why this is an injector app,
 * not a patcher APK.)
 *
 * The damage scripts are the v9 scripts, byte-identical (totf2-mods.js
 * md5 d3b88e927b43dd1c8c27c08ab08acf89, totf2-mods-debug.js md5
 * 8054bce64ba3359ae1c6273f536897b7). Nothing in the damage logic was
 * changed for this app — only the delivery changed.
 */
object Injector {

    const val TMP = "/data/local/tmp"
    const val GAME_PKG = "com.HalfbrickStudios.TheThrilloftheFight2"
    const val GAME_ACTIVITY = "com.unity3d.player.UnityPlayerActivity"
    const val INJECT_LOG = "$TMP/totf2-inject.log"
    const val WATCH_LOG = "$TMP/totf2-watch.log"

    private const val SCRIPT_QUIET = "totf2-mods.js"
    private const val SCRIPT_DEBUG = "totf2-mods-debug.js"

    /** Runs one command as root, returns (exitCode, combined output). */
    fun runSu(cmd: String): Pair<Int, String> {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val out = p.inputStream.bufferedReader().readText() +
                p.errorStream.bufferedReader().readText()
            val code = p.waitFor()
            Pair(code, out)
        } catch (e: Exception) {
            Pair(-1, e.toString())
        }
    }

    fun findPid(pkg: String): String? {
        val (code, out) = runSu("pidof $pkg")
        if (code != 0) return null
        val pid = out.trim().split("\\s+".toRegex()).firstOrNull().orEmpty()
        return if (pid.isNotEmpty() && pid.all { it.isDigit() }) pid else null
    }

    /** Launches the game and waits up to 20 s for its process. */
    fun launchGame(pkg: String): String? {
        runSu("am start -n $pkg/$GAME_ACTIVITY")
        repeat(10) {
            Thread.sleep(2000)
            findPid(pkg)?.let { return it }
        }
        return null
    }

    /**
     * Detects the installed game before anything is injected. TOTF2 just
     * updated, and sans does not want to install an APK because of it —
     * so the app works with whatever game is ALREADY installed and says
     * plainly whether the v9 hooks match it. The v9 offsets were derived
     * from build 2.0.1 / versionCode 893567; a newer build may have
     * shifted them, in which case the script's own prologue checks refuse
     * to install the hooks and say so in the log.
     */
    fun detectGame(ctx: Context, log: (String) -> Unit): Boolean {
        return try {
            @Suppress("DEPRECATION")
            val info = ctx.packageManager.getPackageInfo(GAME_PKG, 0)
            val versionName = info.versionName ?: "?"
            @Suppress("DEPRECATION")
            val versionCode = info.versionCode.toLong()
            log("Game detected: TOTF2 $versionName (versionCode $versionCode)")
            if (versionCode != 893567L) {
                log("WARNING: this game is newer than 2.0.1.893567 — the v9 hooks were built for that version and may not land. If VERIFY says the hooks did not install, tell me the new version and I will re-derive the offsets for it.")
                false
            } else {
                log("Game version matches v9 (2.0.1.893567)")
                true
            }
        } catch (e: Exception) {
            log("Game not installed? ($e)")
            false
        }
    }

    /** Detects libil2cpp.so mapped inside the running game process. */
    fun detectLibrary(pid: String, log: (String) -> Unit) {
        val (_, out) = runSu("grep libil2cpp.so /proc/$pid/maps | head -2")
        if (out.isBlank()) {
            log("Library not detected: libil2cpp.so is not mapped in the game yet — launch the game first")
        } else {
            log("Library detected:\n" + out.trim())
        }
    }

    /**
     * Injects the v9 script into the game. Launches the game first if it
     * is not running. Returns a short human line for the log; the caller
     * prints the verdict via [verify].
     */
    fun inject(ctx: Context, pkg: String, debug: Boolean, log: (String) -> Unit): Boolean {
        val scriptName = if (debug) SCRIPT_DEBUG else SCRIPT_QUIET
        log("== TOTF2 Injector (v9 ${if (debug) "debug" else "quiet"}) ==")
        detectGame(ctx, log)

        // 1. Stage frida-inject + the script from assets into our cache dir.
        val cacheInject = File(ctx.cacheDir, "frida-inject")
        val cacheJs = File(ctx.cacheDir, "totf2-mods.js")
        try {
            ctx.assets.open("frida-inject").use { input ->
                FileOutputStream(cacheInject).use { output -> input.copyTo(output) }
            }
            ctx.assets.open(scriptName).use { input ->
                FileOutputStream(cacheJs).use { output -> input.copyTo(output) }
            }
        } catch (e: Exception) {
            log("Missing bundled files in app assets: $e")
            return false
        }
        log("Staged frida-inject (${cacheInject.length()} bytes) + $scriptName")

        // 2. Copy them to /data/local/tmp as root.
        val (cpCode, cpOut) = runSu(
            "cp '${cacheInject.absolutePath}' $TMP/frida-inject && " +
                "cp '${cacheJs.absolutePath}' $TMP/totf2-mods.js && " +
                "chmod 755 $TMP/frida-inject && chmod 644 $TMP/totf2-mods.js && echo COPIED"
        )
        if (cpCode != 0 || !cpOut.contains("COPIED")) {
            log("Copy to $TMP failed: $cpOut")
            return false
        }

        // 3. Find the game PID, launching it if needed.
        var pid = findPid(pkg)
        if (pid == null) {
            log("Game isn't running — launching it...")
            pid = launchGame(pkg)
            if (pid == null) {
                log("Game did not start — launch $pkg yourself, then inject again")
                return false
            }
        }
        log("Game PID: $pid")
        detectLibrary(pid, log)

        // 4. Inject, detached — frida-inject stays attached in the
        // background; its output goes to totf2-inject.log.
        runSu("pkill -f 'frida-inject.*totf2-mods.js'; nohup $TMP/frida-inject -p $pid -s $TMP/totf2-mods.js > $INJECT_LOG 2>&1 &")
        Thread.sleep(5000)
        val (_, injectLog) = runSu("tail -5 $INJECT_LOG")
        if (injectLog.isNotBlank()) log(injectLog.trim()) else log("(no output from frida-inject yet)")
        return true
    }

    /**
     * One verdict line. Checks (a) frida-inject is alive, (b) the v9
     * script's 1s summary is flowing in the inject log.
     */
    fun verify(pkg: String, log: (String) -> Unit) {
        val pid = findPid(pkg)
        if (pid == null) {
            log("VERDICT: Game isn't running")
            return
        }
        val (_, pgrepOut) = runSu("pgrep -f frida-inject")
        if (pgrepOut.trim().isEmpty()) {
            log("VERDICT: NOT LIVE — frida-inject is not running, tap INJECT")
            return
        }
        val (_, tail) = runSu("tail -3 $INJECT_LOG")
        if (tail.isNotBlank()) log(tail.trim())
        val (_, summary) = runSu("grep -m1 '1s summary' $INJECT_LOG")
        if (summary.contains("1s summary")) {
            // Show the live counters straight from the summary line.
            val counters = summary.substringAfter("1s summary:").substringBefore("---").trim()
            log("VERDICT: MOD LIVE — $counters")
        } else if (tail.contains("[TOTF2]")) {
            log("VERDICT: LOADED — script is running, play a match and tap VERIFY again for counters")
        } else {
            log("VERDICT: LOADED BUT NOT RUNNING — injector is in the game but no script output yet. Wait 30s and tap VERIFY again")
        }
    }
}
