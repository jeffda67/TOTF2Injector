# TOTF2 Injector — build record

## What it is

An injector APP for Thrill of the Fight 2 (Quest), built 2026-12-04 at
sans's ask: "a patcher apk for mainly that game that injects it
automatically in the game" + "do NOT mess up the damage".

It is an **injector, not a patcher**: it injects the v9 Frida scripts
into the ORIGINAL running game with frida-inject as root. The game APK
is never touched, so the original signature stays intact and Meta
attestation passes — online works. A re-signed TOTF2 APK is a proven
dead end (attestation error 105, server kicks). The app is named for
what sans asked for, built the way that actually works online.

## Damage — untouched

The damage scripts are the v9 scripts, byte-identical, copied from
`~/workspace/thrill-of-the-fight-2/termux/`:

| File | md5 |
|---|---|
| `app/src/main/assets/totf2-mods.js` | `d3b88e927b43dd1c8c27c08ab08acf89` |
| `app/src/main/assets/totf2-mods-debug.js` | `8054bce64ba3359ae1c6273f536897b7` |

Nothing in the damage logic was changed — no re-verification of D8/D9
needed, only the delivery changed. Full damage history: `D9_BUILD.md`,
`D8_DIAGNOSIS.md` in `~/workspace/thrill-of-the-fight-2/`.

## App

Package `com.sans.totf2injector`, Kotlin, single Activity, plain Views,
zero libraries, minSdk 29, targetSdk 34. Files:

- `app/src/main/java/com/sans/totf2injector/MainActivity.kt` — one
  screen: root status, Mode toggle (Quiet/Debug), INJECT NOW, AUTO
  toggle, VERIFY, log view.
- `app/src/main/java/com/sans/totf2injector/Injector.kt` — shared
  engine: `runSu`, `findPid`, `launchGame` (am start
  UnityPlayerActivity, waits up to 20 s), `inject` (stages assets from
  the APK, copies to /data/local/tmp as root, kills any old injector,
  `nohup frida-inject -p $PID -s totf2-mods.js`), `verify` (frida
  alive + 1s-summary counters from the inject log → one VERDICT line).
- `app/src/main/java/com/sans/totf2injector/WatchService.kt` —
  foreground service (`dataSync` type): polls `pidof` every 2 s,
  injects once per game launch (tracked by PID), writes status to
  `/data/local/tmp/totf2-watch.log`, updates its notification.
  Debug flag shared via SharedPreferences.
- `app/src/main/assets/` — the two v9 scripts. `frida-inject` is NOT
  in the repo: the CI workflow downloads frida-inject 17.28.0
  android-arm64 from the Frida release and md5-checks it
  (`cd28e21d009190639f6227498e747a9c`) before building.

## Verification (VM)

- Kotlin UI compiles cleanly with kotlinc 2.0.20 against android.jar
  API 34 (see below).
- frida-inject + scripts are assets only — no engine logic to run on
  the JVM. On-device inject + online match is the gate (sans tests).

## v1 limits

- Root required (injection via su). No root = the app says so on the
  home screen.
- TOTF2 only (package is fixed to
  `com.HalfbrickStudios.TheThrilloftheFight2`).
- AUTO watch runs until turned off; Android may still kill the service
  under heavy memory pressure — reopen the app and tap AUTO again.
- On-device test pending: INJECT NOW + AUTO + VERDICT in a real online
  match (counters: `zeroed=`/`guarded=` climbing + no knockdown =
  defense holds; `forgedMkb=` climbing + opponent down = offense works).

## Update 2.1 — version detection (2026-12-04 ~21:41 EST)

TOTF2 update **2.1 / 2.1.0 went live ~2026-12-02/03** — a big one:
upgraded to **Unity 6** (was Unity 2022.3.62f2), rebuilt Career Mode,
and a **new damage ruleset**. The v9 offsets were derived from
2.0.1 / versionCode 893567 (Unity 2022); they will very likely NOT
land on 2.1, and the damage pipeline itself may have changed.

That is why the app detects instead of assuming: `Injector.detectGame`
reads the installed versionName/versionCode and warns when it is not
893567, and `detectLibrary` confirms libil2cpp.so is mapped in the
running game process before injecting. The v9 scripts also verify
every hook prologue at runtime and refuse to install a hook whose
bytes do not match — so a wrong version fails safe (log says the hook
did not install) instead of crashing or corrupting damage.

To make the mods work on 2.1, the offsets must be re-derived from the
new build's libil2cpp.so + global-metadata.dat (needs the new APK, the
way 2.0.1 came as a Gofile link). If the new damage ruleset moved the
pipeline, that is re-investigation work, not just an offset update.
