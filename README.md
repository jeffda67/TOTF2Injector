# TOTF2 Injector

Auto-injects the v9 Thrill of the Fight 2 damage mods into the **original**
game on your Quest, with root. No PC, no Termux.

- **INJECT NOW** — launches TOTF2 if it is not running, then injects.
- **AUTO** — watches for the game and injects the moment it launches.
  Leave it on, just play.
- **VERIFY** — one line: MOD LIVE / NOT LIVE / LOADED BUT NOT RUNNING,
  plus the live counters in Debug mode.

## Why an injector, not a patcher APK

A re-signed TOTF2 APK gets attestation error 105 and is kicked from
online — the server checks the signing cert. This app never touches the
game APK, so the original signature (and attestation) stays intact and
online works.

## Damage

The damage scripts are the v9 scripts, byte-identical
(`totf2-mods.js` md5 `d3b88e927b43dd1c8c27c08ab08acf89`,
`totf2-mods-debug.js` md5 `8054bce64ba3359ae1c6273f536897b7`).
Nothing in the damage logic was changed for this app — only the delivery.

Defense (D8-1 + D1) zeroes damage for the local boxer only; offense (O1)
forges max-damage packets on your landed punches. Watch the counters in
Debug mode: `zeroed=` + `guarded=` climbing with no knockdown = defense
holds; `forgedMkb=` climbing + opponent goes down = offense works.

## Build

GitHub Actions (`.github/workflows/android.yml`) builds the debug APK on
every push to main. `frida-inject` 17.28.0 is downloaded at build time
(md5-checked) and is not stored in the repo.

## Requirements

- Rooted Quest (Singularity/Magisk) — injection needs root.
- Original TOTF2 installed (`com.HalfbrickStudios.TheThrilloftheFight2`).
- Play a real online match to test; AI/training does not prove the
  online path.
