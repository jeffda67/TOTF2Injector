/* ==========================================================================
 * Thrill of the Fight 2 — Frida DEBUG agent (PC client, frida-server
 * on the Quest as root). NO APK repack, NO gadget, NO .so.
 * Package com.HalfbrickStudios.TheThrilloftheFight2 2.0.1 / 893567,
 * Unity 2022.3.62f2, IL2CPP metadata v31, arm64-v8a only.
 *
 * Load on PC: frida -U -n "The Thrill of the Fight 2" -l totf2-mods-debug.js
 * (or spawn it: frida -U -f com.HalfbrickStudios.TheThrilloftheFight2
 *  -l totf2-mods-debug.js --no-pause)
 *
 * Same mod logic as totf2-mods.js (runtime il2cpp field writes + two
 * in-memory code patches, always on: max damage, 10s knockdowns,
 * never TKO, infinite stamina) but with VERBOSE startup logging so a
 * silent failure is impossible to miss:
 *   - each il2cpp export is resolved individually with its own
 *     success/failure log (startup only)
 *   - every code patch logs expected vs actual bytes before and
 *     after the write (startup only)
 *   - the FIRST resolveScene logs every field write with
 *     before/after values; after that, ONE summary line per second
 *     (counts, P1/P2, D5a status, blocked)
 *   - log lines go to console.log only (no send() echo doubling
 *     every line in the frida CLI)
 * DEFENSE (D5, same as totf2-mods.js): no damage taken, never knocked
 * down for the local player only — D5a hooks
 * MatchNetworked.OnMatchDamageReceived (RVA 0x29918D8) and drops
 * every incoming network damage packet; D5b zeroes the local
 * controller's BodyTrauma (CurrentTrauma 0x24, capacity 0x20 ->
 * 100000) every 50 ms, identified via DamageController.
 * get_IsLocalPlayer() (RVA 0x28E5974); D1 (D7, replaces D5d) is a
 * synchronous guard on CharacterDamageController.
 * ProcessDamageReceived (RVA 0x28DEFE0) that forces the return
 * value to DamageType.None (0) in onLeave for the local
 * controller only (attach + onLeave, no return-address
 * rewriting — see the D5 comment in totf2-mods.js for the full
 * proof of the gap and why the old pc-skip layer crashed); C2
 * writes the local controller's runtime multiplier dicts to 0.0.
 * OFFENSE (D6, same as totf2-mods.js): max damage for REAL online
 * players — MatchNetworked.ProcessDamage (0x2990AE8) is the only
 * sender of MatchDamage packets and it returns early unless the
 * receiver is the local player (gate at 0x2990BCC-0x2990BD0), so
 * the client never sent a packet for a punch on a real opponent.
 * D6 forces the gate open (get_IsLocalPlayer returns 1 only when
 * called from that gate — return address read-only, never
 * written) and rewrites the outgoing packet inside the real
 * SendMatchDamage (0x2884AA0): damage fields -> 10000.0,
 * Type -> Knockdown, KnockdownDuration -> 10.0. Player is NEVER
 * touched — v5 wrote the opponent's NetworkPlayer there and it
 * addressed YOU on the other client (mirrored Ids), which is
 * why your own hits knocked you out; the game's own m_local
 * resolves to the opponent there. D6c also zeroes the damage
 * fields of incoming-hit packets (you took 0, D1), so the
 * opponent no longer KOs themself with their own punch.
 * Defense untouched. This debug build logs the first forged
 * packet (finalDamage before -> 10000.0) and carries D6 counts
 * in the 1s summary line.
 * D7 (defense v7 / offense v7) — real online match 2026-11-30:
 * D6v6 FAILED both ways (forged=1, gateForced=2 in a whole
 * match; guarded=23 but the user still got insta-KO'd).
 * D5d was a 100% NO-OP — ProcessDamageReceived takes its damage
 * floats in s0–s3, but D5d zeroed Frida args[3..6] (integer
 * registers x3–x6), which the function never reads. D1 replaces
 * it: onLeave retval.replace(0) for the local controller only
 * (MakeBoxerTakeDamage skips ALL knockdown bookkeeping when the
 * returned type is 0; ProcessDamageReceived only classifies, no
 * trauma stores — verified). O1 hooks Match.MakeBoxerTakeDamage
 * (0x2987008) and, on non-local receivers, builds a forged
 * 120-byte MatchDamageData (Player=m_local, Type=3, 10000.0,
 * 10.0 s) and calls SendMatchDamage directly — m_client/m_local
 * are cached from the live MatchNetworked (klass-checked; Match
 * is not a UnityEngine.Object, so it cannot be enumerated). O2
 * drops D6c's exact-match gate (backstop now). O3 nops the gate
 * tbz at 0x2990BD0. New counters in the 1s summary: forgedMkb=,
 * O3=, O1=, D1= (was D5d=), evtRaw=/evtFinal=/region= (O4
 * diagnostics from the stashed event at the first D6c forge).
 * D8 (defense v8 — D8_DIAGNOSIS.md). v7 still insta-KO'd on touch in
 * real online matches. Both D7 premises are TRUE (ProcessDamageReceived
 * only classifies; MKB skips all knockdown bookkeeping on type 0) and
 * there is no return-independent KO path — so D1 almost certainly
 * never FIRED. The single point of failure is the locality signal:
 * isLocalController() -> get_IsLocalPlayer() (0x28E5974) is the shared
 * dependency of C2, D5b and D1; if it returns 0 for the local
 * controller, all three fail at once — and C2 fails INVERTED, writing
 * 10.0 to the LOCAL dicts (a light touch amplified 10x = instant KO).
 * D8 removes that single point of failure:
 * D8-1 (PRIMARY, new): hook MakeBoxerTakeDamage (0x2987008) onEnter
 * and zero the damage floats s0/s1/s2 (raw/preSat/final — verified
 * from the ProcessDamageNet call setup: ldp s0,s1,[x20,#0x20];
 * ldr s2,[x20,#0x1ac]) for the LOCAL boxer only. Locality is a
 * DIRECT FIELD READ, no function call: BoxerPlayer.StunController
 * +0xD0 -> CharacterStunControllerPlayer.IsLocalPlayer +0x8C.
 * Frida 17 ARM64: the float regs are this.context.s0-s31; q0-q31
 * are the 128-bit NEON regs whose low 32 bits ARE s0-s2, so writing
 * q0=0 zeroes s0 too. Both are written when present and verified
 * by reading back (see zeroMkbFloats + D8_BUILD.md for which
 * mechanism this Frida build actually has). Local-boxer-only:
 * non-local receivers are untouched, so O1 offense is unaffected.
 * D8-2 (BACKSTOP): D1 keeps its onLeave retval.replace(0), but its
 * locality is now get_IsLocalPlayer OR the field-read map (built
 * every resolveScene from findInstances(Boxer) -> +0x98 ->
 * +0xD0 -> +0x8C). Disagreements are counted (d8disagree=) and
 * logged once — that line is the F5/F9 proof.
 * D8-3 (DIAGNOSTIC): new 1s-summary fields zeroed= (D8-1 fires)
 * and d8disagree=. Watch zeroed= climbing + guarded= climbing
 * with no knockdown. If zeroed= stays 0 while he still gets KO'd,
 * the field-read locality is wrong — read the d8disagree= line.
 * D9 (Tick — D9_BUILD.md, the v7/v8 open question, now ANSWERED by
 * disassembly, not guessed). The outgoing packet's Tick is
 * receiver.m_character.m_inputBuffer.Tick — InputBuffer.get_Tick()
 * (Slot 13, RVA 0x28760C0, literally `ldr w0,[x0,#0x7c]; ret`),
 * called in MatchNetworked.ProcessDamage at 0x2990db0 and stored
 * to packet+0x8 at 0x2990db4. There is NO standalone GetCurrentTick
 * function (DeepSeek's RVA_GET_CURRENT_TICK = 0x1234567 was fake).
 * The receiver NEVER validates Tick: the server relay memcpy's
 * the 100-byte packet verbatim (SmartRelay.Server.HandleMatchDamage
 * 0x2AE0E98, only a match-state==4 check); the client reconstructs
 * the UInt24 tick and copies it into MatchDamageData.Tick with no
 * compare (HandleMatchDamage 0x2884108); OnMatchDamageReceived
 * passes it to MakeBoxerTakeDamage as hitTick with no compare
 * (0x29918D8); MKB passes it to Boxer.TakeDamage (w7->w5, no
 * compare); TakeDamage stores it at [Boxer+0x78] m_lastHitTick,
 * which has ZERO readers anywhere in the game — write-only
 * metadata. So Tick=0 in O1's forged buffer is HARMLESS and v9
 * leaves it 0. v9 only MEASURES it: D6c records every real
 * (game-built, non-O1) outgoing packet's Tick (tick=,
 * tickSrc=none, realTicks= in the 1s summary) so the next test
 * answers it empirically.
 * See totf2-mods.js header for the full analysis.
 *
 * VERIFIED facts used (this build only — ANALYSIS.md, DAMAGE_DIAGNOSIS.md,
 * libtotf2.c, dump.cs / script.json): see totf2-mods.js header for the
 * full list. RVAs: FindObjectsOfTypeAll 0x5C0C5A0, FindObjectsOfType
 * 0x5C16978, P1 site 0x29873C0, P2 site 0x297B5FC. Enumeration uses the
 * corrected convention: System.Type reflection object (via
 * il2cpp_type_get_object) + Resources.FindObjectsOfTypeAll first,
 * Object.FindObjectsOfType fallback — see totf2-mods.js header.
 * ======================================================================= */
'use strict';
// Frida 17 helpers: static Module.* calls were REMOVED in Frida 17.
// Use Process.getModuleByName / findModuleByName + instance methods.
function getMod(name) {
    try { return Process.getModuleByName(name); } catch (e) {}
    try { return Process.findModuleByName(name); } catch (e) {}
    return null;
}
function getBase(name) { var m = getMod(name); return m ? m.base : null; }
function getExport(modName, expName) {
    var m = getMod(modName); if (!m) return null;
    try { return m.getExportByName(expName); } catch (e) {}
    try { return m.findExportByName(expName); } catch (e) {}
    return null;
}

var TAG = '[TOTF2-DEBUG]';

function log(msg) {
    var line = TAG + ' ' + msg;
    try { console.log(line); } catch (e) {}
    /* NOTE: no send() here — send() makes the frida CLI echo every
     * line a second time as a JSON message, which is what made the
     * debug log scroll unreadably fast. console.log is enough. */
}

log('=== SCRIPT LOADED === pid=' + Process.id + ' arch=' + Process.arch + ' platform=' + Process.platform);
var _mods0 = (function(){ try { return Process.enumerateModulesSync(); } catch(e){ return []; } })();
log('Process: thread=' + Process.getCurrentThreadId() + ', modules=' + _mods0.length + ', main module: ' + (_mods0.length ? _mods0[0].name : 'unknown'));

var RVA_FindObjectsOfType = 0x5C16978;
var RVA_FindObjectsOfTypeAll = 0x5C0C5A0;
var RVA_P1_SITE = 0x29873C0;
var RVA_P2_SITE = 0x297B5FC;
var RVA_OnMatchDamageReceived = 0x29918D8;
var RVA_GetIsLocalPlayer = 0x28E5974;
var RVA_ProcessDamageReceived = 0x28DEFE0;
var RVA_ProcessDamageNet = 0x2990AE8;
var RVA_SendMatchDamage = 0x2884AA0;
var RVA_ProcessDamageNet_GateRet = 0x2990BD0;
var RVA_MakeBoxerTakeDamage = 0x2987008;
/* D7-O1 hook point: Match.MakeBoxerTakeDamage prologue —
 * sub sp, sp, #0x120 ; stp d13, d12, [sp, #0x90] (first 8 bytes). */
var MKB_EXPECT = [0xFF, 0x83, 0x04, 0xD1, 0xED, 0x33, 0x09, 0x6D];
/* D7-O3: the gate tbz inside MatchNetworked.ProcessDamage (same address
 * as the D6a return-address scope). Nopping it makes the gate never
 * block a non-local receiver. */
var GATE_TBZ_EXPECT = [0x00, 0x17, 0x00, 0x36];
var GATE_TBZ_NOP = [0x1F, 0x20, 0x03, 0xD5];
var ONMATCH_EXPECT = [0xEF, 0x3B, 0xB6, 0x6D];
/* D5d guard: ProcessDamageReceived prologue — sub sp, sp, #0x80 ;
 * stp d13, d12, [sp, #0x20] (first 8 bytes). */
var D5D_EXPECT = [0xFF, 0x03, 0x02, 0xD1, 0xED, 0x33, 0x02, 0x6D];
/* D6 offense prologues (verified against the real libil2cpp.so):
 * ProcessDamageNet: stp d11, d10, [sp, #-0x70]! ;
 * SendMatchDamage: sub sp, sp, #0xe0 ; str x30, [sp, #0xa0] ;
 * get_IsLocalPlayer: str x30, [sp, #-0x30]! */
var D6_PROC_EXPECT = [0xEB, 0x2B, 0xB9, 0x6D, 0xE9, 0x23, 0x01, 0x6D];
var D6_SEND_EXPECT = [0xFF, 0x83, 0x03, 0xD1, 0xFE, 0x53, 0x00, 0xF9];
var D6_LOCAL_EXPECT = [0xFE, 0x0F, 0x1D, 0xF8, 0xF6, 0x57, 0x01, 0xA9];

var P1_EXPECT = [0x08, 0x30, 0x40, 0xF9, 0xC8, 0x01, 0x00, 0xB4];
var P1_PATCH  = [0x00, 0x90, 0x24, 0x1E, 0xFC, 0xFF, 0xFF, 0x17];
var P2_EXPECT = [0xFE, 0x0F, 0x1D, 0xF8, 0xF6, 0x57, 0x01, 0xA9];
var P2_PATCH  = [0x00, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6];

var OFF_CDC_damageConfig = 0x118;
var OFF_CDC_regionDict   = 0xD8;
var OFF_CDC_weakDict     = 0xE0;
var OFF_CDC_traumaBody   = 0x60;
var OFF_Trauma_current   = 0x24;
var OFF_Trauma_capacity  = 0x20;

var OFF_DC_regionArr    = 0x18;
var OFF_DC_weakArr      = 0x20;

var OFF_STM_shortCapacity = 0x1C;
var OFF_STM_shortRegenPS  = 0x24;
var OFF_STM_shortRegenDly = 0x28;
var OFF_STM_longMinDepl   = 0x50;
var OFF_STM_longMaxDepl   = 0x54;
var OFF_STM_floor         = 0x58;
var OFF_STM_feintCost     = 0x64;
var OFF_STM_punchCosts    = 0x68;
var OFF_STM_dodgeCosts    = 0x70;
var OFF_List_items = 0x10;
var OFF_List_size  = 0x18;

var OFF_MC_maxKnockdowns = 0x20;
var OFF_MC_kdDurMin      = 0x4C;
var OFF_MC_kdDurMax      = 0x50;
var OFF_MC_kdDmgMin      = 0x54;
var OFF_MC_kdDmgMax      = 0x58;

var OFF_Dict_entries = 0x18;
var OFF_Dict_count   = 0x20;
var DICT_ENTRY_SIZE = 36;
var DICT_ENTRY_VALUE_OFF = 12;

/* D6 offense offsets (verified from dump.cs + disassembly):
 * Boxer.TargetDamageController 0x98; MatchNetworked m_local 0x1C0,
 * m_red 0x1C8, m_blue 0x1D0; MatchDamageData (0x78 bytes) Player 0x0,
 * Type 0xC, RawDamage 0x10, PreSaturationRawDamage 0x14,
 * FinalDamage 0x18, KnockdownDuration 0x54. */
var OFF_Boxer_targetDamageController = 0x98;
/* D8 locality offsets (verified in dump.cs this session):
 * BoxerPlayer.StunController +0xD0 (CharacterStunControllerPlayer);
 * CharacterStunControllerPlayer.IsLocalPlayer +0x8C (bool, getter
 * 0x28EC4A8). BoxerAI does NOT derive from BoxerPlayer — its +0xD0
 * is a Vector2, not a pointer — so every field read below is
 * guarded by null checks + a 0/1 sanity check + try/catch, and
 * falls back to get_IsLocalPlayer when undetermined. */
var OFF_BoxerPlayer_stunController = 0xD0;
var OFF_StunCtrl_isLocalPlayer = 0x8C;
/* MatchNetworked fields (dump.cs: MatchNetworked : Match):
 * m_client 0x1B8, m_local 0x1C0. Cached from the live MatchNetworked
 * instance (klass-checked) — see cacheMatchNetFrom(). Match is NOT a
 * UnityEngine.Object, so it cannot be found with FindObjectsOfType. */
var OFF_MatchNet_m_client = 0x1B8;
var OFF_MatchNet_m_local = 0x1C0;
/* GameEventDamage fields used to identify the outgoing event's packet
 * in D6c (dump.cs:45057; both copied verbatim into MatchDamageData). */
var OFF_GED_rawDamage = 0x20;
var OFF_GED_finalDamage = 0x1AC;   /* FinalDamageInfo.m_finalDamage (+0x0) */
var OFF_MD_player = 0x0;
var OFF_MD_tick = 0x8;
var OFF_MD_type   = 0xC;
var OFF_MD_region = 0xD;
var OFF_MD_weakPoint = 0xE;
var OFF_MD_rawDamage      = 0x10;
var OFF_MD_preSatRawDamage = 0x14;
var OFF_MD_finalDamage    = 0x18;
var OFF_MD_knockdownDuration = 0x54;
var D6_OUT_DAMAGE = 10000.0;
var D6_OUT_KD_DURATION = 10.0;
var D6_OUT_TYPE = 3;   /* DamageType.Knockdown */
/* Zeroed 120-byte buffer template for the D7-O1 forged packet. */
var ZERO_120 = [];
for (var _zi = 0; _zi < 120; _zi++) ZERO_120.push(0);

var DC_SCALARS = [
    [0x28, 1.0, 'ThresholdHit'],
    [0x2C, 10.0, 'ThresholdKnockdownRawDamage'],
    [0x30, 20.0, 'ThresholdKnockdown'],
    [0x34, 200.0, 'ThresholdKnockout'],
    [0x38, 10000.0, 'MaximumRawDamage'],
    [0x3C, 5.0, 'DamageKnockoutImpulse'],
    [0x44, 10.0, 'DamageRolloffHighThreshold'],
    [0x48, 1.0, 'DamageRolloffPowerHigh'],
    [0x50, 0.0, 'DetectionMinOutwardVelocity'],
    [0x54, 0.0, 'DetectionMinLateralVelocity'],
    [0x98, 10.0, 'CounterDamageMultiplier'],
    [0x9C, 31.0, 'FistMass'],
    [0xA0, 0.0, 'MaxAccelReduction'],
    [0xAC, 0.0, 'DamageVelocityLimits.min'],
    [0xB0, 140.0, 'DamageVelocityLimits.max'],
    [0xB4, 30000.0, 'DamageAccelerationLimit'],
    [0xB8, 1.0, 'WhipDistanceScale.min'],
    [0xBC, 1.0, 'WhipDistanceScale.max'],
    [0xC0, 1.0, 'WhipMassReductionScale.min'],
    [0xC4, 1.0, 'WhipMassReductionScale.max'],
    [0xD4, 0.0, 'DownwardPenaltyReduction'],
    [0xE0, 0.0, 'ClosenessAbsoluteMinDistance'],
    [0xE4, 1.0, 'ClosenessBelowAbsoluteReduction'],
    [0xEC, 1.0, 'OutwardFalloffValues[0]'],
    [0xF0, 1.0, 'OutwardFalloffValues[1]'],
    [0xF4, 1.0, 'OutwardFalloffValues[2]'],
    [0xF8, 1.0, 'LateralFalloffValues[0]'],
    [0xFC, 1.0, 'LateralFalloffValues[1]'],
    [0x100, 1.0, 'LateralFalloffValues[2]']
];

var base = null;
var fns = {};
var classCache = {};
var typeCache = {};      // key -> System.Type reflection object (Il2CppReflectionType*)
var failedTypes = {}; // types whose FindObjectsOfType threw once: logged once, then skipped silently
var enumMethodInfo = {}; // key -> MethodInfo* for an enumeration entry point (NULL if unresolvable)
var unityImageCache = {}; // image name fragment -> Il2CppImage*
var p1Done = false;
var p2Done = false;
var domainReady = false;
var mcostOff = 0;
var mcostTried = false;
var tickCount = 0;
var lastSummaryTick = 0;
var defenseHooked = false;
var defenseTried = false;
var defenseGuardHooked = false;
var defenseGuardTried = false;
var dmgBlocked = 0;
var dmgGuarded = 0;
var dmgGuardLogged = false;
var dmgDropLogged = false;
var localCtrlLogged = false;
var localCtrl = null;       /* cached local controller (re-identified every resolveScene) */
var offenseHooked = false;
var offenseTried = false;
var gateRetAddr = null;     /* base + 0x2990BD0, computed at install */
var outgoingEvent = null;   /* GameEventDamage* of the in-flight outgoing hit (D6b stash) */
var outgoingArmed = false;
var pktsForged = 0;
var pktsNeutralised = 0;
var gateForced = 0;
var pktsForgedLogged = false;
var pktsNeutralisedLogged = false;
var gateForcedLogged = false;
var lastForgedFinalBefore = 0;   /* finalDamage the game computed, before D6 overwrote it */
var lastForgedPlayerBefore = null;
var lastForgedEvtRaw = 0;        /* D7-O4: stashed event's raw/final damage at the first D6c forge */
var lastForgedEvtFinal = 0;
var lastForgedRegion = -1;
/* D9 state — Tick measurement (see D9_BUILD.md): O1 leaves Tick=0
 * (harmless — the receiver never validates it); D6c records the
 * Tick of every REAL outgoing packet the game builds, so the next
 * test can compare it against the forged buffer's 0. */
var lastRealTick = -1;      /* Tick of the most recent real outgoing packet D6c saw */
var realTickCount = 0;      /* how many real outgoing packets D6c has seen */
var lastRealTickPending = false; /* set on a game thread, logged from the tick thread */
/* D7 state */
var mkbHooked = false;
var mkbTried = false;
var o3Done = false;
var forgedMkb = 0;          /* O1 direct-send forges (subset of pktsForged) */
var forgedMkbLogged = false;
var o1Forging = false;      /* true while O1 is inside its direct SendMatchDamage call (D6c must not touch that buffer) */
var m_client = null;        /* cached NetworkClient (from the live MatchNetworked) */
var m_local = null;         /* cached local NetworkPlayer (Id 0; resolves to the opponent on the other client) */
var matchNetKlass = null;   /* Il2CppClass* of TOTF2.BoxingMatch.MatchNetworked, resolved lazily on the tick thread */
var lastO1Region = -1;      /* diagnostics for the O1 first-fire line */
var lastO1WeakPoint = -1;
/* D8 state */
var mkbDefenseHooked = false;   /* D8-1 MKB float-zero hook installed */
var mkbDefenseTried = false;
var dmgZeroed = 0;              /* D8-1: incoming damage floats zeroed for the local boxer */
var dmgZeroedLogged = false;
var d8disagree = 0;             /* get_IsLocalPlayer vs field-read locality disagreements */
var d8DisagreeLogged = false;
var d8DisagreePending = false;  /* set on a game thread, logged from the tick thread */
var d8DisagreeFunc = false;
var d8DisagreeField = false;
var d8FieldLocalMap = {};       /* D8-2: controller ptr string -> field-read isLocal, rebuilt every resolveScene */
var d8CtxProbed = false;        /* D8-1 float-register mechanism probe (first MKB invocation) */
var d8CtxHasS = false;
var d8CtxHasQ = false;
var d8CtxMode = '?';            /* 's', 'q', 'sq', or '--' */
var d8CtxKeys = '';             /* Object.keys(context) from the first probe, for the first-fire log */
var verboseNow = false;     /* true only during the first resolveScene */
var firstResolveLogged = false;
var lastCounts = { ctrls: 0, cfg: false, stm: 0, mc: 0 };

/* Resolve ONE export, log success or failure individually. Returns the
 * address or null — never throws. */
function tryExport(mod, name) {
    try {
        var addr = getExport(mod, name);
        log('export OK   ' + mod + '!' + name + ' = ' + addr);
        return addr;
    } catch (e) {
        log('export FAIL ' + mod + '!' + name + ' : ' + e);
        return null;
    }
}

function resolveExports() {
    log('--- resolving il2cpp exports ---');
    var ok = true;
    var a;
    a = tryExport('libil2cpp.so', 'il2cpp_domain_get');
    if (a) fns.domain_get = new NativeFunction(a, 'pointer', []); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_thread_attach');
    if (a) fns.thread_attach = new NativeFunction(a, 'pointer', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_domain_get_assemblies');
    if (a) fns.domain_get_assemblies = new NativeFunction(a, 'pointer', ['pointer', 'pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_assembly_get_image');
    if (a) fns.assembly_get_image = new NativeFunction(a, 'pointer', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_image_get_name');
    if (a) fns.image_get_name = new NativeFunction(a, 'pointer', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_class_from_name');
    if (a) fns.class_from_name = new NativeFunction(a, 'pointer', ['pointer', 'pointer', 'pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_class_get_type');
    if (a) fns.class_get_type = new NativeFunction(a, 'pointer', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_type_get_object');
    if (a) fns.type_get_object = new NativeFunction(a, 'pointer', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_class_get_method_from_name');
    if (a) fns.class_get_method_from_name = new NativeFunction(a, 'pointer', ['pointer', 'pointer', 'int']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_class_get_field_from_name');
    if (a) fns.class_get_field_from_name = new NativeFunction(a, 'pointer', ['pointer', 'pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_field_get_offset');
    if (a) fns.field_get_offset = new NativeFunction(a, 'uint', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_array_length');
    if (a) fns.array_length = new NativeFunction(a, 'uint32', ['pointer']); else ok = false;
    a = tryExport('libil2cpp.so', 'il2cpp_array_object_header_size');
    if (a) fns.array_header_size = new NativeFunction(a, 'uint32', []); else ok = false;
    try {
        fns.find_objects = new NativeFunction(base.add(RVA_FindObjectsOfType), 'pointer', ['pointer', 'pointer']);
        log('export OK   libil2cpp.so+0x' + RVA_FindObjectsOfType.toString(16) + ' FindObjectsOfType = ' + fns.find_objects);
    } catch (e) { log('export FAIL FindObjectsOfType RVA: ' + e); ok = false; }
    try {
        fns.find_objects_all = new NativeFunction(base.add(RVA_FindObjectsOfTypeAll), 'pointer', ['pointer', 'pointer']);
        log('export OK   libil2cpp.so+0x' + RVA_FindObjectsOfTypeAll.toString(16) + ' FindObjectsOfTypeAll = ' + fns.find_objects_all);
    } catch (e) { log('export FAIL FindObjectsOfTypeAll RVA: ' + e); ok = false; }
    try {
        fns.get_is_local_player = new NativeFunction(base.add(RVA_GetIsLocalPlayer), 'int', ['pointer', 'pointer']);
        log('export OK   libil2cpp.so+0x' + RVA_GetIsLocalPlayer.toString(16) + ' DamageController.get_IsLocalPlayer = ' + fns.get_is_local_player);
    } catch (e) { log('export FAIL get_IsLocalPlayer RVA: ' + e); ok = false; }
    try {
        /* D7-O1: direct SendMatchDamage call. Created here (before any
         * Interceptor.attach on the same address): calling it later
         * goes through D6c's hook, which is why O1 sets o1Forging
         * around the call so D6c leaves the forged buffer alone. */
        fns.send_match_damage = new NativeFunction(base.add(RVA_SendMatchDamage), 'void', ['pointer', 'pointer']);
        log('export OK   libil2cpp.so+0x' + RVA_SendMatchDamage.toString(16) + ' NetworkClientLiteNet.SendMatchDamage = ' + fns.send_match_damage);
    } catch (e) { log('export FAIL send_match_damage RVA: ' + e); ok = false; }
    log('--- exports resolved: ' + (ok ? 'ALL OK' : 'SOME FAILED — mods will not work, see lines above') + ' ---');
    return ok;
}

function findClass(namespace, name) {
    var key = namespace + ':' + name;
    if (classCache[key]) return classCache[key];
    try {
        var domain = fns.domain_get();
        if (domain.isNull()) { log('findClass ' + namespace + '.' + name + ': domain is NULL'); return null; }
        var sizePtr = Memory.alloc(8);
        var assemblies = fns.domain_get_assemblies(domain, sizePtr);
        var n = sizePtr.readU64().valueOf();
        log('findClass ' + namespace + '.' + name + ': ' + n + ' assemblies in domain');
        var image = null;
        for (var i = 0; i < n; i++) {
            var asm = assemblies.add(i * 8).readPointer();
            var img = fns.assembly_get_image(asm);
            var imgName = fns.image_get_name(img).readUtf8String();
            log('  assembly[' + i + '] image=' + imgName);
            if (imgName && imgName.indexOf('Assembly-CSharp') !== -1) { image = img; break; }
        }
        if (image === null) { log('findClass ' + namespace + '.' + name + ': NO Assembly-CSharp image found'); return null; }
        var klass = fns.class_from_name(
            image, Memory.allocUtf8String(namespace), Memory.allocUtf8String(name));
        if (klass.isNull()) { log('findClass ' + namespace + '.' + name + ': class_from_name returned NULL'); return null; }
        log('findClass ' + namespace + '.' + name + ': OK klass=' + klass);
        classCache[key] = klass;
        return klass;
    } catch (e) {
        log('ERROR findClass ' + namespace + '.' + name + ': ' + e);
        return null;
    }
}

/* ---- enumeration: corrected calling convention --------------------------
 * VERIFIED against the real libil2cpp.so + the game's own callers (see
 * totf2-mods.js header): the FindObjectsOfType* wrappers take a
 * System.Type REFLECTION object + MethodInfo, but IGNORE the MethodInfo
 * (in-game callers pass NULL). The type MUST be converted from the
 * Il2CppType* via il2cpp_type_get_object first — passing the raw
 * Il2CppType* returned empty arrays for every type and faulted at
 * 0x135 for Match. Resources.FindObjectsOfTypeAll is tried first
 * (includes assets), Object.FindObjectsOfType is the fallback. */
function findUnityImage(fragment) {
    if (unityImageCache[fragment]) return unityImageCache[fragment];
    try {
        var domain = fns.domain_get();
        if (domain.isNull()) return null;
        var sizePtr = Memory.alloc(8);
        var assemblies = fns.domain_get_assemblies(domain, sizePtr);
        var n = sizePtr.readU64().valueOf();
        for (var i = 0; i < n; i++) {
            var asm = assemblies.add(i * 8).readPointer();
            var img = fns.assembly_get_image(asm);
            var imgName = fns.image_get_name(img).readUtf8String();
            if (imgName && imgName.indexOf(fragment) !== -1) {
                unityImageCache[fragment] = img;
                return img;
            }
        }
    } catch (e) {}
    return null;
}
function findUnityClass(namespace, name) {
    var key = 'UnityEngine:' + namespace + ':' + name;
    if (classCache[key]) return classCache[key];
    try {
        var img = findUnityImage('UnityEngine.CoreModule');
        if (!img) { log('findUnityClass ' + namespace + '.' + name + ': NO UnityEngine.CoreModule image found'); return null; }
        var klass = fns.class_from_name(
            img, Memory.allocUtf8String(namespace), Memory.allocUtf8String(name));
        if (klass.isNull()) { log('findUnityClass ' + namespace + '.' + name + ': class_from_name returned NULL'); return null; }
        log('findUnityClass ' + namespace + '.' + name + ': OK klass=' + klass);
        classCache[key] = klass;
        return klass;
    } catch (e) {
        log('ERROR findUnityClass ' + namespace + '.' + name + ': ' + e);
        return null;
    }
}
function getEnumMethodInfo(entryKey, klassNs, klassName, methodName) {
    if (enumMethodInfo[entryKey] !== undefined) return enumMethodInfo[entryKey];
    var mi = NULL;
    try {
        var klass = findUnityClass(klassNs, klassName);
        if (klass) {
            var m = fns.class_get_method_from_name(
                klass, Memory.allocUtf8String(methodName), 1);
            if (m && !m.isNull()) mi = m;
        }
    } catch (e) {}
    log('enum MethodInfo ' + entryKey + ' (' + klassNs + '.' + klassName + '.' + methodName + ') = ' + mi);
    enumMethodInfo[entryKey] = mi;
    return mi;
}
function readArrayObjects(arr, out, label) {
    if (!arr || arr.isNull()) { if (verboseNow) log('readArrayObjects ' + label + ': NULL array'); return 0; }
    var len = fns.array_length(arr);
    var hdr = fns.array_header_size();
    if (verboseNow) log('readArrayObjects ' + label + ': array len=' + len + ' header=' + hdr);
    if (len > 1024 || hdr < 0x10 || hdr > 0x40) { if (verboseNow) log('readArrayObjects ' + label + ': implausible len/header — ignoring'); return 0; }
    var n = 0;
    for (var i = 0; i < len && i < 16; i++) {
        var obj = arr.add(hdr + i * 8).readPointer();
        if (obj && !obj.isNull()) { out.push(obj); n++; }
    }
    return n;
}
function findInstances(namespace, name) {
    var out = [];
    var key = namespace + ':' + name;
    // A type that throws once will throw every tick. Log the first
    // failure once, then skip the type silently.
    if (failedTypes[key]) return out;
    try {
        var typeObj = typeCache[key];
        if (!typeObj) {
            var klass = findClass(namespace, name);
            if (!klass) return out;
            var ilType = fns.class_get_type(klass);
            if (ilType.isNull()) { failedTypes[key] = true; log('findInstances ' + namespace + '.' + name + ': class_get_type NULL (will not retry this type)'); return out; }
            // CRITICAL: the enumeration icalls take a System.Type
            // reflection object, NOT the raw Il2CppType*. Convert it
            // (== what System.Type.GetTypeFromHandle does).
            typeObj = fns.type_get_object(ilType);
            if (!typeObj || typeObj.isNull()) { failedTypes[key] = true; log('findInstances ' + namespace + '.' + name + ': il2cpp_type_get_object NULL (will not retry this type)'); return out; }
            log('findInstances ' + namespace + '.' + name + ': System.Type object=' + typeObj);
            typeCache[key] = typeObj;
        }
        var miAll = getEnumMethodInfo('all', 'UnityEngine', 'Resources', 'FindObjectsOfTypeAll');
        var n = 0;
        try {
            var arrAll = fns.find_objects_all(typeObj, miAll);
            n = readArrayObjects(arrAll, out, namespace + '.' + name + ' via FindObjectsOfTypeAll');
        } catch (e) { log('findInstances ' + namespace + '.' + name + ': FindObjectsOfTypeAll threw: ' + e); }
        if (n === 0) {
            // Fallback: scene-only enumeration.
            var miFot = getEnumMethodInfo('fot', 'UnityEngine', 'Object', 'FindObjectsOfType');
            try {
                var arrFot = fns.find_objects(typeObj, miFot);
                readArrayObjects(arrFot, out, namespace + '.' + name + ' via FindObjectsOfType');
            } catch (e) { log('findInstances ' + namespace + '.' + name + ': FindObjectsOfType threw: ' + e); }
        }
        if (verboseNow) log('findInstances ' + namespace + '.' + name + ': total found=' + out.length);
    } catch (e) {
        failedTypes[key] = true;
        log('ERROR findInstances ' + namespace + '.' + name + ': ' + e + ' (will not retry this type)');
    }
    return out;
}

function readF32(obj, off) {
    try { return obj.add(off).readFloat(); } catch (e) { return NaN; }
}
function writeF32(obj, off, v, label, verbose) {
    try {
        var before = readF32(obj, off);
        obj.add(off).writeFloat(v);
        var after = readF32(obj, off);
        if (verbose) log('WRITE ' + label + ': before=' + before + ' -> after=' + after + ' (target ' + v + ')');
        return true;
    } catch (e) { log('WRITE FAIL ' + label + ': ' + e); return false; }
}
function writeI32(obj, off, v, label, verbose) {
    try {
        var before = obj.add(off).readS32();
        obj.add(off).writeS32(v);
        var after = obj.add(off).readS32();
        if (verbose) log('WRITE ' + label + ': before=' + before + ' -> after=' + after + ' (target ' + v + ')');
        return true;
    } catch (e) { log('WRITE FAIL ' + label + ': ' + e); return false; }
}
function readPtr(obj, off) {
    try { return obj.add(off).readPointer(); } catch (e) { return NULL; }
}
function readI32(obj, off) {
    try { return obj.add(off).readS32(); } catch (e) { return 0; }
}
function hexBytes(addr, n) {
    var s = [];
    for (var i = 0; i < n; i++) {
        try { s.push(('0' + addr.add(i).readU8().toString(16)).slice(-2)); }
        catch (e) { s.push('??'); }
    }
    return s.join(' ');
}
function bytesMatch(addr, expect) {
    for (var i = 0; i < expect.length; i++) {
        try { if (addr.add(i).readU8() !== expect[i]) return false; }
        catch (e) { return false; }
    }
    return true;
}
function applyCodePatch(rva, expect, patch, name) {
    try {
        var addr = base.add(rva);
        log('patch ' + name + ' at ' + addr + ' (RVA 0x' + rva.toString(16) + ')');
        log('  bytes before: ' + hexBytes(addr, expect.length));
        log('  expected    : ' + expect.map(function (b) { return ('0' + b.toString(16)).slice(-2); }).join(' '));
        if (!bytesMatch(addr, expect)) {
            log('patch ' + name + ': original bytes do NOT match expected — NOT patching (wrong build?)');
            return false;
        }
        var bytes = patch.slice();
        Memory.patchCode(addr, bytes.length, function (code) {
            code.writeByteArray(bytes);
        });
        log('  bytes after : ' + hexBytes(addr, patch.length));
        if (bytesMatch(addr, patch)) {
            log('patch ' + name + ' APPLIED OK');
            return true;
        }
        log('patch ' + name + ': write did not stick — NOT applied');
        return false;
    } catch (e) {
        log('ERROR patch ' + name + ': ' + e);
        return false;
    }
}
function applyCodePatches() {
    if (!p1Done) p1Done = applyCodePatch(RVA_P1_SITE, P1_EXPECT, P1_PATCH, 'P1 GetKnockdownDuration->10s');
    if (!p2Done) p2Done = applyCodePatch(RVA_P2_SITE, P2_EXPECT, P2_PATCH, 'P2 never-TKO');
    /* D7-O3 (optional hardening): nop the ProcessDamageNet gate tbz so
     * a non-local receiver can never be blocked at the gate, even if
     * D6a's return-address check does not fire. Verified bytes first;
     * a mismatch means the build differs — skip O3 and say so. */
    if (!o3Done) o3Done = applyCodePatch(RVA_ProcessDamageNet_GateRet, GATE_TBZ_EXPECT, GATE_TBZ_NOP, 'O3 gate-tbz->nop');
}

function writeMultArray(arr, expectLen, what, verbose) {
    if (!arr || arr.isNull()) { if (verbose) log('multArray ' + what + ': array is NULL'); return false; }
    try {
        var len = fns.array_length(arr);
        var hdr = fns.array_header_size();
        if (verbose) log('multArray ' + what + ': len=' + len + ' (expected ' + expectLen + ') header=' + hdr);
        if (len !== expectLen) { log('multArray ' + what + ': len mismatch — SKIPPED'); return false; }
        if (hdr < 0x10 || hdr > 0x40) { log('multArray ' + what + ': header ' + hdr + ' implausible — SKIPPED'); return false; }
        for (var i = 0; i < len; i++) {
            var e = arr.add(hdr + i * 28);
            for (var j = 0; j < 6; j++) e.add(4 + j * 4).writeFloat(10.0);
        }
        if (verbose) log('multArray ' + what + ': ' + len + ' entries x 6 floats -> 10.0');
        return true;
    } catch (e) { log('ERROR multArray ' + what + ': ' + e); return false; }
}
function applyDamageConfig(cfg, verbose) {
    if (!cfg || cfg.isNull()) { if (verbose) log('applyDamageConfig: cfg is NULL'); return; }
    if (verbose) log('applyDamageConfig: cfg=' + cfg);
    writeMultArray(readPtr(cfg, OFF_DC_regionArr), 15, 'RegionMultipliers', verbose);
    writeMultArray(readPtr(cfg, OFF_DC_weakArr), 9, 'WeakPointMultipliers', verbose);
    for (var i = 0; i < DC_SCALARS.length; i++)
        writeF32(cfg, DC_SCALARS[i][0], DC_SCALARS[i][1], 'DamageConfig.' + DC_SCALARS[i][2], verbose);
}

function writeRuntimeDict(dict, expectCount, what, verbose, mult) {
    if (!dict || dict.isNull()) { if (verbose) log('runtimeDict ' + what + ': dict is NULL'); return false; }
    try {
        var count = readI32(dict, OFF_Dict_count);
        if (verbose) log('runtimeDict ' + what + ': count=' + count + ' (expected ' + expectCount + ')');
        if (count !== expectCount) { log('runtimeDict ' + what + ': count mismatch — SKIPPED (not built yet?)'); return false; }
        var entries = readPtr(dict, OFF_Dict_entries);
        if (!entries || entries.isNull()) { log('runtimeDict ' + what + ': entries array NULL — SKIPPED'); return false; }
        var len = fns.array_length(entries);
        var hdr = fns.array_header_size();
        if (len < expectCount || hdr < 0x10 || hdr > 0x40) { log('runtimeDict ' + what + ': len=' + len + ' header=' + hdr + ' implausible — SKIPPED'); return false; }
        for (var i = 0; i < expectCount; i++) {
            var e = entries.add(hdr + i * DICT_ENTRY_SIZE);
            for (var j = 0; j < 6; j++)
                e.add(DICT_ENTRY_VALUE_OFF + j * 4).writeFloat(mult);
        }
        if (verbose) log('runtimeDict ' + what + ': ' + expectCount + ' entries x 6 floats -> ' + mult);
        return true;
    } catch (e) { log('ERROR runtimeDict ' + what + ': ' + e); return false; }
}
/* C2 — RECEIVER-side multipliers (see totf2-mods.js header for the
 * disassembly proof): local dicts scale damage the player TAKES,
 * opponent/AI dicts scale damage the player DEALS. Local -> 1.0,
 * opponent/AI -> 10.0. */
function applyControllerDicts(ctrl, verbose, isLocal) {
    if (!ctrl || ctrl.isNull()) return;
    var mult = isLocal ? 0.0 : 10.0;
    var rd = readPtr(ctrl, OFF_CDC_regionDict);
    var wd = readPtr(ctrl, OFF_CDC_weakDict);
    if (verbose) log('controller ' + ctrl + ': regionDict=' + rd + ' weakDict=' + wd + ' mult=' + mult);
    writeRuntimeDict(rd, 15, 'region', verbose, mult);
    writeRuntimeDict(wd, 9, 'weakpoint', verbose, mult);
}

function resolveMcost(verbose) {
    if (mcostTried) return;
    mcostTried = true;
    try {
        var klass = findClass('TOTF2.AI.Behaviour', 'StaminaMeterConfig/PunchEnergyCost');
        if (!klass) { log('stamina: PunchEnergyCost class not found — cost lists skipped'); return; }
        var f = fns.class_get_field_from_name(klass, Memory.allocUtf8String('m_cost'));
        if (!f || f.isNull()) { log('stamina: m_cost field not found — cost lists skipped'); return; }
        var off = fns.field_get_offset(f);
        log('stamina: m_cost runtime offset = 0x' + off.toString(16));
        if (off < 0x10 || off > 0x20) {
            log('stamina: m_cost offset 0x' + off.toString(16) + ' implausible — cost lists skipped');
            return;
        }
        mcostOff = off;
    } catch (e) {
        log('ERROR resolveMcost: ' + e);
    }
}
function zeroCostList(list, what, verbose) {
    if (!list || list.isNull() || !mcostOff) return;
    try {
        var size = readI32(list, OFF_List_size);
        if (size <= 0 || size > 64) { if (verbose) log('costList ' + what + ': size=' + size + ' — SKIPPED'); return; }
        var items = readPtr(list, OFF_List_items);
        if (!items || items.isNull()) { if (verbose) log('costList ' + what + ': items NULL — SKIPPED'); return; }
        var len = fns.array_length(items);
        var hdr = fns.array_header_size();
        if (size > len || hdr < 0x10 || hdr > 0x40) { if (verbose) log('costList ' + what + ': len=' + len + ' header=' + hdr + ' — SKIPPED'); return; }
        for (var i = 0; i < size; i++) {
            var item = items.add(hdr + i * 8).readPointer();
            if (item && !item.isNull()) writeF32(item, mcostOff, 0.0, 'cost[' + what + '][' + i + '].m_cost', verbose);
        }
        if (verbose) log('costList ' + what + ': ' + size + ' entries -> 0.0');
    } catch (e) { log('ERROR costList ' + what + ': ' + e); }
}
function applyStaminaConfig(cfg, verbose) {
    if (!cfg || cfg.isNull()) return;
    if (verbose) log('applyStaminaConfig: cfg=' + cfg);
    writeF32(cfg, OFF_STM_shortCapacity, 8000.0, 'Stamina.ShortTerm.capacity', verbose);
    writeF32(cfg, OFF_STM_shortRegenPS, 960.0, 'Stamina.ShortTerm.regenPerSecond', verbose);
    writeF32(cfg, OFF_STM_shortRegenDly, 0.0, 'Stamina.ShortTerm.regenDelay', verbose);
    writeF32(cfg, OFF_STM_longMinDepl, 0.0, 'Stamina.LongTerm.minDepletion', verbose);
    writeF32(cfg, OFF_STM_longMaxDepl, 0.0, 'Stamina.LongTerm.maxDepletion', verbose);
    writeF32(cfg, OFF_STM_floor, 0.0, 'Stamina.ShortTermStaminaFloor', verbose);
    writeF32(cfg, OFF_STM_feintCost, 0.0, 'Stamina.FeintCost', verbose);
    resolveMcost(verbose);
    zeroCostList(readPtr(cfg, OFF_STM_punchCosts), 'PunchCosts', verbose);
    zeroCostList(readPtr(cfg, OFF_STM_dodgeCosts), 'DodgeCosts', verbose);
}

function applyMatchConfig(cfg, verbose) {
    if (!cfg || cfg.isNull()) return;
    if (verbose) log('applyMatchConfig: cfg=' + cfg);
    writeI32(cfg, OFF_MC_maxKnockdowns, 99, 'MatchConfig.maxKnockdowns', verbose);
    writeF32(cfg, OFF_MC_kdDurMin, 10.0, 'MatchConfig.kdDurMin', verbose);
    writeF32(cfg, OFF_MC_kdDurMax, 10.0, 'MatchConfig.kdDurMax', verbose);
    writeF32(cfg, OFF_MC_kdDmgMin, 0.0, 'MatchConfig.kdDmgMin', verbose);
    writeF32(cfg, OFF_MC_kdDmgMax, 0.0, 'MatchConfig.kdDmgMax', verbose);
}

/* ---- DEFENSE (D5): the local player takes no damage, never knocked down
 * WHY offense worked but defense didn't: damage you DEAL is computed on
 * YOUR client with YOUR DamageConfig and sent to the opponent — but damage
 * you TAKE is computed on the OPPONENT's client with THEIR config, so
 * editing your own DamageConfig can never reduce it. And P2 (never-TKO)
 * only stops a knockdown being PROMOTED to a technical knockout: the
 * MakeBoxerTakeDamage disassembly shows IsNextKnockdownTechnicalKnockout
 * is called only when the damage type is already PunishmentKnockdown(2)
 * or Knockdown(3) — regular knockdowns still happen, and a Knockout(5)
 * damage type bypasses it entirely. So P2 alone cannot stop knockouts.
 * THE RECEIVE PATH (verified by disassembly of the real libil2cpp.so
 *   + a scan for every BL to MakeBoxerTakeDamage):
 *   Opponent's client computes damage -> MatchDamage packet (type 22)
 *   -> dedicated server relays it (Server.HandleMatchDamage, no damage
 *   cap observed) -> YOUR client NetworkClientLiteNet.HandleMatchDamage
 *   -> MatchNetworked.OnMatchDamageReceived (RVA 0x29918D8)
 *   -> Match.MakeBoxerTakeDamage (0x2987008)
 *   -> Boxer.TakeDamage (0x29763A4)
 *   -> CharacterDamageController.TakeDamage, called VIRTUALLY through
 *   vtable slot 0x408 (Boxer.TakeDamage loads the slot and BLRs it —
 *   the 0x28DEEA0 trampoline is bypassed on the real path, so hooking
 *   the trampoline would intercept nothing)
 *   -> CharacterDamageController.ProcessDamageReceived (0x28DEFE0),
 *   which scales finalDamage by the receiver's multiplier struct and
 *   decides the DamageType vs config thresholds. HandleDamageTaken
 *   (0x28EBF28) only classifies (pure float compares, no trauma
 *   stores — D8 §1 correction); the trauma application lives in
 *   MakeBoxerTakeDamage's bookkeeping block, which a type-0 return
 *   skips.
 *   THE GAP (why v3 still let him get knocked down): D5a only covers
 *   the packet call site. Offline there are NO packets — AI damage
 *   flows through MatchLocal.ProcessDamage (0x298D298), the second
 *   MakeBoxerTakeDamage caller — and online local damage through
 *   MatchNetworked.ProcessDamage (0x2990AE8). Both reach
 *   ProcessDamageReceived without ever touching OnMatchDamageReceived.
 *   And D5b (50 ms) only cleans up AFTER the fact: the knockdown is
 *   decided synchronously inside the one TakeDamage call (the
 *   DamageType is returned up the chain and Boxer.TakeDamage triggers
 *   the knockdown reaction from it), so a single big hit crosses the
 *   threshold before any timer fires. Dropping packets cannot break
 *   your offense: your own punches go out via SendMatchDamage, never
 *   through OnMatchDamageReceived on your own client. Match state sync
 *   is an ACK (MatchStateCompleted): states are entered from each
 *   client's own damage application, not injected remotely.
 * MECHANISM (four layers, all local-player-only):
 *   D5a  Hook MatchNetworked.OnMatchDamageReceived and return without
 *        calling the original: every incoming network damage packet is
 *        dropped before it can touch your boxer. Online defense.
 *        Signature is trivial: (this, MatchDamageData* by-ref, MethodInfo)
 *        -> void. MatchDamageData is a 0x78-byte struct, so it arrives
 *        as a pointer. The replacement calls NO il2cpp function at all
 *        (it just returns), so it is safe on any thread. Prologue bytes
 *        are checked before installing; a mismatch means no hook.
 *   D5b  Backstop: identify the LOCAL CharacterDamageController via
 *        the game's own DamageController.get_IsLocalPlayer() (RVA
 *        0x28E5974 — the game itself calls it with (controller, NULL)
 *        in MatchNetworked.ProcessDamage) and zero its BodyTrauma
 *        CurrentTrauma (0x24) while raising DamageCapacity (0x20) to
 *        100000, so trauma can never accumulate to a knockdown. Now
 *        runs every 50 ms (cached local controller), not just every
 *        resolveScene. Opponent/AI controllers are untouched
 *        (IsLocalPlayer false), so your punches still hurt them.
 *        Pure field writes on the attached tick thread.
 *   D1  (D7 — REPLACES D5d) SYNCHRONOUS guard at the choke point
 *        every damage path funnels through: Interceptor.attach on
 *        CharacterDamageController.ProcessDamageReceived (0x28DEFE0).
 *        D5d zeroed Frida args[3..6] (integer registers x3–x6), but
 *        the function takes its damage floats in s0–s3 — the old
 *        guard was a 100% no-op (guarded=23 counted hook invocations,
 *        not neutralised damage; the user still got insta-KO'd).
 *        D1 instead forces the function's RETURN VALUE to
 *        DamageType.None (0) in onLeave, for the LOCAL controller
 *        only: MakeBoxerTakeDamage does tst w0,#0xff; b.eq
 *        0x29871e0 on the returned type, so type 0 skips ALL
 *        knockdown bookkeeping. ProcessDamageReceived only
 *        classifies and applies no trauma itself (verified by
 *        disassembly — no trauma stores), so discarding its return
 *        neutralises the hit. args[] are NEVER touched again.
 *        SAFE BY CONSTRUCTION — this is NOT the removed pc-skip
 *        layer: nothing rewrites the return address, nothing skips
 *        the function, the prologue/epilogue always run and the
 *        stack stays balanced (that is what crashed the game
 *        before). Non-local controllers are untouched, so offense
 *        is unaffected. Prologue bytes are checked before
 *        installing; a mismatch means no hook.
 *   D8-1 (v8, PRIMARY) hooks MakeBoxerTakeDamage onEnter and zeroes
 *        the damage floats (s0/s1/s2) for the local boxer, identified
 *        by a direct field read (BoxerPlayer +0xD0 -> +0x8C), not by
 *        the get_IsLocalPlayer call D1/C2/D5b all depend on. See
 *        installDefenseMkb. D8-2 keeps D1 but ORs its locality with
 *        the field-read map (see installDamageGuard +
 *        rebuildD8FieldMap). D8-3 adds zeroed=/d8disagree= to the
 *        1s summary.
 *   C2   (see above) the local controller's runtime multiplier
 *        dicts are 0.0, so even a hit that somehow reaches the
 *        threshold math with nonzero damage still scales to zero.
 * LIMITS (honest): D5a is airtight for network damage only while the
 *   hook is installed; if the server ever starts validating damage or
 *   the opponent's client drives a knockdown state the local client
 *   must ACK (MatchStateCompleted), the round may stall from the
 *   opponent's side — untested online. D1 + C2-zero stop damage
 *   synchronously, but a dict rebuilt from the 10x config asset
 *   between resolveScene passes (unverified whether that ever
 *   happens mid-match) leaves at most a ~500 ms window, covered by
 *   D1 in the meantime. The AI still gets infinite stamina (no
 *   reliable player-only marker for StaminaMeterConfig), and with
 *   10x outgoing damage the player still KOs in a few punches. */

function installDefenseHook() {
    if (defenseHooked || defenseTried) return defenseHooked;
    defenseTried = true;
    try {
        var addr = base.add(RVA_OnMatchDamageReceived);
        if (!bytesMatch(addr, ONMATCH_EXPECT)) {
            log('defense D5a: OnMatchDamageReceived prologue does NOT match expected — hook NOT installed (wrong build?)');
            return false;
        }
        var cb = new NativeCallback(function (self, data, methodInfo) {
            /* Drop the packet. Deliberately does NOTHING else: no il2cpp
             * calls, no logging from the game thread — the tick loop
             * reports the count. */
            dmgBlocked++;
        }, 'void', ['pointer', 'pointer', 'pointer']);
        Interceptor.replace(addr, cb);
        defenseHooked = true;
        log('defense D5a: OnMatchDamageReceived hooked at ' + addr + ' — incoming network damage packets will be dropped');
        return true;
    } catch (e) {
        log('ERROR defense D5a: failed to install hook: ' + e);
        return false;
    }
}

function installDamageGuard() {
    /* D7-D1 — REPLACES the v6 D5d guard entirely (see the D5 comment
     * above): D5d zeroed Frida args[3..6] (integer registers x3–x6),
     * but ProcessDamageReceived takes its damage floats in s0–s3 —
     * the old guard was a 100% no-op (guarded=23 counted hook
     * invocations, not neutralised damage). D1 instead forces the
     * function's RETURN VALUE to DamageType.None (0) for the LOCAL
     * controller only, in onLeave: MakeBoxerTakeDamage does
     * tst w0, #0xff; b.eq 0x29871e0 on the returned type, so type 0
     * skips ALL knockdown bookkeeping (incl. the TKO upgrade).
     * ProcessDamageReceived only classifies and applies no trauma
     * itself (verified by disassembly — no trauma stores, only
     * threshold compares and the return value), so discarding its
     * return neutralises the hit. NOTHING touches args[] any more
     * (that was the D5d bug); no pc-skip, no return-address rewrite
     * — the prologue/epilogue always run, stack stays balanced.
     * Non-local controllers: untouched, so offense is unaffected. */
    if (defenseGuardHooked || defenseGuardTried) return defenseGuardHooked;
    defenseGuardTried = true;
    try {
        var addr = base.add(RVA_ProcessDamageReceived);
        if (!bytesMatch(addr, D5D_EXPECT)) {
            log('defense D7-D1: ProcessDamageReceived prologue does NOT match expected — guard NOT installed (wrong build?)');
            return false;
        }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                /* D8-2: locality is the game's own call OR the
                 * field-read map (rebuilt every resolveScene from
                 * Boxer -> +0x98 -> +0xD0 -> +0x8C). If the two
                 * disagree for the same controller, count it and
                 * flag it for the tick thread to log once — that
                 * line is the proof of whether v7's locality call
                 * was the failure. No logging from the game
                 * thread; no args[] writes (the D5d bug). */
                try {
                    var funcLocal = isLocalController(args[0]);
                    var fieldLocal = d8LocalByField(args[0]);
                    if (fieldLocal !== null && fieldLocal !== funcLocal) {
                        d8disagree++;
                        if (!d8DisagreePending) {
                            d8DisagreePending = true;
                            d8DisagreeFunc = funcLocal;
                            d8DisagreeField = fieldLocal;
                        }
                    }
                    this.isLocal = funcLocal || fieldLocal === true;
                } catch (e) { this.isLocal = false; }
            },
            onLeave: function (retval) {
                try {
                    if (this.isLocal) {
                        retval.replace(0);   /* DamageType.None */
                        dmgGuarded++;
                    }
                } catch (e) {}
            }
        });
        defenseGuardHooked = true;
        log('defense D7-D1: ProcessDamageReceived guard installed at ' + addr + ' — local return forced to DamageType.None');
        return true;
    } catch (e) {
        log('ERROR defense D7-D1: failed to install guard: ' + e);
        return false;
    }
}

/* ---- DEFENSE D8: field-read locality + MKB float zero ----------------
 * D8_DIAGNOSIS.md §8 (why v7 still insta-KO'd on touch): both D7
 * premises are TRUE and there is no return-independent KO path, so
 * D1 almost certainly never FIRED. The single point of failure is
 * the locality signal — isLocalController() -> the game's own
 * get_IsLocalPlayer() (0x28E5974) is the shared dependency of C2,
 * D5b and D1. If it returns 0 for the local controller, all three
 * fail at once, and C2 fails INVERTED (10.0 to the LOCAL dicts).
 * D8 removes that dependency: locality comes from a DIRECT FIELD
 * READ (BoxerPlayer.StunController +0xD0 ->
 * CharacterStunControllerPlayer.IsLocalPlayer +0x8C, both verified
 * in dump.cs), and the damage is zeroed BEFORE classification, so
 * D1 and D8-1 both have to fail for a KO to happen. */

/* D8 locality for one Boxer. Field-first, function as fallback:
 * the field is trusted when it gives a definite 0/1; on null
 * pointers, a non-0/1 byte, or any exception, fall back to the
 * game's own get_IsLocalPlayer via the boxer's controller
 * (+0x98). A BoxerAI receiver has a Vector2 at +0xD0, not a
 * pointer, so its field read throws or yields a non-0/1 byte and
 * correctly falls back to the call (false — AI is not local).
 * When both signals are definite and disagree, count it: that is
 * the F5/F9 proof. Returns { local, viaField, fieldKnown,
 * funcLocal }. No logging here (game thread) — disagreements are
 * flagged for the tick thread. */
function isLocalBoxer(boxer) {
    var field = null;   /* true/false = definite field answer; null = undetermined */
    try {
        var stun = readPtr(boxer, OFF_BoxerPlayer_stunController);
        if (stun && !stun.isNull()) {
            var b = stun.add(OFF_StunCtrl_isLocalPlayer).readU8();
            if (b === 0) field = false;
            else if (b === 1) field = true;
        }
    } catch (e) { field = null; }
    var ctrl = null;
    try { ctrl = readPtr(boxer, OFF_Boxer_targetDamageController); } catch (e) {}
    var funcLocal = false;
    try { funcLocal = ctrl ? isLocalController(ctrl) : false; } catch (e) { funcLocal = false; }
    if (field === null) {
        return { local: funcLocal, viaField: false, fieldKnown: false, funcLocal: funcLocal };
    }
    if (funcLocal !== field) {
        d8disagree++;
        if (!d8DisagreePending) {
            d8DisagreePending = true;
            d8DisagreeFunc = funcLocal;
            d8DisagreeField = field;
        }
    }
    return { local: field, viaField: true, fieldKnown: true, funcLocal: funcLocal };
}

/* D8-2 map lookup: controller ptr string -> field-read isLocal.
 * Returns true/false, or null when the controller is not in the
 * map (D1 then uses the function call alone). */
function d8LocalByField(ctrl) {
    try {
        if (!ctrl || ctrl.isNull()) return null;
        var v = d8FieldLocalMap[ctrl.toString()];
        return (v === undefined) ? null : !!v;
    } catch (e) { return null; }
}

/* D8-2 map builder (tick thread, every resolveScene): Boxer ->
 * TargetDamageController (+0x98) -> StunController (+0xD0) ->
 * IsLocalPlayer (+0x8C). Only definite 0/1 bytes enter the map;
 * a BoxerAI has a Vector2 at +0xD0, so its read throws or yields
 * a non-0/1 byte and is skipped — the map never claims a
 * controller it cannot prove. */
function rebuildD8FieldMap(verbose) {
    d8FieldLocalMap = {};
    var mapped = 0;
    var boxers = [];
    try { boxers = findInstances('TOTF2.BoxingMatch', 'Boxer'); } catch (e) {}
    for (var i = 0; i < boxers.length; i++) {
        try {
            var ctrl = readPtr(boxers[i], OFF_Boxer_targetDamageController);
            if (!ctrl || ctrl.isNull()) continue;
            var stun = readPtr(boxers[i], OFF_BoxerPlayer_stunController);
            if (!stun || stun.isNull()) continue;
            var b = stun.add(OFF_StunCtrl_isLocalPlayer).readU8();
            if (b !== 0 && b !== 1) continue;
            d8FieldLocalMap[ctrl.toString()] = (b === 1);
            mapped++;
        } catch (e) {}
    }
    if (verbose) log('defense D8: field-local map rebuilt: ' + mapped + ' controllers from ' + boxers.length + ' Boxers');
    return mapped;
}

function regIsZero(v) {
    /* A float register read back as a NativePointer (raw bits) or a
     * JS number. 0.0f is all-zero bits either way. */
    try {
        if (v === null || v === undefined) return false;
        if (typeof v === 'number') return v === 0;
        if (typeof v.toInt32 === 'function') return v.toInt32() === 0;
        return false;
    } catch (e) { return false; }
}

function zeroMkbFloats(ctx) {
    /* Zero s0 (rawDamage), s1 (preSatRawDamage), s2 (finalDamage)
     * in the MakeBoxerTakeDamage invocation context, before the
     * function body runs. Frida 17 ARM64 exposes the float regs as
     * ctx.s0-s31; q0-q31 are the 128-bit NEON regs whose low 32
     * bits ARE s0-s2 (low 64 bits d0-d2), so writing q0=0 zeroes
     * s0 too. Both are written when present. The write is verified
     * by reading the registers back — returns true only if the
     * read-back is zero, so zeroed= counts verified zeroes only.
     * Which mechanism this Frida build actually has is probed on
     * the first invocation (d8CtxMode: 's', 'q', 'sq', '--') and
     * logged once by the tick thread. */
    try {
        if (!d8CtxProbed) {
            d8CtxProbed = true;
            try { d8CtxHasS = (typeof ctx.s0 !== 'undefined'); } catch (e) { d8CtxHasS = false; }
            try { d8CtxHasQ = (typeof ctx.q0 !== 'undefined'); } catch (e) { d8CtxHasQ = false; }
            d8CtxMode = (d8CtxHasS ? 's' : '-') + (d8CtxHasQ ? 'q' : '-');
            /* No logging from the game thread — the tick thread
             * reports the probe result in the first-fire line. */
            try { d8CtxKeys = Object.keys(ctx).join(','); } catch (e) { d8CtxKeys = '(Object.keys threw)'; }
        }
        if (d8CtxHasS) {
            try { ctx.s0 = ptr(0); ctx.s1 = ptr(0); ctx.s2 = ptr(0); } catch (e) {}
        }
        if (d8CtxHasQ) {
            try { ctx.q0 = ptr(0); ctx.q1 = ptr(0); ctx.q2 = ptr(0); } catch (e) {}
        }
        /* Read-back verification. */
        var v;
        if (d8CtxHasS) {
            try {
                v = ctx.s0; if (v !== undefined && regIsZero(v)) {
                    v = ctx.s1; if (v !== undefined && regIsZero(v)) {
                        v = ctx.s2; if (v !== undefined && regIsZero(v)) return true;
                    }
                }
            } catch (e) {}
        }
        if (d8CtxHasQ) {
            try {
                v = ctx.q0; if (v !== undefined && regIsZero(v)) {
                    v = ctx.q1; if (v !== undefined && regIsZero(v)) {
                        v = ctx.q2; if (v !== undefined && regIsZero(v)) return true;
                    }
                }
            } catch (e) {}
        }
        return false;
    } catch (e) { return false; }
}

/* ---- D8-1: zero incoming damage floats in MakeBoxerTakeDamage ------
 * Hook: Match.MakeBoxerTakeDamage (0x2987008, prologue verified
 * FF 83 04 D1 ED 33 09 6D). onEnter, LOCAL boxer only (field-read
 * locality via isLocalBoxer — no dependence on get_IsLocalPlayer):
 * zero s0/s1/s2 (raw/preSat/final) so Boxer.TakeDamage ->
 * ProcessDamageReceived receives 0/0/0, computes DamageType.None
 * on its own arithmetic, and MKB skips all knockdown bookkeeping
 * (§2 of D8_DIAGNOSIS.md). No return-value forcing needed on this
 * path, no args[] writes (the D5d bug), no pc manipulation.
 * Non-local receivers are untouched, so O1 offense is unaffected.
 * This hook and O1 share the MKB address (Frida chains multiple
 * listeners); D8-1 is installed first so its onEnter runs first. */
function installDefenseMkb() {
    if (mkbDefenseHooked || mkbDefenseTried) return mkbDefenseHooked;
    mkbDefenseTried = true;
    try {
        var addr = base.add(RVA_MakeBoxerTakeDamage);
        if (!bytesMatch(addr, MKB_EXPECT)) {
            log('defense D8-1: MakeBoxerTakeDamage prologue does NOT match expected — D8-1 hook NOT installed (wrong build?)');
            return false;
        }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    var receiver = args[1];
                    if (!receiver || receiver.isNull()) return;
                    var lb = isLocalBoxer(receiver);
                    if (!lb.local) return;   /* not the local boxer — offense's job */
                    if (zeroMkbFloats(this.context)) {
                        dmgZeroed++;
                    }
                } catch (e) {}
            }
        });
        mkbDefenseHooked = true;
        log('defense D8-1: MakeBoxerTakeDamage float-zero installed at ' + addr + ' — incoming damage floats zeroed for the local boxer');
        return true;
    } catch (e) {
        log('ERROR defense D8-1: failed to install hook: ' + e);
        return false;
    }
}

/* ---- OFFENSE (D6): max damage for REAL online players ----------------
 * Same logic as totf2-mods.js (see its header for the full proof):
 * D6a forces the ProcessDamage send gate open (get_IsLocalPlayer
 * returns 1 only when called from that gate — return address
 * read-only, never written); D6b arms the outgoing flag and stashes
 * the damageEvent; D6c rewrites ONLY the damage fields of the
 * outgoing MatchDamageData inside the real SendMatchDamage
 * (10000.0, Type -> Knockdown, KnockdownDuration -> 10.0) whenever
 * armed (D7-O2 dropped the v6 exact-match gate — D6c is now a
 * backstop, O1 is the primary driver), and zeroes the damage
 * fields of unarmed (incoming-hit) packets. Player is NEVER
 * written — the game's own m_local resolves to the opponent on
 * the other client (mirrored Ids); v5 overwrote it and that was
 * the inversion. Defense untouched. This debug build additionally
 * records the packet's finalDamage BEFORE the overwrite
 * (lastForgedFinalBefore) so the tick loop can show what the game
 * computed vs what was sent. No logging from the game thread. */
function installOffenseHooks() {
    if (offenseHooked || offenseTried) return offenseHooked;
    offenseTried = true;
    try {
        var procAddr = base.add(RVA_ProcessDamageNet);
        if (!bytesMatch(procAddr, D6_PROC_EXPECT)) {
            log('offense D6: MatchNetworked.ProcessDamage prologue does NOT match expected — offense hooks NOT installed (wrong build?)');
            return false;
        }
        var sendAddr = base.add(RVA_SendMatchDamage);
        if (!bytesMatch(sendAddr, D6_SEND_EXPECT)) {
            log('offense D6: SendMatchDamage prologue does NOT match expected — offense hooks NOT installed (wrong build?)');
            return false;
        }
        var localAddr = base.add(RVA_GetIsLocalPlayer);
        if (!bytesMatch(localAddr, D6_LOCAL_EXPECT)) {
            log('offense D6: get_IsLocalPlayer prologue does NOT match expected — offense hooks NOT installed (wrong build?)');
            return false;
        }
        gateRetAddr = base.add(RVA_ProcessDamageNet_GateRet);
        /* D6a — force the send gate, scoped to exactly one call site. */
        Interceptor.attach(localAddr, {
            onEnter: function (args) {
                this.retAddr = this.returnAddress;
            },
            onLeave: function (retval) {
                try {
                    if (this.retAddr && this.retAddr.equals(gateRetAddr)) {
                        retval.replace(1);
                        gateForced++;
                    }
                } catch (e) {}
            }
        });
        /* D6b — arm the outgoing flag + stash the damageEvent. */
        Interceptor.attach(procAddr, {
            onEnter: function (args) {
                try {
                    /* D7: cache m_client/m_local from this
                     * MatchNetworked (klass-checked inside —
                     * a MatchLocal `this` is rejected). Runs for
                     * every ProcessDamageNet call in an online
                     * match, gate or no gate. */
                    cacheMatchNetFrom(args[0]);
                    var receiver = args[2];
                    if (!receiver || receiver.isNull()) return;
                    var ctrl = readPtr(receiver, OFF_Boxer_targetDamageController);
                    if (!ctrl || ctrl.isNull()) return;
                    if (isLocalController(ctrl)) return;
                    var evt = args[1];
                    if (!evt || evt.isNull()) return;
                    outgoingEvent = evt;
                    outgoingArmed = true;
                } catch (e) {}
            },
            onLeave: function (retval) {
                outgoingArmed = false;
                outgoingEvent = null;
            }
        });
        /* D6c — forge the outgoing packet / neutralise the incoming one. */
        Interceptor.attach(sendAddr, {
            onEnter: function (args) {
                try {
                    var data = args[1];
                    if (!data || data.isNull()) return;
                    /* D7-O1 direct send: O1 builds its own forged
                     * buffer and calls SendMatchDamage itself. Leave
                     * that buffer completely alone — forging it again
                     * is harmless but the else-branch below would
                     * ZERO it, which would break O1. */
                    if (o1Forging) return;
                    /* D9-Tick: record the REAL outgoing Tick the game
                     * built (O1's own direct calls return above —
                     * they carry Tick=0 by design, so they must not
                     * pollute this measurement). The receiver never
                     * validates Tick (D9_BUILD.md), so this is
                     * measurement only — it answers empirically
                     * whether a real packet's Tick differs from 0. */
                    try {
                        lastRealTick = data.add(OFF_MD_tick).readS32();
                        realTickCount++;
                        lastRealTickPending = true;
                    } catch (e) {}
                    if (outgoingArmed && outgoingEvent) {
                        /* D7-O2: forge unconditionally when armed.
                         * The v6 exact-match gate (pktRaw === evtRaw
                         * && pktFinal === evtFinal) was valid but
                         * added a failure mode for zero benefit now
                         * that O1 is the primary driver; D6c is a
                         * backstop for packets the game's own
                         * ProcessDamageNet path produces. Player is
                         * NEVER written (same rule as v6). Record
                         * what the game computed, before overwriting
                         * (reported by the tick loop, not logged
                         * here) — including the stashed event's
                         * values (O4 diagnostics for the
                         * finalDamage=0 question). */
                        try {
                            lastForgedFinalBefore = data.add(OFF_MD_finalDamage).readFloat();
                            lastForgedPlayerBefore = data.add(OFF_MD_player).readPointer();
                            lastForgedEvtRaw = outgoingEvent.add(OFF_GED_rawDamage).readFloat();
                            lastForgedEvtFinal = outgoingEvent.add(OFF_GED_finalDamage).readFloat();
                            lastForgedRegion = data.add(OFF_MD_region).readU8();
                        } catch (e) {}
                        data.add(OFF_MD_type).writeU8(D6_OUT_TYPE);
                        data.add(OFF_MD_rawDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_preSatRawDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_finalDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_knockdownDuration).writeFloat(D6_OUT_KD_DURATION);
                        pktsForged++;
                        outgoingArmed = false;
                        outgoingEvent = null;
                    } else {
                        data.add(OFF_MD_type).writeU8(0);
                        data.add(OFF_MD_rawDamage).writeFloat(0.0);
                        data.add(OFF_MD_preSatRawDamage).writeFloat(0.0);
                        data.add(OFF_MD_finalDamage).writeFloat(0.0);
                        data.add(OFF_MD_knockdownDuration).writeFloat(0.0);
                        pktsNeutralised++;
                    }
                } catch (e) {}
            }
        });
        offenseHooked = true;
        log('offense D6: hooks installed at ' + procAddr + ' / ' + sendAddr + ' / ' + localAddr + ' — max damage now sent to real players');
        return true;
    } catch (e) {
        log('ERROR offense D6: failed to install hooks: ' + e);
        return false;
    }
}

/* ---- D7-O1 support: cache the live MatchNetworked -------------------
 * m_client/m_local live on the MatchNetworked object (dump.cs:
 * MatchNetworked : Match, m_client 0x1B8, m_local 0x1C0). Match is
 * NOT a UnityEngine.Object (it extends Activity), so it cannot be
 * found with FindObjectsOfType — instead we grab it whenever a
 * Match* `this` pointer is already in hand (D6b's ProcessDamageNet
 * `this`, O1's MakeBoxerTakeDamage `this`) and check its klass
 * against the resolved MatchNetworked Il2CppClass*. A MatchLocal
 * `this` fails the check and is ignored (its m_client/m_local are
 * not the online session's). Only pointer reads — no il2cpp calls,
 * safe from any game thread. */
function cacheMatchNetFrom(matchObj) {
    try {
        if (m_client && m_local) return true;   /* already cached */
        if (!matchObj || matchObj.isNull()) return false;
        if (!matchNetKlass) return false;
        var klass = matchObj.readPointer();
        if (!klass || klass.isNull()) return false;
        if (!klass.equals(matchNetKlass)) return false;   /* not a MatchNetworked */
        var client = readPtr(matchObj, OFF_MatchNet_m_client);
        var local = readPtr(matchObj, OFF_MatchNet_m_local);
        if (!client || client.isNull() || !local || local.isNull()) return false;
        m_client = client;
        m_local = local;
        return true;
    } catch (e) { return false; }
}

/* ---- D7-O1: forge the outgoing packet at the choke point -----------
 * Match.MakeBoxerTakeDamage (0x2987008) is the universal choke
 * point: every damage path (online MatchDamage packets via
 * OnMatchDamageReceived, and local physics hits via
 * OnDamageEvent -> ProcessDamage -> MakeBoxerTakeDamage) passes
 * through it with (this, receiver Boxer, damageType, region,
 * weakPoint, ...). Hooking it means EVERY landed hit on a real
 * opponent fires, not just the ones that reach ProcessDamageNet's
 * send gate (the D6v6 online log showed the gate forced open only
 * twice in a whole match — most punches never got there).
 * For NON-local receivers: build a fresh zeroed 120-byte
 * MatchDamageData (Player = m_local, Type = 3 Knockdown, Raw /
 * PreSat / Final = 10000.0, KnockdownDuration = 10.0, Region /
 * WeakPoint copied from the hit) and call SendMatchDamage
 * (0x2884AA0) directly with m_client. Player = m_local is the
 * v6 rule — Id 0 resolves to the OPPONENT on the other client
 * (mirrored Ids); never write Player to anything else. The
 * direct call passes through D6c's SendMatchDamage hook, so
 * o1Forging is set around it and D6c returns immediately.
 * For LOCAL receivers (or when m_client/m_local are not cached
 * yet): do nothing — the hit is either the opponent hitting you
 * (handled by D1/D5a) or the session isn't ready. The receiver's
 * localness is checked via its targetDamageController's own
 * get_IsLocalPlayer — the game's own check, same as D6b.
 * args: [0]=this (Match*), [1]=receiver Boxer, [2]=damageType
 * (int), [3]=region (byte), [4]=weakPoint (bool).
 * Prologue bytes are checked before installing. No logging from
 * the game thread — the tick loop reports forgedMkb. */
function installOffenseMkb() {
    if (mkbHooked || mkbTried) return mkbHooked;
    mkbTried = true;
    try {
        var addr = base.add(RVA_MakeBoxerTakeDamage);
        if (!bytesMatch(addr, MKB_EXPECT)) {
            log('offense D7-O1: MakeBoxerTakeDamage prologue does NOT match expected — O1 hook NOT installed (wrong build?)');
            return false;
        }
        if (!fns.send_match_damage) {
            log('offense D7-O1: SendMatchDamage export not resolved — O1 hook NOT installed');
            return false;
        }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    /* `this` may be a MatchNetworked or a
                     * MatchLocal — cache only if it is the former. */
                    cacheMatchNetFrom(args[0]);
                    var receiver = args[1];
                    if (!receiver || receiver.isNull()) return;
                    /* D8: same field-first locality as D8-1 — a
                     * receiver the field read says is local is never
                     * forged for, even if get_IsLocalPlayer says
                     * otherwise (that call is the v7 failure mode). */
                    if (isLocalBoxer(receiver).local) return;   /* opponent hit us — defense's job */
                    if (!m_client || !m_local || !fns.send_match_damage) return;
                    /* Build a fresh zeroed 120-byte MatchDamageData.
                     * Tick is left 0 — D9 PROVED this is harmless:
                     * the real Tick is receiver.m_character.
                     * m_inputBuffer.Tick (InputBuffer.get_Tick
                     * 0x28760C0, Slot 13), and the receiver NEVER
                     * validates it (server memcpy's the packet;
                     * client passes it to MKB as hitTick and stores
                     * it at [Boxer+0x78] m_lastHitTick, which
                     * nothing ever reads). D6c measures the real
                     * Tick (tick=) so the next test can confirm. */
                    var buf = Memory.alloc(120);
                    buf.writeByteArray(ZERO_120);
                    buf.add(OFF_MD_player).writePointer(m_local);
                    buf.add(OFF_MD_type).writeU8(D6_OUT_TYPE);
                    buf.add(OFF_MD_region).writeU8(args[3].toInt32() & 0xFF);
                    buf.add(OFF_MD_weakPoint).writeU8(args[4].toInt32() & 0xFF);
                    buf.add(OFF_MD_rawDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_preSatRawDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_finalDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_knockdownDuration).writeFloat(D6_OUT_KD_DURATION);
                    lastO1Region = args[3].toInt32() & 0xFF;
                    lastO1WeakPoint = args[4].toInt32() & 0xFF;
                    /* Direct call — passes through D6c's hook, so
                     * set the guard first and clear it after. */
                    o1Forging = true;
                    try { fns.send_match_damage(m_client, buf); } finally { o1Forging = false; }
                    pktsForged++;
                    forgedMkb++;
                } catch (e) {}
            }
        });
        mkbHooked = true;
        log('offense D7-O1: MakeBoxerTakeDamage hook installed at ' + addr + ' — forged packets sent directly for non-local receivers');
        return true;
    } catch (e) {
        log('ERROR offense D7-O1: failed to install hook: ' + e);
        return false;
    }
}

function resetLocalTrauma(ctrl, verbose) {
    try {
        var arr = readPtr(ctrl, OFF_CDC_traumaBody);
        if (!arr || arr.isNull()) { if (verbose) log('defense D5b: m_traumaBody array is NULL'); return false; }
        var len = fns.array_length(arr);
        var hdr = fns.array_header_size();
        if (verbose) log('defense D5b: m_traumaBody len=' + len + ' header=' + hdr);
        if (len <= 0 || len > 32 || hdr < 0x10 || hdr > 0x40) return false;
        var n = 0;
        for (var i = 0; i < len; i++) {
            var t = arr.add(hdr + i * 8).readPointer();
            if (t && !t.isNull()) {
                writeF32(t, OFF_Trauma_current, 0.0, 'BodyTrauma[' + i + '].CurrentTrauma', verbose);
                writeF32(t, OFF_Trauma_capacity, 100000.0, 'BodyTrauma[' + i + '].DamageCapacity', verbose);
                n++;
            }
        }
        return n > 0;
    } catch (e) { log('ERROR defense D5b resetLocalTrauma: ' + e); return false; }
}

function isLocalController(ctrl) {
    /* The game's own DamageController.get_IsLocalPlayer() (RVA
     * 0x28E5974 — the game itself calls it with (controller, NULL)).
     * Fail-open: any error means "not local" — offense is never
     * affected by a misidentification. */
    try {
        if (!fns.get_is_local_player || !ctrl || ctrl.isNull()) return false;
        return !!fns.get_is_local_player(ctrl, NULL);
    } catch (e) { return false; }
}

function applyDefenseToController(ctrl, verbose, isLocal) {
    /* Local-player-only backstop (D5b). */
    try {
        if (isLocal === undefined) isLocal = isLocalController(ctrl);
        if (verbose) log('defense D5b: controller ' + ctrl + ' IsLocalPlayer=' + isLocal);
        if (!isLocal) return false;
        localCtrl = ctrl;
        var ok = resetLocalTrauma(ctrl, verbose);
        if (ok && !localCtrlLogged) {
            localCtrlLogged = true;
            log('defense D5b: local controller ' + ctrl + ' identified (IsLocalPlayer) — trauma reset, capacity raised');
        }
        return ok;
    } catch (e) { log('ERROR defense D5b: ' + e); return false; }
}

function resolveScene(verbose) {
    try {
        var cfg = null;
        localCtrl = null;
        /* D7: resolve the MatchNetworked klass once (tick thread) so
         * cacheMatchNetFrom() can identify the live MatchNetworked
         * by klass pointer wherever a Match* `this` is in hand. */
        if (!matchNetKlass) matchNetKlass = findClass('TOTF2.BoxingMatch', 'MatchNetworked');
        rebuildD8FieldMap(verbose);
        var ctrls = findInstances('TOTF2.Damage', 'CharacterDamageController');
        if (verbose) log('resolveScene: CharacterDamageController count=' + ctrls.length);
        for (var i = 0; i < ctrls.length; i++) {
            var isLocal = isLocalController(ctrls[i]);
            applyControllerDicts(ctrls[i], verbose, isLocal);
            applyDefenseToController(ctrls[i], verbose, isLocal);
            if (isLocal) localCtrl = ctrls[i];
            if (!cfg) cfg = readPtr(ctrls[i], OFF_CDC_damageConfig);
        }
        if (dmgBlocked > 0 && !dmgDropLogged) {
            dmgDropLogged = true;
            log('defense D5a: first incoming damage packet dropped (blocked=' + dmgBlocked + ')');
        }
        if (dmgGuarded > 0 && !dmgGuardLogged) {
            dmgGuardLogged = true;
            log('defense D7-D1: first local hit neutralised in ProcessDamageReceived (guarded=' + dmgGuarded + ')');
        }
        if (gateForced > 0 && !gateForcedLogged) {
            gateForcedLogged = true;
            log('offense D6: send gate forced open for the first time (gateForced=' + gateForced + ') — outgoing packets now being sent');
        }
        if (pktsForged > 0 && !pktsForgedLogged) {
            pktsForgedLogged = true;
            log('offense D6: first outgoing packet forged for a real player (forged=' + pktsForged + ') — game finalDamage was ' + lastForgedFinalBefore + ' -> sent 10000.0, Type=Knockdown, duration 10.0 s, Player left as the game built it (' + lastForgedPlayerBefore + '), stashed event raw=' + lastForgedEvtRaw + ' final=' + lastForgedEvtFinal + ' region=' + lastForgedRegion);
        }
        if (forgedMkb > 0 && !forgedMkbLogged) {
            forgedMkbLogged = true;
            log('offense D7: first packet forged via MakeBoxerTakeDamage (forgedMkb=' + forgedMkb + ') — 10000.0 Knockdown 10.0 s, Player=m_local, region=' + lastO1Region + ' weakPoint=' + lastO1WeakPoint);
        }
        /* D9-Tick: log EVERY real outgoing packet's Tick (no Logged
         * gate — real packets are rare, and each one is the empirical
         * answer to whether Tick matters). */
        if (lastRealTickPending) {
            lastRealTickPending = false;
            log('offense D9-Tick: real outgoing packet Tick=' + lastRealTick + ' (seen=' + realTickCount + ') — the game builds it from receiver.m_character.m_inputBuffer.Tick; O1 leaves it 0 because the receiver never validates it');
        }
        if (dmgZeroed > 0 && !dmgZeroedLogged) {
            dmgZeroedLogged = true;
            log('defense D8: first incoming damage floats zeroed for the local boxer (zeroed=' + dmgZeroed + ', context registers: ' + d8CtxMode + ' — has s0=' + d8CtxHasS + ' has q0=' + d8CtxHasQ + '; keys=' + d8CtxKeys + ')');
        }
        if (d8DisagreePending && !d8DisagreeLogged) {
            d8DisagreeLogged = true;
            d8DisagreePending = false;
            log('defense D8: LOCALITY DISAGREEMENT — get_IsLocalPlayer=' + (d8DisagreeFunc ? 1 : 0) + ' field=' + (d8DisagreeField ? 1 : 0) + ' (d8disagree=' + d8disagree + ') — the field read wins for D8-1/D1; if the field says local and the call says not-local, v7 D1 never fired and C2 wrote 10.0 to your dicts');
        }
        if (pktsNeutralised > 0 && !pktsNeutralisedLogged) {
            pktsNeutralisedLogged = true;
            log('offense D6: first incoming-hit packet neutralised (neutralised=' + pktsNeutralised + ') — your 0 damage reported truthfully, opponent no longer KOs themself');
        }
        if (!cfg || cfg.isNull()) {
            var cfgs = findInstances('TOTF2.Damage', 'DamageConfig');
            if (verbose) log('resolveScene: DamageConfig via FindObjectsOfType count=' + cfgs.length);
            if (cfgs.length > 0) cfg = cfgs[0];
        }
        if (verbose) log('resolveScene: DamageConfig=' + cfg);
        if (cfg && !cfg.isNull()) applyDamageConfig(cfg, verbose);
        var stms = findInstances('TOTF2.AI.Behaviour', 'StaminaMeterConfig');
        if (verbose) log('resolveScene: StaminaMeterConfig count=' + stms.length);
        for (var j = 0; j < stms.length; j++) applyStaminaConfig(stms[j], verbose);
        var mcs = findInstances('TOTF2.BoxingMatch', 'MatchConfig');
        if (verbose) log('resolveScene: MatchConfig count=' + mcs.length);
        for (var k = 0; k < mcs.length; k++) applyMatchConfig(mcs[k], verbose);
        lastCounts = { ctrls: ctrls.length, cfg: !!(cfg && !cfg.isNull()), stm: stms.length, mc: mcs.length };
    } catch (e) {
        log('ERROR resolveScene: ' + e);
    }
}

function tick() {
    tickCount++;
    /* Verbose (per-write) logging only for the FIRST resolveScene;
     * after that, one summary line per second (see below). */
    var verbose = !firstResolveLogged;
    verboseNow = verbose;
    try {
        if (!base) {
            base = getBase('libil2cpp.so');
            if (!base) {
                if (tickCount % 100 === 1) log('waiting for libil2cpp.so to load... (tick ' + tickCount + ')');
                return;
            }
            log('libil2cpp.so base = ' + base);
            if (!resolveExports()) {
                log('FATAL: export resolution failed — resetting base, will retry. Mods cannot run until this is ALL OK.');
                base = null;
                return;
            }
            log('=== SETUP COMPLETE — entering mod loop ===');
        }
        var domain = NULL;
        try { domain = fns.domain_get(); } catch (e) { log('ERROR domain_get: ' + e); }
        if (!domain || domain.isNull()) {
            if (tickCount % 100 === 1) log('waiting for il2cpp domain (game still loading)... (tick ' + tickCount + ')');
            return;
        }
        if (!domainReady) {
            try { fns.thread_attach(domain); log('thread_attach(domain ' + domain + ') OK'); }
            catch (e) { log('ERROR thread_attach: ' + e); }
            domainReady = true;
            log('il2cpp domain ' + domain + ' ready');
            applyCodePatches();
            installDefenseHook();
            installDamageGuard();
            installDefenseMkb();
            installOffenseHooks();
            installOffenseMkb();
            log('=== MODS ON: max damage, 10s knockdowns, never TKO, infinite stamina, no damage taken — defense v9 (D8-1 float zero + D1 backstop, D9 Tick measured not forged) ===');
            log('defense status: D5a (network packets) ' + (defenseHooked ? 'INSTALLED — dropping incoming damage' : 'NOT INSTALLED — online damage NOT blocked') + ' | D8-1 (MKB float zero) ' + (mkbDefenseHooked ? 'INSTALLED — local damage floats zeroed on entry' : 'NOT INSTALLED — D8-1 NOT active') + ' | D1 (return-value guard) ' + (defenseGuardHooked ? 'INSTALLED — local hits return DamageType.None' : 'NOT INSTALLED — sync guard NOT active') + ' | D7-O1 offense (real players) ' + (mkbHooked ? 'INSTALLED — forged packets sent directly' : 'NOT INSTALLED — O1 direct send NOT active') + ' | D6 offense (real players) ' + (offenseHooked ? 'INSTALLED — max damage sent to real players' : 'NOT INSTALLED — online damage still AI-only') + ' | O3 gate nop ' + (o3Done ? 'APPLIED' : 'not applied'));
        }
        /* D5b at 50 ms: keep the local controller's trauma at zero
         * between resolveScene passes (see totf2-mods.js). */
        if (localCtrl) {
            try { if (!resetLocalTrauma(localCtrl, false)) localCtrl = null; } catch (e) { localCtrl = null; }
        }
        if (tickCount % 10 === 0) {
            resolveScene(verbose);
            if (!firstResolveLogged) firstResolveLogged = true;
        }
        if (tickCount - lastSummaryTick >= 20) {
            lastSummaryTick = tickCount;
            log('--- 1s summary: P1=' + p1Done + ' P2=' + p2Done + ' O3=' + o3Done + ' domainReady=' + domainReady + ' D5a=' + defenseHooked + ' blocked=' + dmgBlocked + ' D8-1=' + mkbDefenseHooked + ' zeroed=' + dmgZeroed + ' d8disagree=' + d8disagree + ' D1=' + defenseGuardHooked + ' guarded=' + dmgGuarded + ' D6=' + offenseHooked + ' O1=' + mkbHooked + ' forged=' + pktsForged + ' forgedMkb=' + forgedMkb + ' tick=' + lastRealTick + ' tickSrc=none realTicks=' + realTickCount + ' neutralised=' + pktsNeutralised + ' gateForced=' + gateForced + ' lastForgedFinalBefore=' + lastForgedFinalBefore + ' evtRaw=' + lastForgedEvtRaw + ' evtFinal=' + lastForgedEvtFinal + ' region=' + lastForgedRegion + ' controllers=' + lastCounts.ctrls + ' damageCfg=' + lastCounts.cfg + ' stamina=' + lastCounts.stm + ' matchCfg=' + lastCounts.mc + ' skippedTypes=' + Object.keys(failedTypes).length + ' ---');
        }
    } catch (e) {
        log('ERROR tick ' + tickCount + ': ' + e);
    }
}

log('--- startup self-test ---');
try {
    var mods = (function(){ try { return Process.enumerateModulesSync(); } catch(e){ return []; } })();
    log(mods.length + ' modules loaded. libil2cpp present: ' + (getBase('libil2cpp.so') !== null));
    for (var i = 0; i < mods.length; i++) {
        if (mods[i].name.indexOf('il2cpp') !== -1 || mods[i].name.indexOf('unity') !== -1 || mods[i].name.indexOf('main') !== -1)
            log('  module: ' + mods[i].name + ' base=' + mods[i].base + ' size=' + mods[i].size);
    }
} catch (e) { log('ERROR self-test module enumeration: ' + e); }

setInterval(tick, 50);
log('tick loop started (50 ms). Waiting for libil2cpp.so / il2cpp domain...');
