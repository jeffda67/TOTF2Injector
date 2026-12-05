/* ==========================================================================
 * Thrill of the Fight 2 — Frida SERVER agent (PC client, frida-server
 * on the Quest as root). NO APK repack, NO gadget, NO .so.
 * Package com.HalfbrickStudios.TheThrilloftheFight2 2.0.1 / 893567,
 * Unity 2022.3.62f2, IL2CPP metadata v31, arm64-v8a only.
 *
 * Load on PC: frida -U -n "The Thrill of the Fight 2" -l totf2-mods.js
 * (or spawn it: frida -U -f com.HalfbrickStudios.TheThrilloftheFight2
 *  -l totf2-mods.js --no-pause)
 *
 * METHOD: runtime il2cpp field writes + two in-memory code patches —
 * the proven libtotf2 / v3-APK effects, applied live to the ORIGINAL
 * signed APK (so Meta attestation can still pass). Always on:
 *   P1  Match.GetKnockdownDuration knockdown branch -> flat 10.0 s
 *   P2  Match.IsNextKnockdownTechnicalKnockout -> never TKO
 *   C1  DamageConfig: multipliers 10x, MaximumRawDamage 10000,
 *       thresholds 1/10/20/200, KO impulse 5, RolloffHigh 10.0,
 *       FistMass 31, velocity [0,140], DetectionMin 0, falloff /
 *       whip / penalty neutralised
 *   C2  Runtime multiplier dictionaries on every live
 *       CharacterDamageController — RECEIVER-side (verified by
 *       disassembly: GetReceiverRegionDamageWeight resolves the
 *       RECEIVER's controller and the multiplier helper 0x28DED98
 *       reads [this+0xD8]/[this+0xE0] from it). The LOCAL
 *       controller's dicts scale damage the player TAKES, the
 *       OPPONENT/AI controller's dicts scale damage the player
 *       DEALS. So local dicts are written to 1.0 and opponent/AI
 *       dicts to 10.0. (Writing 10.0 to EVERY controller — the old
 *       behaviour — made the player TAKE 10x from the AI offline:
 *       the insta-KO. The dicts are rewritten every resolveScene,
 *       so dicts built from the 10x DamageConfig asset are
 *       corrected within one cycle.)
 *   C3  Infinite stamina: capacity 8000, regen 960/s, delay 0,
 *       floor 0, FeintCost 0, LongTerm depletions 0, all
 *       Punch/Dodge costs 0
 *   C4  MatchConfig: maxKnockdowns 99, durations 10/10 s,
 *       knockDownDamageMin/Max 0 (all instances, incl. the
 *       multiplayer MirrorMatchConfig — same class/layout)
 *   D5  DEFENSE: no damage taken, never knocked down (local player
 *       only) — D5a drops every incoming MatchDamage network packet
 *       by hooking MatchNetworked.OnMatchDamageReceived; D5b zeroes
 *       the local controller's BodyTrauma and raises its capacity
 *       every 50 ms; D1 (D7, replaces D5d) forces
 *       CharacterDamageController.ProcessDamageReceived (0x28DEFE0)
 *       to return DamageType.None for the local controller only;
 *       and C2 writes the local controller's runtime multiplier
 *       dicts to 0.0, so no damage path can scale a hit above zero
 *       for the local player.
 *       (An earlier third defense layer was removed: it skipped
 *       the local damage-decision function by rewriting the return
 *       address and crashed the game on the first hit — the early
 *       return left the stack frame unbalanced. The D1 layer does
 *       NOT touch the return address or the stack: it only replaces
 *       the return value in onLeave and lets the function run
 *       normally. Defense is now C2 + D5a + D5b + D1.)
 *   D6  OFFENSE FOR REAL PLAYERS (the v4 gap, proven from the game
 *       code — see the D6 comment below): max damage only ever
 *       landed on AI because MatchNetworked.ProcessDamage
 *       (0x2990AE8) — the ONLY function that ever sends a
 *       MatchDamage packet — returns early unless the punch's
 *       RECEIVER is the local player (IsLocalPlayer gate at
 *       0x2990BCC-0x2990BD0). Your client never sent a packet for a
 *       punch on a real opponent; the opponent's client computed
 *       that damage with ITS stock config. D6 forces the gate open
 *       (get_IsLocalPlayer returns 1 only when called from that
 *       gate), then rewrites the outgoing packet inside the real
 *       SendMatchDamage (0x2884AA0): damage fields -> 10000.0,
 *       Type -> Knockdown, KnockdownDuration -> 10.0. Player is
 *       NEVER touched — v5 wrote the opponent there and it
 *       addressed YOU on the other client (mirrored Ids), which
 *       is why your own hits knocked you out. Defense is untouched
 *       (D5a/D5b/D1/C2-0.0 all stay); incoming-hit packets have
 *       their damage zeroed instead (you took 0, D1).
 *
 * VERIFIED facts used (this build only — ANALYSIS.md, DAMAGE_DIAGNOSIS.md,
 * libtotf2.c, dump.cs / script.json):
 *   DamageConfig (TOTF2.Damage): RegionMultipliers[] 0x18,
 *     WeakPointMultipliers[] 0x20, ThresholdHit 0x28,
 *     ThresholdKnockdownRawDamage 0x2C, ThresholdKnockdown 0x30,
 *     ThresholdKnockout 0x34, MaximumRawDamage 0x38,
 *     DamageKnockoutImpulse 0x3C, DamageRolloffHighThreshold 0x44,
 *     DamageRolloffPowerHigh 0x48, DetectionMinOutwardVelocity 0x50,
 *     DetectionMinLateralVelocity 0x54, CounterDamageMultiplier 0x98,
 *     FistMass 0x9C, MaxAccelReduction 0xA0,
 *     DamageVelocityLimits min/max 0xAC/0xB0,
 *     DamageAccelerationLimit 0xB4, WhipDistanceScale 0xB8/0xBC,
 *     WhipMassReductionScale 0xC0/0xC4, DownwardPenaltyReduction 0xD4,
 *     ClosenessAbsoluteMinDistance 0xE0,
 *     ClosenessBelowAbsoluteReduction 0xE4,
 *     OutwardFalloffValues 0xEC/0xF0/0xF4,
 *     LateralFalloffValues 0xF8/0xFC/0x100.
 *     Region/WeakPoint entry struct: {int type @0, 6 floats @4},
 *     28 bytes each; 15 regions, 9 weak points.
 *   CharacterDamageController (TOTF2.Damage):
 *     m_damageConfig 0x118, m_runtimeRegionMultipliers 0xD8,
 *     m_runtimeWeakPointMultipliers 0xE0.
 *     Dictionary<K,V> (mscorlib): _entries 0x18, _count 0x20;
 *     entry 36 bytes, value (6 floats) at +12.
 *   StaminaMeterConfig (TOTF2.AI.Behaviour): ShortTermMeter 0x1C
 *     {capacity 0x0, regenPerSecond 0x8, regenDelay 0xC},
 *     LongTermMeter 0x2C {minDepletion 0x24, maxDepletion 0x28},
 *     ShortTermStaminaFloor 0x58, FeintCost 0x64,
 *     PunchCosts List 0x68, DodgeCosts List 0x70.
 *     List<T>: _items 0x10, _size 0x18; cost item m_cost offset
 *     resolved at runtime via il2cpp_class_get_field_from_name.
 *   MatchConfig (TOTF2.BoxingMatch): maxKnockdowns 0x20 (int),
 *     knockDownDurationSecondsMin 0x4C, Max 0x50,
 *     knockDownDamageMin 0x54, Max 0x58.
 *     (Match itself is NOT a UnityEngine.Object subclass, so it is never
 *     enumerated with FindObjectsOfType — MatchConfig is used directly.)
 *   UnityEngine.Object.FindObjectsOfType(Type) RVA 0x5C16978.
 *   Resources.FindObjectsOfTypeAll(Type) RVA 0x5C0C5A0.
 *   Calling convention (VERIFIED by disassembly of the real libil2cpp.so
 *   + the game's own callers): the FindObjectsOfType* wrappers take
 *   (System.Type object, MethodInfo) but IGNORE the MethodInfo entirely
 *   (in-game callers pass NULL, and the wrappers never read it). The type
 *   argument MUST be a System.Type REFLECTION object
 *   (Il2CppReflectionType*), obtained from the Il2CppType* via
 *   il2cpp_type_get_object — the game itself calls
 *   System.Type.GetTypeFromHandle before every FindObjectsOfType(All)
 *   call. Passing the raw Il2CppType* (what the old code did) makes the
 *   icall read the wrong field as the type pointer: empty results for
 *   most types, and an access violation for Match (0x135).
 *   Enumeration order: Resources.FindObjectsOfTypeAll first — it includes
 *   assets, so ScriptableObject configs are found even before any match
 *   scene instantiates them — falling back to Object.FindObjectsOfType
 *   if it returns nothing. A real MethodInfo is resolved for each entry
 *   point (via il2cpp_class_get_method_from_name) and passed anyway;
 *   NULL is used if resolution fails, exactly like the game's own callers.
 *   P1 site RVA 0x29873C0, P2 site RVA 0x297B5FC (RVA == file offset
 *     + 0x4000 for .text; patches are byte-identical to the v3 APK).
 *   Defense: MatchNetworked.OnMatchDamageReceived RVA 0x29918D8
 *     (prologue stp d15,d14,[sp,#-160]!); DamageController.
 *     get_IsLocalPlayer RVA 0x28E5974 (the game itself calls it
 *     with (controller, NULL) in MatchNetworked.ProcessDamage).
 *     CharacterDamageController.ProcessDamageReceived RVA
 *     0x28DEFE0 (prologue sub sp,sp,#0x80; stp d13,d12,[sp,#0x20]
 *     — first 8 bytes FF 03 02 D1 ED 33 02 6D). DamageType enum:
 *     None=0, Hit=1, PunishmentKnockdown=2, Knockdown=3,
 *     TechnicalKnockout=4, Knockout=5, Stun=6, PunishmentStun=7.
 *     CharacterDamageController.m_traumaBody 0x60; BodyTrauma.
 *     CurrentTrauma 0x24, DamageCapacity 0x20 (Reset() writes 0
 *     to [x0,#0x24]). MatchDamageData is a 0x78-byte struct, so
 *     OnMatchDamageReceived receives it by reference (pointer).
 *     THE FUNNEL (all three MakeBoxerTakeDamage call sites found
 *     by scanning for BL targets in the real libil2cpp.so):
 *     MatchLocal.ProcessDamage (0x298D298) — OFFLINE, the AI path;
 *     MatchNetworked.ProcessDamage (0x2990AE8) — online local path;
 *     MatchNetworked.OnMatchDamageReceived (0x29918D8) — incoming
 *     network packets (the ONLY site D5a covers). All three call
 *     Match.MakeBoxerTakeDamage (0x2987008) -> Boxer.TakeDamage
 *     (0x29763A4), which calls CharacterDamageController.TakeDamage
 *     VIRTUALLY through vtable slot 0x408 — the 0x28DEEA0
 *     trampoline is BYPASSED by that direct vtable dispatch, so
 *     hooking the trampoline would intercept nothing on the real
 *     path — -> the virtual ProcessDamageReceived (0x28DEFE0),
 *     where the multiplier struct (6 floats from the receiver's
 *     runtime dicts, helper 0x28DED98) scales finalDamage with
 *     FMUL only (struct[3]*finalDamage vs ThresholdKnockdown,
 *     struct[4]*finalDamage vs ThresholdKnockout; no division
 *     anywhere) and HandleDamageTaken (0x28EBF28) only classifies
 *     (pure float compares, no trauma stores — D8 §1 correction);
 *     the trauma application lives in MakeBoxerTakeDamage's
 *     bookkeeping block, which a type-0 return skips. A 50 ms reset
 *     (D5b) cannot
 *     stop a knockdown decided synchronously inside that one call,
 *     which is why the synchronous D5d guard exists.
 *   il2cpp C API exports used, all resolved by name:
 *     il2cpp_domain_get, il2cpp_thread_attach,
 *     il2cpp_domain_get_assemblies, il2cpp_assembly_get_image,
 *     il2cpp_image_get_name, il2cpp_class_from_name,
 *     il2cpp_class_get_type, il2cpp_type_get_object,
 *     il2cpp_class_get_method_from_name, il2cpp_class_get_field_from_name,
 *     il2cpp_field_get_offset, il2cpp_array_length,
 *     il2cpp_array_object_header_size.
 *   D6 OFFENSE FOR REAL PLAYERS — diagnosis (proven by disassembly
 *     of the real libil2cpp.so, il2cpp section, RVA-0x4000):
 *     (a) IT NEVER WORKED ONLINE — not a v4 regression. C2-0.0
 *     and D5d are both exonerated: the outgoing packet is built
 *     from the damageEvent's fields, not from ProcessDamageReceived's
 *     result, and the outgoing computation reads the RECEIVER's
 *     (ghost's, non-local, 10.0) dicts. The 12:27 "IT WORKED" was
 *     AI/training — MatchLocal.ProcessDamage (0x298D298) has NO
 *     gate, so AI damage worked all along.
 *     (b) The gate: MatchNetworked.ProcessDamage (0x2990AE8) is the
 *     ONLY sender of MatchDamage packets (the only call site of
 *     NetworkClientLiteNet.SendMatchDamage 0x2884AA0, virtual call
 *     at 0x2990E84 via the NetworkClient vtable slot 0x1b8,
 *     MethodInfo 0x1c0). It is gated at 0x2990BCC-0x2990BD0: it
 *     calls receiver.DamageController.get_IsLocalPlayer()
 *     (0x28E5974) and tbz w0,#0,0x2990EB0 — returns early, sends
 *     NOTHING, unless the damage event's receiver is the LOCAL
 *     player. When you punch a real opponent the receiver is the
 *     opponent's ghost (NOT local), so your client never built or
 *     sent a packet. Damage is receiver-authoritative online: the
 *     opponent's client computes it with stock config.
 *     (c) The receiver applies packet damage (nearly) verbatim:
 *     SendMatchDamage (0x2884AA0) serialises Player as its Id
 *     byte only (ldp w11,w8,[x8,#0x18]; strb w11 — Id at
 *     NetworkPlayer+0x18, Type at +0x1C). HandleMatchDamage
 *     (0x2884108) resolves data.Player by looking that Id byte
 *     up in the RECEIVER's own Players dictionary
 *     (NetworkClient+0x20, ldr x0,[x19,#0x20]; ldrb w1,[x20]).
 *     OnMatchDamageReceived (0x29918D8) then takes that
 *     player's Boxer ([Player+0x40], NO Player==local check, NO
 *     tick check) and calls MakeBoxerTakeDamage with the packet's
 *     fields; ProcessDamageReceived (0x28DEFE0) scales only by
 *     the receiver's own dict struct x finalDamage vs the
 *     receiver's own config thresholds — NO clamp to
 *     MaximumRawDamage, NO recompute from punch physics. A 10000
 *     packet knocks a real opponent down.
 *     (d) The server is a pure relay: Server.HandleMatchDamage
 *     (0x2AE0E98) checks match state == 4, memcpy's the 100-byte
 *     wire packet verbatim and calls SendToOthers<MatchDamage>
 *     (0x306B9B8). NO damage validation, NO clamp (the trailing
 *     0x2ad6008 call only reads finalDamage/knockdownDuration
 *     for bookkeeping). So a forged packet reaches the opponent.
 *     (e) THE INVERSION (v5 bug, proven by the on-device result
 *     + the disassembly above): NetworkPlayer.Id is a PER-CLIENT
 *     role index, not a global person identity — on every client
 *     the local player is Id 0 and the remote player is Id 1
 *     (mirrored). The wire carries ONLY the Id byte, and the
 *     receiver looks it up in ITS OWN Players dictionary. So
 *     v5's Player overwrite did exactly the opposite of what it
 *     meant: writing the opponent's NetworkPlayer (Id 1) into an
 *     outgoing packet addressed SANS on the other client (Id 1
 *     is the remote player there — sans's ghost), and the
 *     knockdown then echoed back to sans via match-state sync.
 *     Proof on-device: (A) when the opponent hit sans, the
 *     UNFORGED packet (Player = m_local = sans, Id 0) knocked
 *     the OPPONENT out — Id 0 resolves to the receiver's own
 *     local player, and the packet carried the modded 10x
 *     FinalDamage (C1), which the receiver re-derived as a
 *     knockdown (MakeBoxerTakeDamage takes NO DamageType
 *     parameter, dump.cs:70570 — the knockdown is re-derived
 *     from the damage values, not from the packet's Type).
 *     (B) when sans hit the opponent, the FORGED packet
 *     (Player = opponent, Id 1) knocked SANS out. Both
 *     directions inverted = the Id is mirrored, and D6b's arm
 *     condition, the m_local/m_red/m_blue offsets, D6a's gate
 *     scope (0x2990BD0) and the synchronous send were all
 *     verified correct — the ONLY wrong piece was the Player
 *     pick in D6c. MatchDamageData (0x78 bytes, dump.cs:41933):
 *     Player 0x0, Tick 0x8, Type 0xC, Region 0xD, WeakPoint 0xE,
 *     RawDamage 0x10, PreSaturationRawDamage 0x14, FinalDamage
 *     0x18, CounterMultiplier 0x1C, GuardingMultiplier 0x20,
 *     OffBalanceMultiplier 0x24, IsLeft 0x28, HitLocation 0x2C,
 *     ContactNormal 0x48, KnockdownDuration 0x54,
 *     ClosestNeutralCorner 0x58, PunchBreakdown 0x5C,
 *     MidPunishmentRaw 0x70, LongPunishmentRaw 0x74. Boxer.
 *     TargetDamageController 0x98 (receiver boxer -> controller).
 *     GameEventDamage (dump.cs:45057): RawDamage 0x20,
 *     FinalDamageInfo 0x1AC (m_finalDamage at +0x0) — the two
 *     fields D6c uses to identify the outgoing event's packet.
 *   FIX (three hooks, all onEnter/onLeave, NO pc manipulation):
 *     D6a get_IsLocalPlayer (0x28E5974) onLeave: if the return
 *     address is 0x2990BD0 (the ProcessDamage gate) return 1, so
 *     the game's own code builds and sends the packet (correct
 *     Tick, HitLocation, ContactNormal, PunchBreakdown). The
 *     return address is only READ to identify the caller — it is
 *     never written, nothing is skipped, the stack is untouched
 *     (unlike the removed pc-skip layer). Every other caller
 *     (D1, C2, CalculateAndSetFinalDamage) is unaffected.
 *     D6b MatchNetworked.ProcessDamage (0x2990AE8) onEnter:
 *     (this, damageEvent, receiverBoxer). If the receiver's
 *     controller is local (incoming hit) do nothing — the game
 *     handles it. If NOT local (outgoing hit), stash the
 *     damageEvent pointer and arm the flag. onLeave clears the
 *     stash as a safety net if SendMatchDamage never fires.
 *     The opponent's NetworkPlayer is deliberately NOT resolved
 *     any more — the packet's Player is left exactly as the
 *     game built it (see D6c).
 *     D6c SendMatchDamage (0x2884AA0) onEnter: the struct at
 *     args[1] is a MatchDamageData. D7-O2: if the flag is armed,
 *     forge the DAMAGE fields unconditionally — the v6 exact-match
 *     gate (packet Raw/FinalDamage must equal the stashed event's)
 *     was valid but added a failure mode for zero benefit now that
 *     O1 is the primary driver; D6c is a backstop for packets the
 *     game's own ProcessDamageNet path produces. Type (+0xC) = 3
 *     (Knockdown), RawDamage (+0x10) / PreSaturationRawDamage
 *     (+0x14) / FinalDamage (+0x18) = 10000.0, KnockdownDuration
 *     (+0x54) = 10.0, then disarm. Player (+0x0) is NEVER touched:
 *     the game's own build writes m_local, and on the other client
 *     that Id resolves to the OPPONENT (their local player) — that
 *     is the whole fix. If the flag is clear (incoming packet —
 *     damage the opponent did to you), zero the damage fields
 *     instead (Type = 0, Raw/PreSat/Final = 0.0, KnockdownDuration
 *     = 0.0): you actually took 0 damage (D1), but the packet
 *     carries the modded 10x FinalDamage, and the other client
 *     resolves Player to ITSELF — leaving it would knock the
 *     opponent out with their own punch, the other half of the
 *     inversion. If o1Forging is set (O1 is inside its direct
 *     SendMatchDamage call), return immediately and leave that
 *     buffer alone — the else-branch would otherwise ZERO it.
 *   Prologues checked before installing: ProcessDamage
 *     stp d11,d10,[sp,#-0x70]! ; SendMatchDamage
 *     sub sp,sp,#0xe0 ; str x30,[sp,#0xa0] ; get_IsLocalPlayer
 *     str x30,[sp,#-0x30]! . A mismatch means no hook.
 *
 * NOT verified — do not build on these:
 *   * Whether runtime injection trips Meta attestation online. The
 *     APK signature is untouched, which is the best available route.
 *     Server-side damage validation is now VERIFIED absent (the
 *     server relays MatchDamage packets verbatim — see D6 above),
 *     but a real online match end-to-end is still untested: whether
 *     the forged packet lands, whether the round flows normally
 *     from the opponent's side, and whether the match can stall
 *     if the opponent's client declares a knockdown the local
 *     client does not ACK. Single-player is the known-good case.
 *   * Whether the runtime dictionaries are re-built from the config
 *     at any point (round/match start). Config writes re-apply
 *     every ~500 ms so any re-population picks them up.
 *   * Whether FindObjectsOfType returns ScriptableObject assets.
 *     The controller-pointer path (m_damageConfig) is primary.
 *   * Stamina: all StaminaMeterConfig instances are patched,
 *     including the AI difficulty variants — no reliable runtime
 *     marker for the base (player) instance. Side effect: the AI
 *     also gets infinite stamina. With 10x damage the player still
 *     KOs in a few punches.
 * D7 (defense v7 / offense v7) — real online match 2026-11-30
 *   (D7_DIAGNOSIS.md, verified by disassembly of the real
 *   libil2cpp.so). D6v6 FAILED both ways: forged=1, gateForced=2
 *   in a whole match (his punches never reached the send path);
 *   guarded=23 but he still got insta-KO'd.
 *   (a) D5d was a 100% NO-OP: ProcessDamageReceived takes its
 *       damage floats in s0–s3, but D5d zeroed Frida args[3..6] =
 *       integer registers x3–x6, which the function never reads.
 *       guarded=23 counted hook invocations, not neutralised
 *       damage.
 *   (b) The D6a/D6b/D6c pipeline barely runs: the gate address was
 *       right and the send is nested, but most hits never reach
 *       ProcessDamageNet's send (D6a's return-address check may not
 *       fire in practice, and/or hits route through
 *       MatchLocal.ProcessDamage, which has no gate and no send).
 *   D7 fixes:
 *   D1  DEFENSE (replaces D5d): Interceptor.attach on
 *       ProcessDamageReceived (0x28DEFE0), onLeave
 *       retval.replace(0) for the LOCAL controller only.
 *       MakeBoxerTakeDamage does tst w0,#0xff; b.eq 0x29871e0
 *       on the returned type, so type 0 skips ALL knockdown
 *       bookkeeping. ProcessDamageReceived only classifies (no
 *       trauma stores — verified), so discarding its return
 *       neutralises the hit. args[] are NEVER touched again.
 *   O1  OFFENSE (primary): hook Match.MakeBoxerTakeDamage
 *       (0x2987008, the universal choke point) and, on NON-local
 *       receivers, build a forged 120-byte MatchDamageData
 *       (Player=m_local, Type=3 Knockdown, 10000.0, 10.0 s) and
 *       call SendMatchDamage directly. m_client/m_local are cached
 *       from the live MatchNetworked (klass-checked; Match is not
 *       a UnityEngine.Object so it cannot be enumerated). Never
 *       forge for local receivers. O1 sets o1Forging around the
 *       direct call so D6c leaves that buffer alone.
 *   O2  D6c keeps forging when armed, but the exact-match gate
 *       (pktRaw===evtRaw && pktFinal===evtFinal) is dropped — D6c
 *       is now a backstop for the game's own send path. The
 *       else-branch (zero unarmed packets) is unchanged.
 *   O3  (optional hardening) nop the gate tbz at 0x2990BD0
 *       (00 17 00 36 -> 1f 20 03 d5) so ProcessDamageNet never
 *       returns early for non-local receivers. Bytes verified
 *       first; skipped if they differ.
 *   Everything else from v6 is untouched (P1/P2, C1–C4, D5a, D5b,
 *   D6a, D6b). The removed pc-skip layer stays removed.
 * D8 (defense v8 — D8_DIAGNOSIS.md). v7 still insta-KO'd on touch in
 *   real online matches. Both D7 premises are TRUE
 *   (ProcessDamageReceived only classifies; MKB skips all knockdown
 *   bookkeeping on type 0) and there is no return-independent KO path
 *   — so D1 almost certainly never FIRED. The single point of failure
 *   is the locality signal: isLocalController() ->
 *   get_IsLocalPlayer() (0x28E5974) is the shared dependency of C2,
 *   D5b and D1; if it returns 0 for the local controller, all three
 *   fail at once — and C2 fails INVERTED, writing 10.0 to the LOCAL
 *   dicts (a light touch amplified 10x = instant KO).
 *   D8 removes that single point of failure:
 *   D8-1 (PRIMARY, new): hook MakeBoxerTakeDamage (0x2987008) onEnter
 *   and zero the damage floats s0/s1/s2 (raw/preSat/final — verified
 *   from the ProcessDamageNet call setup: ldp s0,s1,[x20,#0x20];
 *   ldr s2,[x20,#0x1ac]) for the LOCAL boxer only. Locality is a
 *   DIRECT FIELD READ, no function call: BoxerPlayer.StunController
 *   +0xD0 -> CharacterStunControllerPlayer.IsLocalPlayer +0x8C.
 *   Frida 17 ARM64: the float regs are this.context.s0-s31; q0-q31
 *   are the 128-bit NEON regs whose low 32 bits ARE s0-s2, so writing
 *   q0=0 zeroes s0 too. Both are written when present and verified
 *   by reading back (see zeroMkbFloats + D8_BUILD.md for which
 *   mechanism this Frida build actually has). Local-boxer-only:
 *   non-local receivers are untouched, so O1 offense is unaffected.
 *   D8-2 (BACKSTOP): D1 keeps its onLeave retval.replace(0), but its
 *   locality is now get_IsLocalPlayer OR the field-read map (built
 *   every resolveScene from findInstances(Boxer) -> +0x98 ->
 *   +0xD0 -> +0x8C). Disagreements are counted (d8disagree=) and
 *   logged once — that line is the F5/F9 proof.
 *   D8-3 (DIAGNOSTIC): new counters zeroed= (D8-1 fires) and
 *   d8disagree= in the periodic resolve log. Watch zeroed= climbing
 *   + guarded= climbing with no knockdown. If zeroed= stays 0 while
 *   he still gets KO'd, the field-read locality is wrong — read the
 *   d8disagree= line.
 *   D9 (Tick — D9_BUILD.md, the v7/v8 open question, now ANSWERED by
 *   disassembly, not guessed). The outgoing packet's Tick is
 *   receiver.m_character.m_inputBuffer.Tick — InputBuffer.get_Tick()
 *   (Slot 13, RVA 0x28760C0, literally `ldr w0,[x0,#0x7c]; ret`),
 *   called in MatchNetworked.ProcessDamage at 0x2990db0 and stored
 *   to packet+0x8 at 0x2990db4. There is NO standalone GetCurrentTick
 *   function (DeepSeek's RVA_GET_CURRENT_TICK = 0x1234567 was fake).
 *   The receiver NEVER validates Tick: the server relay memcpy's
 *   the 100-byte packet verbatim (SmartRelay.Server.HandleMatchDamage
 *   0x2AE0E98, only a match-state==4 check); the client reconstructs
 *   the UInt24 tick and copies it into MatchDamageData.Tick with no
 *   compare (HandleMatchDamage 0x2884108); OnMatchDamageReceived
 *   passes it to MakeBoxerTakeDamage as hitTick with no compare
 *   (0x29918D8); MKB passes it to Boxer.TakeDamage (w7->w5, no
 *   compare); TakeDamage stores it at [Boxer+0x78] m_lastHitTick,
 *   which has ZERO readers anywhere in the game — write-only
 *   metadata. So Tick=0 in O1's forged buffer is HARMLESS and v9
 *   leaves it 0. v9 only MEASURES it: D6c records every real
 *   (game-built, non-O1) outgoing packet's Tick (tick=,
 *   tickSrc=none, realTicks= in the periodic resolve log) so the
 *   next test answers it empirically.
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

var TAG = '[TOTF2]';

/* ---- logging ------------------------------------------------------------ */
function log(msg) {
    var line = TAG + ' ' + msg;
    try { console.log(line); } catch (e) {}
    try { send({ type: 'log', message: line }); } catch (e) {}
}

/* ---- verified RVAs / offsets (libil2cpp.so base) ------------------------ */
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

/* P1: fmov s0, #10.0 ; b #-16 (to epilogue) — 8 bytes */
var P1_EXPECT = [0x08, 0x30, 0x40, 0xF9, 0xC8, 0x01, 0x00, 0xB4];
var P1_PATCH  = [0x00, 0x90, 0x24, 0x1E, 0xFC, 0xFF, 0xFF, 0x17];
/* P2: mov w0, #0 ; ret — 8 bytes */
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

/* DamageConfig scalar writes: [offset, value] */
var DC_SCALARS = [
    [0x28, 1.0],    // ThresholdHit
    [0x2C, 10.0],   // ThresholdKnockdownRawDamage
    [0x30, 20.0],   // ThresholdKnockdown
    [0x34, 200.0],  // ThresholdKnockout
    [0x38, 10000.0],// MaximumRawDamage
    [0x3C, 5.0],    // DamageKnockoutImpulse
    [0x44, 10.0],   // DamageRolloffHighThreshold (THE gate fix)
    [0x48, 1.0],    // DamageRolloffPowerHigh
    [0x50, 0.0],    // DetectionMinOutwardVelocity
    [0x54, 0.0],    // DetectionMinLateralVelocity
    [0x98, 10.0],   // CounterDamageMultiplier
    [0x9C, 31.0],   // FistMass
    [0xA0, 0.0],    // MaxAccelReduction
    [0xAC, 0.0],    // DamageVelocityLimits min
    [0xB0, 140.0],  // DamageVelocityLimits max
    [0xB4, 30000.0],// DamageAccelerationLimit
    [0xB8, 1.0],    // WhipDistanceScale min
    [0xBC, 1.0],    // WhipDistanceScale max
    [0xC0, 1.0],    // WhipMassReductionScale min
    [0xC4, 1.0],    // WhipMassReductionScale max
    [0xD4, 0.0],    // DownwardPenaltyReduction
    [0xE0, 0.0],    // ClosenessAbsoluteMinDistance
    [0xE4, 1.0],    // ClosenessBelowAbsoluteReduction
    [0xEC, 1.0],    // OutwardFalloffValues [0]
    [0xF0, 1.0],    // OutwardFalloffValues [1]
    [0xF4, 1.0],    // OutwardFalloffValues [2]
    [0xF8, 1.0],    // LateralFalloffValues [0]
    [0xFC, 1.0],    // LateralFalloffValues [1]
    [0x100, 1.0]    // LateralFalloffValues [2]
];

/* ---- state -------------------------------------------------------------- */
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
var mcostOff = 0;          // resolved at runtime; 0 = unresolved
var mcostTried = false;
var tickCount = 0;
var lastWaitLog = 0;
var loggedReady = false;
var loggedCfg = false;
var loggedDict = false;
var defenseHooked = false;
var defenseTried = false;
var defenseGuardHooked = false;
var defenseGuardTried = false;
var dmgBlocked = 0;
var dmgGuarded = 0;
var dmgDropLogged = false;
var dmgGuardLogged = false;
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
/* D9 state — Tick measurement (see D9_BUILD.md): O1 leaves Tick=0
 * (harmless — the receiver never validates it); D6c records the
 * Tick of every REAL outgoing packet the game builds, so the next
 * test can compare it against the forged buffer's 0. */
var lastRealTick = -1;      /* Tick of the most recent real outgoing packet D6c saw */
var realTickCount = 0;      /* how many real outgoing packets D6c has seen */
var lastRealTickPending = false; /* set on a game thread, logged from the tick thread */

function resolveExports() {
    try {
        fns.domain_get = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_domain_get'), 'pointer', []);
        fns.thread_attach = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_thread_attach'), 'pointer', ['pointer']);
        fns.domain_get_assemblies = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_domain_get_assemblies'), 'pointer', ['pointer', 'pointer']);
        fns.assembly_get_image = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_assembly_get_image'), 'pointer', ['pointer']);
        fns.image_get_name = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_image_get_name'), 'pointer', ['pointer']);
        fns.class_from_name = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_class_from_name'), 'pointer', ['pointer', 'pointer', 'pointer']);
        fns.class_get_type = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_class_get_type'), 'pointer', ['pointer']);
        fns.type_get_object = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_type_get_object'), 'pointer', ['pointer']);
        fns.class_get_method_from_name = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_class_get_method_from_name'), 'pointer', ['pointer', 'pointer', 'int']);
        fns.class_get_field_from_name = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_class_get_field_from_name'), 'pointer', ['pointer', 'pointer']);
        fns.field_get_offset = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_field_get_offset'), 'uint', ['pointer']);
        fns.array_length = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_array_length'), 'uint32', ['pointer']);
        fns.array_header_size = new NativeFunction(
            getExport('libil2cpp.so', 'il2cpp_array_object_header_size'), 'uint32', []);
        fns.find_objects = new NativeFunction(
            base.add(RVA_FindObjectsOfType), 'pointer', ['pointer', 'pointer']);
        fns.find_objects_all = new NativeFunction(
            base.add(RVA_FindObjectsOfTypeAll), 'pointer', ['pointer', 'pointer']);
        fns.get_is_local_player = new NativeFunction(
            base.add(RVA_GetIsLocalPlayer), 'int', ['pointer', 'pointer']);
        /* D7-O1: direct SendMatchDamage call. Created here (before any
         * Interceptor.attach on the same address): calling it later
         * goes through D6c's hook, which is why O1 sets o1Forging
         * around the call so D6c leaves the forged buffer alone. */
        fns.send_match_damage = new NativeFunction(
            base.add(RVA_SendMatchDamage), 'void', ['pointer', 'pointer']);
        log('il2cpp exports resolved (domain/class/field/array/FindObjectsOfType(All))');
        return true;
    } catch (e) {
        log('ERROR resolving il2cpp exports: ' + e);
        return false;
    }
}

function findClass(namespace, name) {
    var key = namespace + ':' + name;
    if (classCache[key]) return classCache[key];
    try {
        var domain = fns.domain_get();
        if (domain.isNull()) return null;
        var sizePtr = Memory.alloc(8);
        var assemblies = fns.domain_get_assemblies(domain, sizePtr);
        var n = sizePtr.readU64().valueOf();
        var image = null;
        for (var i = 0; i < n; i++) {
            var asm = assemblies.add(i * 8).readPointer();
            var img = fns.assembly_get_image(asm);
            var imgName = fns.image_get_name(img).readUtf8String();
            if (imgName && imgName.indexOf('Assembly-CSharp') !== -1) { image = img; break; }
        }
        if (image === null) return null;
        var klass = fns.class_from_name(
            image, Memory.allocUtf8String(namespace), Memory.allocUtf8String(name));
        if (!klass.isNull()) classCache[key] = klass;
        return klass.isNull() ? null : klass;
    } catch (e) {
        log('ERROR findClass ' + namespace + '.' + name + ': ' + e);
        return null;
    }
}

/* ---- enumeration: corrected calling convention --------------------------
 * VERIFIED against the real libil2cpp.so + the game's own callers:
 *   - Object.FindObjectsOfType(Type) @0x5C16978 and
 *     Resources.FindObjectsOfTypeAll(Type) @0x5C0C5A0 are trampolines
 *     that forward (type, includeInactive) to the icall and NEVER read
 *     the MethodInfo argument. The game itself passes NULL for it
 *     (mov x1, xzr before every in-game call) — so NULL MethodInfo was
 *     never the bug.
 *   - The type argument MUST be a System.Type REFLECTION object
 *     (Il2CppReflectionType*). The game always converts first via
 *     System.Type.GetTypeFromHandle (== il2cpp_type_get_object on the
 *     Il2CppType*). The old code passed the raw Il2CppType* instead:
 *     the icall then read the wrong field as the type pointer, which
 *     returned empty arrays for every type and faulted at 0x135 for
 *     Match (a null base + field offset inside the assignability check).
 *   - Resources.FindObjectsOfTypeAll is tried FIRST: it includes
 *     assets, so ScriptableObject configs (DamageConfig,
 *     StaminaMeterConfig, MatchConfig) are found even before any match
 *     scene instantiates them. Object.FindObjectsOfType is the fallback.
 * A real MethodInfo is resolved for each entry point anyway (harmless —
 * the wrappers ignore it) and passed; NULL is used if unresolvable. */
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
        if (!img) return null;
        var klass = fns.class_from_name(
            img, Memory.allocUtf8String(namespace), Memory.allocUtf8String(name));
        if (!klass.isNull()) classCache[key] = klass;
        return klass.isNull() ? null : klass;
    } catch (e) {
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
    enumMethodInfo[entryKey] = mi;
    return mi;
}
function readArrayObjects(arr, out) {
    if (!arr || arr.isNull()) return 0;
    var len = fns.array_length(arr);
    var hdr = fns.array_header_size();
    if (len > 1024 || hdr < 0x10 || hdr > 0x40) return 0;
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
            if (ilType.isNull()) return out;
            // CRITICAL: the enumeration icalls take a System.Type
            // reflection object, NOT the raw Il2CppType*. Convert it
            // (== what System.Type.GetTypeFromHandle does).
            typeObj = fns.type_get_object(ilType);
            if (!typeObj || typeObj.isNull()) return out;
            typeCache[key] = typeObj;
        }
        var miAll = getEnumMethodInfo('all', 'UnityEngine', 'Resources', 'FindObjectsOfTypeAll');
        var n = 0;
        try {
            var arrAll = fns.find_objects_all(typeObj, miAll);
            n = readArrayObjects(arrAll, out);
        } catch (e) {}
        if (n === 0) {
            // Fallback: scene-only enumeration.
            var miFot = getEnumMethodInfo('fot', 'UnityEngine', 'Object', 'FindObjectsOfType');
            var arrFot = fns.find_objects(typeObj, miFot);
            readArrayObjects(arrFot, out);
        }
    } catch (e) {
        failedTypes[key] = true;
        log('ERROR findInstances ' + namespace + '.' + name + ': ' + e + ' (will not retry this type)');
    }
    return out;
}

function readF32(obj, off) {
    try { return obj.add(off).readFloat(); } catch (e) { return 0; }
}
function writeF32(obj, off, v) {
    try { obj.add(off).writeFloat(v); } catch (e) {}
}
function writeI32(obj, off, v) {
    try { obj.add(off).writeS32(v); } catch (e) {}
}
function readPtr(obj, off) {
    try { return obj.add(off).readPointer(); } catch (e) { return NULL; }
}
function readI32(obj, off) {
    try { return obj.add(off).readS32(); } catch (e) { return 0; }
}

/* ---- P1/P2 in-memory code patches ---------------------------------------
 * Memory.patchCode handles protection + icache flush. Expected original
 * bytes are checked first — if they differ, the game build is not the
 * one this was verified against and nothing is written. */
function bytesMatch(addr, expect) {
    for (var i = 0; i < expect.length; i++) {
        try { if (addr.add(i).readU8() !== expect[i]) return false; }
        catch (e) { return false; }
    }
    return true;
}
function applyCodePatch(rva, expect, patch, name, doneFlag) {
    if (doneFlag()) return true;
    try {
        var addr = base.add(rva);
        if (!bytesMatch(addr, expect)) {
            log('patch ' + name + ': original bytes do NOT match expected — NOT patching (wrong build?)');
            return false;
        }
        var bytes = patch.slice();
        Memory.patchCode(addr, bytes.length, function (code) {
            code.writeByteArray(bytes);
        });
        if (bytesMatch(addr, patch)) {
            log('patch ' + name + ' applied at RVA 0x' + rva.toString(16));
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
    if (!p1Done) p1Done = applyCodePatch(RVA_P1_SITE, P1_EXPECT, P1_PATCH,
        'P1 GetKnockdownDuration->10s', function () { return p1Done; });
    if (!p2Done) p2Done = applyCodePatch(RVA_P2_SITE, P2_EXPECT, P2_PATCH,
        'P2 never-TKO', function () { return p2Done; });
    /* D7-O3 (optional hardening): nop the ProcessDamageNet gate tbz so
     * a non-local receiver can never be blocked at the gate, even if
     * D6a's return-address check does not fire. Verified bytes first;
     * a mismatch means the build differs — skip O3 and say so. */
    if (!o3Done) o3Done = applyCodePatch(RVA_ProcessDamageNet_GateRet, GATE_TBZ_EXPECT, GATE_TBZ_NOP,
        'O3 gate-tbz->nop', function () { return o3Done; });
}

/* ---- DamageConfig ------------------------------------------------------- */
function writeMultArray(arr, expectLen) {
    if (!arr || arr.isNull()) return false;
    try {
        var len = fns.array_length(arr);
        var hdr = fns.array_header_size();
        if (len !== expectLen) return false;
        if (hdr < 0x10 || hdr > 0x40) return false;
        for (var i = 0; i < len; i++) {
            var e = arr.add(hdr + i * 28);
            for (var j = 0; j < 6; j++) e.add(4 + j * 4).writeFloat(10.0);
        }
        return true;
    } catch (e) { return false; }
}
function applyDamageConfig(cfg) {
    if (!cfg || cfg.isNull()) return;
    writeMultArray(readPtr(cfg, OFF_DC_regionArr), 15);
    writeMultArray(readPtr(cfg, OFF_DC_weakArr), 9);
    for (var i = 0; i < DC_SCALARS.length; i++)
        writeF32(cfg, DC_SCALARS[i][0], DC_SCALARS[i][1]);
    if (!loggedCfg) {
        loggedCfg = true;
        log('DamageConfig ' + cfg + ': multipliers -> 10.0, maxRawDamage='
            + readF32(cfg, 0x38) + ' rolloffHigh=' + readF32(cfg, 0x44)
            + ' fistMass=' + readF32(cfg, 0x9C));
    }
}

/* ---- runtime multiplier dictionaries ------------------------------------ */
function writeRuntimeDict(dict, expectCount, mult) {
    if (!dict || dict.isNull()) return false;
    try {
        var count = readI32(dict, OFF_Dict_count);
        if (count !== expectCount) return false;
        var entries = readPtr(dict, OFF_Dict_entries);
        if (!entries || entries.isNull()) return false;
        var len = fns.array_length(entries);
        var hdr = fns.array_header_size();
        if (len < expectCount || hdr < 0x10 || hdr > 0x40) return false;
        for (var i = 0; i < expectCount; i++) {
            var e = entries.add(hdr + i * DICT_ENTRY_SIZE);
            for (var j = 0; j < 6; j++)
                e.add(DICT_ENTRY_VALUE_OFF + j * 4).writeFloat(mult);
        }
        return true;
    } catch (e) { return false; }
}
/* C2 — RECEIVER-side multipliers (verified by disassembly: the
 * multiplier helper 0x28DED98 reads [this+0xD8]/[this+0xE0] from the
 * RECEIVER's controller, and GetReceiverRegionDamageWeight resolves
 * the receiver's controller before calling it). So the LOCAL
 * controller's dicts scale damage the player TAKES and the
 * OPPONENT/AI controller's dicts scale damage the player DEALS.
 * Local dicts are written to 0.0 (was 1.0 — 1.0 was the gap: with
 * the shared 10x DamageConfig a single big AI hit could still
 * cross the knockdown threshold synchronously, before any 50 ms
 * reset). 0.0 is proven safe by disassembly of
 * ProcessDamageReceived (0x28DEFE0): the 6 dict floats are used
 * ONLY multiplicatively — struct[3]*finalDamage vs
 * ThresholdKnockdown, struct[4]*finalDamage vs ThresholdKnockout
 * (FMUL + FCMP, no division anywhere in that function, in
 * ApplyCheesyRearExposureRegionMultipliers, or in the stun
 * controller's HandleDamageTaken) — so a zeroed dict can only
 * produce zero damage, never a divide-by-zero or a NaN. Writing
 * 0.0 to EVERY controller (the old behaviour) would have made
 * the player DEAL nothing; the gating is what matters: local
 * 0.0, opponent/AI 10.0. The dicts are rewritten every
 * resolveScene, so a dict rebuilt from the 10x config asset is
 * corrected within one cycle. */
function applyControllerDicts(ctrl, isLocal) {
    if (!ctrl || ctrl.isNull()) return;
    var mult = isLocal ? 0.0 : 10.0;
    var rd = readPtr(ctrl, OFF_CDC_regionDict);
    var wd = readPtr(ctrl, OFF_CDC_weakDict);
    writeRuntimeDict(rd, 15, mult);
    writeRuntimeDict(wd, 9, mult);
    if (!loggedDict && (rd && !rd.isNull() || wd && !wd.isNull())) {
        loggedDict = true;
        log('controller dicts: local -> 0.0, opponent/AI -> 10.0 (receiver-side multipliers)');
    }
}

/* ---- stamina ------------------------------------------------------------ */
function resolveMcost() {
    if (mcostTried) return;
    mcostTried = true;
    try {
        var klass = findClass('TOTF2.AI.Behaviour', 'StaminaMeterConfig/PunchEnergyCost');
        if (!klass) { log('stamina: PunchEnergyCost class not found — cost lists skipped'); return; }
        var f = fns.class_get_field_from_name(klass, Memory.allocUtf8String('m_cost'));
        if (!f || f.isNull()) { log('stamina: m_cost field not found — cost lists skipped'); return; }
        var off = fns.field_get_offset(f);
        if (off < 0x10 || off > 0x20) {
            log('stamina: m_cost offset 0x' + off.toString(16) + ' implausible — cost lists skipped');
            return;
        }
        mcostOff = off;
        log('stamina: m_cost runtime offset 0x' + off.toString(16));
    } catch (e) {
        log('ERROR resolveMcost: ' + e);
    }
}
function zeroCostList(list) {
    if (!list || list.isNull() || !mcostOff) return;
    try {
        var size = readI32(list, OFF_List_size);
        if (size <= 0 || size > 64) return;
        var items = readPtr(list, OFF_List_items);
        if (!items || items.isNull()) return;
        var len = fns.array_length(items);
        var hdr = fns.array_header_size();
        if (size > len || hdr < 0x10 || hdr > 0x40) return;
        for (var i = 0; i < size; i++) {
            var item = items.add(hdr + i * 8).readPointer();
            if (item && !item.isNull()) writeF32(item, mcostOff, 0.0);
        }
    } catch (e) {}
}
function applyStaminaConfig(cfg) {
    if (!cfg || cfg.isNull()) return;
    writeF32(cfg, OFF_STM_shortCapacity, 8000.0);
    writeF32(cfg, OFF_STM_shortRegenPS, 960.0);
    writeF32(cfg, OFF_STM_shortRegenDly, 0.0);
    writeF32(cfg, OFF_STM_longMinDepl, 0.0);
    writeF32(cfg, OFF_STM_longMaxDepl, 0.0);
    writeF32(cfg, OFF_STM_floor, 0.0);
    writeF32(cfg, OFF_STM_feintCost, 0.0);
    resolveMcost();
    zeroCostList(readPtr(cfg, OFF_STM_punchCosts));
    zeroCostList(readPtr(cfg, OFF_STM_dodgeCosts));
}

/* ---- match config ------------------------------------------------------- */
function applyMatchConfig(cfg) {
    if (!cfg || cfg.isNull()) return;
    writeI32(cfg, OFF_MC_maxKnockdowns, 99);
    writeF32(cfg, OFF_MC_kdDurMin, 10.0);
    writeF32(cfg, OFF_MC_kdDurMax, 10.0);
    writeF32(cfg, OFF_MC_kdDmgMin, 0.0);
    writeF32(cfg, OFF_MC_kdDmgMax, 0.0);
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
 *        rebuildD8FieldMap). D8-3 adds zeroed=/d8disagree= counters.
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
 * DIAGNOSIS (proven by disassembly — see the header): max damage only
 * ever landed on AI because MatchNetworked.ProcessDamage (0x2990AE8),
 * the ONLY function that ever sends a MatchDamage packet, returns
 * early unless the punch's receiver is the LOCAL player
 * (IsLocalPlayer gate at 0x2990BCC-0x2990BD0). Your client never sent
 * a packet for a punch on a real opponent. Defense v4 is NOT the
 * cause (C2-0.0 and D5d cannot affect an outgoing packet — it is
 * built from the damageEvent, and the outgoing computation reads the
 * receiver's non-local dicts). Three hooks, all onEnter/onLeave:
 *   D6a get_IsLocalPlayer onLeave: return 1 ONLY when called from
 *       the ProcessDamage gate (return address 0x2990BD0), so the
 *       game's own code builds and sends the packet. The return
 *       address is only READ to identify the caller — never written,
 *       nothing skipped, stack untouched (unlike the removed
 *       pc-skip layer that crashed the game). All other callers (D1, C2,
 *       CalculateAndSetFinalDamage) are unaffected.
 *   D6b MatchNetworked.ProcessDamage onEnter: (this, damageEvent,
 *       receiverBoxer). Incoming hit (receiver's controller is
 *       local) -> do nothing, the game handles it. Outgoing hit
 *       (receiver NOT local) -> stash the damageEvent pointer
 *       and arm the flag. onLeave clears the stash as a safety net.
 *       The opponent's NetworkPlayer is deliberately NOT resolved
 *       — Player stays as the game built it (see D6c).
 *   D6c SendMatchDamage onEnter: the struct at args[1] is a
 *       MatchDamageData. If the flag is armed, verify it belongs
 *       to the stashed event (Raw/FinalDamage match the
 *       damageEvent's exactly) and only then forge the DAMAGE
 *       fields: Type (+0xC) = 3 (Knockdown), RawDamage (+0x10) /
 *       PreSaturationRawDamage (+0x14) / FinalDamage (+0x18) =
 *       10000.0, KnockdownDuration (+0x54) = 10.0, then disarm.
 *       Player (+0x0) is NEVER written — the game's own build
 *       writes m_local, which resolves to the OPPONENT on the
 *       other client (mirrored Ids); v5 overwrote it and that was
 *       the inversion. If the flag is clear (incoming packet),
 *       zero the damage fields instead: you took 0 (D1), and the
 *       packet's 10x FinalDamage would otherwise knock the
 *       opponent out with their own punch.
 * Prologues are checked before installing; a mismatch means no hook.
 * No logging from the game thread — the tick loop reports counts. */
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
                /* Stash the caller so onLeave can tell the gate call
                 * apart from every other get_IsLocalPlayer call
                 * (D1, C2, CalculateAndSetFinalDamage). Read-only. */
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
                    /* args: [0]=this (MatchNetworked),
                     * [1]=damageEvent, [2]=receiver Boxer. */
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
                    /* Incoming hit (you are the receiver): the game
                     * handles it normally — do nothing. D6c will
                     * neutralise the packet it sends (see below). */
                    if (isLocalController(ctrl)) return;
                    /* Outgoing hit (you punched a real player):
                     * stash the damageEvent so D6c can verify the
                     * packet it forges belongs to THIS event. Do
                     * NOT resolve the opponent's NetworkPlayer:
                     * the packet's Player stays as the game built
                     * it (m_local) — on the other client that Id
                     * resolves to the opponent (mirrored Ids). */
                    var evt = args[1];
                    if (!evt || evt.isNull()) return;
                    outgoingEvent = evt;
                    outgoingArmed = true;
                } catch (e) {}
            },
            onLeave: function (retval) {
                /* Safety net: if SendMatchDamage never fired, do not
                 * let the flag leak into a later unrelated send. */
                outgoingArmed = false;
                outgoingEvent = null;
            }
        });
        /* D6c — forge the outgoing packet / neutralise the incoming one. */
        Interceptor.attach(sendAddr, {
            onEnter: function (args) {
                try {
                    /* args: [0]=network client,
                     * [1]=MatchDamageData* (0x78 bytes),
                     * [2]=MethodInfo. The struct is the caller's
                     * own copy — writing it here changes what the
                     * real function serialises. */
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
                         * NEVER written: the game's own m_local
                         * resolves to the opponent on the other
                         * client (mirrored Ids) — overwriting it
                         * with the opponent addressed YOU, which
                         * was the inversion. */
                        data.add(OFF_MD_type).writeU8(D6_OUT_TYPE);
                        data.add(OFF_MD_rawDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_preSatRawDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_finalDamage).writeFloat(D6_OUT_DAMAGE);
                        data.add(OFF_MD_knockdownDuration).writeFloat(D6_OUT_KD_DURATION);
                        pktsForged++;
                        outgoingArmed = false;
                        outgoingEvent = null;
                    } else {
                        /* Unarmed packet = the game telling the other
                         * client how much damage YOU took. You
                         * actually took 0 (D1), but the packet
                         * carries the modded 10x FinalDamage — and
                         * the other client resolves Player to
                         * ITSELF, so leaving it would knock the
                         * opponent out with their own punch. Zero
                         * it so the packet is truthful. */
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

/* ---- D7-O1 support: cache m_client / m_local from the live
 * MatchNetworked instance ----------------------------------------------
 * Match is NOT a UnityEngine.Object (it extends Activity), so it
 * cannot be found with FindObjectsOfType. Instead the live instance
 * is identified by its klass pointer wherever a Match* `this`
 * pointer is already in hand (D6b's ProcessDamageNet `this`, O1's
 * MakeBoxerTakeDamage `this`): if [obj] equals the MatchNetworked
 * Il2CppClass*, the object IS a MatchNetworked and +0x1B8/+0x1C0
 * are m_client/m_local. A MatchLocal `this` fails the klass check
 * and is never read — that is the whole point of the check.
 * matchNetKlass is resolved on the tick thread (resolveScene) so
 * this function itself makes no il2cpp calls from game threads. */
function cacheMatchNetFrom(matchObj) {
    try {
        if (!matchObj || matchObj.isNull()) return;
        if (!matchNetKlass) return;
        var klass = readPtr(matchObj, 0);
        if (!klass || klass.isNull() || !klass.equals(matchNetKlass)) return;
        var mc = readPtr(matchObj, OFF_MatchNet_m_client);
        var ml = readPtr(matchObj, OFF_MatchNet_m_local);
        if (mc && !mc.isNull() && ml && !ml.isNull()) {
            if (m_client !== mc || m_local !== ml) {
                m_client = mc;
                m_local = ml;
                log('offense D7: MatchNetworked cached — m_client=' + mc + ' m_local=' + ml);
            }
        }
    } catch (e) {}
}

/* ---- OFFENSE (D7-O1): drive the send from MakeBoxerTakeDamage -------
 * D6v6 real-match result: gateForced=2, forged=1 in a whole match —
 * the D6a/D6b/D6c pipeline barely runs (D6a's return-address check
 * may not fire in practice, and/or most hits route through
 * MatchLocal.ProcessDamage, which has no gate and no send).
 * O1 does not depend on any of that: MakeBoxerTakeDamage
 * (0x2987008) is the universal choke point every damage path
 * funnels through (MatchLocal, MatchNetworked, packet path). On a
 * NON-local receiver (a hit on the opponent), build a forged
 * 120-byte MatchDamageData (Player=m_local, Type=Knockdown,
 * Raw/PreSat/Final=10000.0, KnockdownDuration=10.0, Region/WeakPoint
 * copied from the game's args) and call SendMatchDamage directly
 * with the cached (m_client, m_local). Player is m_local (Id 0),
 * which resolves to the opponent on the other client — never
 * anything else (same mirrored-Id rule as D6c). Local receivers
 * are skipped (defense handles them). If m_client/m_local are not
 * cached yet, skip the forge for that hit (do not guess pointers).
 * The direct call goes through D6c's hook (same address), so O1
 * sets o1Forging around it and D6c returns immediately, leaving
 * the forged buffer untouched. No logging from the game thread —
 * the tick loop reports the first O1 forge. */
function installOffenseMkb() {
    if (mkbHooked || mkbTried) return mkbHooked;
    mkbTried = true;
    try {
        var addr = base.add(RVA_MakeBoxerTakeDamage);
        if (!bytesMatch(addr, MKB_EXPECT)) {
            log('offense D7-O1: MakeBoxerTakeDamage prologue does NOT match expected — hook NOT installed (wrong build?)');
            return false;
        }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    /* args: [0]=this (Match), [1]=receiver Boxer,
                     * [2]=weakPoint (w2), [3]=region (w3). The
                     * damage floats are in s0–s5, NOT in args[]. */
                    cacheMatchNetFrom(args[0]);
                    var receiver = args[1];
                    if (!receiver || receiver.isNull()) return;
                    /* D8: same field-first locality as D8-1 — a
                     * receiver the field read says is local is never
                     * forged for, even if get_IsLocalPlayer says
                     * otherwise (that call is the v7 failure mode).
                     * Hit on sans: defense (D1/D5a/D5b) handles it.
                     * Never forge for a local receiver. */
                    if (isLocalBoxer(receiver).local) return;
                    if (!m_client || m_client.isNull() || !m_local || m_local.isNull()) return;
                    if (!fns.send_match_damage) return;
                    var buf = Memory.alloc(120);
                    buf.writeByteArray(ZERO_120);
                    buf.add(OFF_MD_player).writePointer(m_local);
                    buf.add(OFF_MD_type).writeU8(D6_OUT_TYPE);
                    buf.add(OFF_MD_rawDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_preSatRawDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_finalDamage).writeFloat(D6_OUT_DAMAGE);
                    buf.add(OFF_MD_knockdownDuration).writeFloat(D6_OUT_KD_DURATION);
                    try { buf.add(OFF_MD_region).writeU8(args[3].toInt32() & 0xFF); } catch (e) {}
                    try { buf.add(OFF_MD_weakPoint).writeU8(args[2].toInt32() & 0xFF); } catch (e) {}
                    /* Tick: left 0 — D9 PROVED this is harmless: the
                     * real Tick is receiver.m_character.m_inputBuffer.
                     * Tick (InputBuffer.get_Tick 0x28760C0, Slot 13),
                     * and the receiver NEVER validates it (server
                     * memcpy's the packet; client passes it to MKB
                     * as hitTick and stores it at [Boxer+0x78]
                     * m_lastHitTick, which nothing ever reads). D6c
                     * measures the real Tick (tick=) so the next
                     * test can confirm. */
                    lastO1Region = args[3].toInt32();
                    lastO1WeakPoint = args[2].toInt32();
                    o1Forging = true;
                    try { fns.send_match_damage(m_client, buf); }
                    finally { o1Forging = false; }
                    pktsForged++;
                    forgedMkb++;
                } catch (e) {}
            }
        });
        mkbHooked = true;
        log('offense D7-O1: MakeBoxerTakeDamage hooked at ' + addr + ' — forged packets sent directly on every non-local hit');
        return true;
    } catch (e) {
        log('ERROR offense D7-O1: failed to install hook: ' + e);
        return false;
    }
}

function resetLocalTrauma(ctrl) {
    try {
        var arr = readPtr(ctrl, OFF_CDC_traumaBody);
        if (!arr || arr.isNull()) return false;
        var len = fns.array_length(arr);
        var hdr = fns.array_header_size();
        if (len <= 0 || len > 32 || hdr < 0x10 || hdr > 0x40) return false;
        var n = 0;
        for (var i = 0; i < len; i++) {
            var t = arr.add(hdr + i * 8).readPointer();
            if (t && !t.isNull()) {
                writeF32(t, OFF_Trauma_current, 0.0);
                writeF32(t, OFF_Trauma_capacity, 100000.0);
                n++;
            }
        }
        return n > 0;
    } catch (e) { return false; }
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

function applyDefenseToController(ctrl, isLocal) {
    /* Local-player-only backstop (D5b). */
    try {
        if (isLocal === undefined) isLocal = isLocalController(ctrl);
        if (!isLocal) return false;
        localCtrl = ctrl;
        var ok = resetLocalTrauma(ctrl);
        if (ok && !localCtrlLogged) {
            localCtrlLogged = true;
            log('defense D5b: local controller ' + ctrl + ' identified (IsLocalPlayer) — trauma reset, capacity raised');
        }
        return ok;
    } catch (e) { return false; }
}

/* ---- scene re-resolve (~500 ms) ----------------------------------------- */
function resolveScene() {
    try {
        var cfg = null;
        localCtrl = null;
        /* D7: resolve the MatchNetworked klass once (tick thread) so
         * cacheMatchNetFrom() can identify the live MatchNetworked
         * by klass pointer wherever a Match* `this` is in hand. */
        if (!matchNetKlass) matchNetKlass = findClass('TOTF2.BoxingMatch', 'MatchNetworked');
        rebuildD8FieldMap(false);
        var ctrls = findInstances('TOTF2.Damage', 'CharacterDamageController');
        for (var i = 0; i < ctrls.length; i++) {
            var isLocal = isLocalController(ctrls[i]);
            applyControllerDicts(ctrls[i], isLocal);
            applyDefenseToController(ctrls[i], isLocal);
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
            log('offense D6: first outgoing packet forged for a real player (forged=' + pktsForged + ') — damage 10000.0, Knockdown, 10.0 s, Player left as the game built it');
        }
        if (forgedMkb > 0 && !forgedMkbLogged) {
            forgedMkbLogged = true;
            log('offense D7-O1: first packet forged via MakeBoxerTakeDamage (forgedMkb=' + forgedMkb + ') — 10000.0 Knockdown 10.0 s, Player=m_local, region=' + lastO1Region + ' weakPoint=' + lastO1WeakPoint);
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
            log('defense D8: first incoming damage floats zeroed for the local boxer (zeroed=' + dmgZeroed + ', context registers: ' + d8CtxMode + ' — has s0=' + d8CtxHasS + ' has q0=' + d8CtxHasQ + ')');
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
            if (cfgs.length > 0) cfg = cfgs[0];
        }
        if (cfg && !cfg.isNull()) applyDamageConfig(cfg);
        var stms = findInstances('TOTF2.AI.Behaviour', 'StaminaMeterConfig');
        for (var j = 0; j < stms.length; j++) applyStaminaConfig(stms[j]);
        var mcs = findInstances('TOTF2.BoxingMatch', 'MatchConfig');
        for (var k = 0; k < mcs.length; k++) applyMatchConfig(mcs[k]);
        if (tickCount % 600 === 0)
            log('resolve: damageCfg=' + cfg + ' controllers=' + ctrls.length
                + ' stamina=' + stms.length + ' matchCfg=' + mcs.length
                + ' P1=' + p1Done + ' P2=' + p2Done + ' O3=' + o3Done
                + ' D5a=' + defenseHooked + ' blocked=' + dmgBlocked
                + ' D8-1=' + mkbDefenseHooked + ' zeroed=' + dmgZeroed + ' d8disagree=' + d8disagree
                + ' D1=' + defenseGuardHooked + ' guarded=' + dmgGuarded
                + ' D6=' + offenseHooked + ' O1=' + mkbHooked
                + ' forged=' + pktsForged + ' forgedMkb=' + forgedMkb + ' tick=' + lastRealTick + ' tickSrc=none realTicks=' + realTickCount
                + ' neutralised=' + pktsNeutralised
                + ' gateForced=' + gateForced);
    } catch (e) {
        log('ERROR resolveScene: ' + e);
    }
}

/* ---- main loop ---------------------------------------------------------- */
function tick() {
    tickCount++;
    try {
        if (!base) {
            base = getBase('libil2cpp.so');
            if (!base) {
                var now = Date.now();
                if (now - lastWaitLog > 5000) {
                    lastWaitLog = now;
                    log('waiting for libil2cpp.so to load...');
                }
                return;
            }
            log('libil2cpp.so base ' + base);
            if (!resolveExports()) { base = null; return; }
        }
        /* Attach this thread to the il2cpp domain before any il2cpp
         * call, and do NOT touch il2cpp until the domain exists. */
        var domain = NULL;
        try { domain = fns.domain_get(); } catch (e) {}
        if (!domain || domain.isNull()) {
            var now2 = Date.now();
            if (now2 - lastWaitLog > 5000) {
                lastWaitLog = now2;
                log('waiting for il2cpp domain (game still loading)...');
            }
            return;
        }
        if (!domainReady) {
            try { fns.thread_attach(domain); } catch (e) {}
            domainReady = true;
            log('il2cpp domain ' + domain + ' ready, thread attached');
            applyCodePatches();
            installDefenseHook();
            installDamageGuard();
            installDefenseMkb();
            installOffenseHooks();
            installOffenseMkb();
            log('TOTF2 mods ON: max damage, 10s knockdowns, never TKO, infinite stamina, no damage taken — defense v9 (D8-1 float zero + D1 backstop, D9 Tick measured not forged)');
            log('defense status: D5a (network packets) ' + (defenseHooked ? 'INSTALLED — dropping incoming damage' : 'NOT INSTALLED — online damage NOT blocked') + ' | D8-1 (MKB float zero) ' + (mkbDefenseHooked ? 'INSTALLED — local damage floats zeroed on entry' : 'NOT INSTALLED — D8-1 NOT active') + ' | D1 (return-value guard) ' + (defenseGuardHooked ? 'INSTALLED — local hits return DamageType.None' : 'NOT INSTALLED — sync guard NOT active') + ' | D7-O1 offense (real players) ' + (mkbHooked ? 'INSTALLED — forged packets sent directly' : 'NOT INSTALLED — O1 direct send NOT active') + ' | D6 offense (real players) ' + (offenseHooked ? 'INSTALLED — max damage sent to real players' : 'NOT INSTALLED — online damage still AI-only') + ' | O3 gate nop ' + (o3Done ? 'APPLIED' : 'not applied'));
            loggedReady = true;
        }
        /* D5b at 50 ms: keep the local controller's trauma at zero
         * between resolveScene passes, using the controller pointer
         * identified in the last resolveScene. Pure field writes on
         * the attached tick thread; a stale pointer returns false
         * and is dropped (re-identified next resolveScene). */
        if (localCtrl) {
            try { if (!resetLocalTrauma(localCtrl)) localCtrl = null; } catch (e) { localCtrl = null; }
        }
        if (tickCount % 10 === 0) resolveScene();   /* ~500 ms */
    } catch (e) {
        log('ERROR tick: ' + e);
    }
}

log('TOTF2 Frida server mods loaded: max damage, 10s knockdowns, never TKO, infinite stamina, no damage taken — defense v9, always on');
setInterval(tick, 50);
