# Research

## Table of contents

- [1. Exploit chain geometry, native calls, and page APIs](#1-exploit-chain-geometry-native-calls-and-page-apis)
  - [1.1 Build geometry, TZone draw, and ports](#11-build-geometry-tzone-draw-and-ports)
  - [1.2 Native-call chain and register control](#12-native-call-chain-and-register-control)
  - [1.3 Retcap gadget and live verification](#13-retcap-gadget-and-live-verification)
  - [1.4 `__jsc_ops` MemoryFill/MemoryCopy](#14-__jsc_ops-memoryfillmemorycopy)
  - [1.5 `sys.mmap` / `sys.memmove` / `sys.munmap` / Halfboard](#15-sysmmap--sysmemmove--sysmunmap--halfboard)
  - [1.6 Native-call glue gates, panel, and on-device UI](#16-native-call-glue-gates-panel-and-on-device-ui)
  - [1.7 UI during exploit](#17-ui-during-exploit)
- [2. ISO quiesce, repair, GC, and crash mitigations](#2-iso-quiesce-repair-gc-and-crash-mitigations)
  - [2.1 Pre-D crash and the ISO lever series](#21-pre-d-crash-and-the-iso-lever-series)
  - [2.2 Reader sampler mitigation](#22-reader-sampler-mitigation)
  - [2.3 Style/Scope, EDEN GC, and crash-register analysis](#23-stylescope-eden-gc-and-crash-register-analysis)
  - [2.4 Hold repair and WebContent death classification](#24-hold-repair-and-webcontent-death-classification)
  - [2.5 GC-quiet campaign and GC veto](#25-gc-quiet-campaign-and-gc-veto)
- [3. Host pwn, recovery, server, and operator tools](#3-host-pwn-recovery-server-and-operator-tools)
  - [3.1 Foreground process, streaming, and phase state](#31-foreground-process-streaming-and-phase-state)
  - [3.2 Recovery, no-automation rolls, and manual-guided mode](#32-recovery-no-automation-rolls-and-manual-guided-mode)
  - [3.3 Reliability supervisor, page state, and crash classes](#33-reliability-supervisor-page-state-and-crash-classes)
  - [3.4 Server, TLS/cert bootstrap, beacon transport, cutover](#34-server-tlscert-bootstrap-beacon-transport-cutover)
  - [3.5 Quickstart, release manifest, terminology, tools](#35-quickstart-release-manifest-terminology-tools)
- [4. Native-call offset tables, provenance, and attack surface](#4-native-call-offset-tables-provenance-and-attack-surface)
  - [4.1 Per-build device offset tables](#41-per-build-device-offset-tables)
  - [4.2 Guest-specific tables and slot derivations](#42-guest-specific-tables-and-slot-derivations)
  - [4.3 Weaponization, PAC, and Mach/XPC surface](#43-weaponization-pac-and-machxpc-surface)
  - [4.4 Additional syscall rows and IPSW pulls](#44-additional-syscall-rows-and-ipsw-pulls)

---

## 1. Exploit chain geometry, native calls, and page APIs

### 1.1 Build geometry, TZone draw, and ports

- **1.1.1 TZone seed analysis** — TZone seed is a pure
  function of `(kern.boottime tv_sec*1e6+tv_usec, processName, &s_heapRef)`:
  `primordialSeed` → 16 hex digits mapped to `'Z'-digit` → process name → fill
  `'Q'-(idx&0xf)` → SHA256 fold; per type `HMAC-SHA256(seed, &s_heapRef) %
  bucketCount`. 416-byte group has 3 buckets (>128 B → 3; ≤128 B → 5);
  descriptor `0x0000344000000000`. On 24A437 the 416 group has 10 types
  (PointerEvent 408, CSSTransition 408, PerformanceMonitor 408,
  LegacyRenderSVGRoot 408, SimulatedPointerEvent 408, RenderButton 416,
  WebProcessGraphicsContextGLCocoa 416, WebCodecsAudioEncoder 416,
  Style::BuilderState 416, Style::Resolver 416). XNU adjusts `kern.boottime`
  on clock set, so a 956 µs change flipped the draw on Guava; `need=3` is
  correct (refcount 3), `need=5` invalid. Fast probe `?probe=1&skippool=1`
  emits `/probeD`; first frame can take ~50 s in skippool mode, aim timeout
  180 s. Air HID clock change procedure and power assertion caveats.
- **1.1.2 24A437 offset notes** — 24A437
  (iPhone18,4, A19 Pro): 112615 present; freed Resolver is 416 B; 416 group
  descriptor `0x00344000000000`, 3 buckets; `+0x148` =
  `MatchedDeclarationsCache`, `+0x150` its `m_owner`; PointerEvent 408 B
  reclaims it; `Event::m_target +0x38`; `jsTouch_pageY` loads `[x8+0x38]`;
  Brotli 1.0.9, `-17` guard absent, tail-copy present; WeakImpl/JSElement
  chain `D+8 → WeakImpl → JSElement cell → cell+8 butterfly → cell+0x18
  m_wrapped`; JSC typeinfo `0x2e07` (`jt 46`, `it 7`); cross-build deltas vs
  24A446 are address-only for fields the chain uses.
- **1.1.3 26.6.2 offset notes** — 26.6.2/23G90
  (iPhone18,5): Resolver is **480 B** (spec `size=0x1e0`), cache fields at
  `+0x180`/`+0x188`; PointerEvent 408 cannot reclaim; `WheelEvent` 480 is the
  inferred same-class carrier; Brotli 1.0.9 and write plant reachable;
  `Event::m_target +0x38`, `JSTouch::m_wrapped +0x18`, header at `B-8/B-4`,
  `SecurityOrigin::m_universalAccess +0x38` unchanged; MTE on plain
  WebContent unknown.
- **1.1.4 17E / 26.6.1 port notes** — 17E
  (iPhone18,5) is A19 Pro, iOS 26.6.1; HTTPS keeps plain WebContent (plain
  HTTP to non-loopback selects tagged `WebContent.EnhancedSecurity`); six
  build-specific constants must be re-derived; port delta table rows 1–10;
  `_mkstemp`/Brotli/geometry notes; update header points at 26.6.2/23G90
  (480 B resolver, WheelEvent carrier).
- **1.1.5 w18 build-port notes** — one page for 27.0.1
  (24A446), 27.0 (24J361), 26.6 (23L773): 27.0 is constant-identical to
  27.0.1 (416 Resolver, 408 PointerEvent, `Event::m_target +0x38`, Brotli
  1.0.9); 26.6 has 480 Resolver and needs 480 WheelEvent; JS-constructible
  carrier notes; non-phone VMs have no browser/WebContent launcher.
- **1.1.6 w18 chain-merge notes** — w18 v2
  chain plan: a1..a6 anchor reads, E2 arbitrary R/W via three 8-byte writes
  of `arr_cell+8`, E3 Event flag write (`stopPropagation` ORs `0x10` into u16
  at `Barr+8`); corrections C1–C7: raw double butterfly (no `+2^49` except
  JSValue boundary), `ArrayType=0x2e`, `ArrayWithDouble=0x07`, `JSEvent=0xef`,
  9 pops/read (3 qwords/read), butterfly retarget permanently scars neighbour
  cell `arr_cell+0x10..0x1e`, Event OR write is only spill-free writer,
  `initEvent` one-shot, post-free top-up fatal, never navigate/reload a tab
  owning corrupted Event. Budget 86 pops (30×`0x00`, 10×`0x01`, 6×`0x04`,
  40 data); pool 360+50=410 streams; per-boot miss ~23% anchor-only / ~53%
  full plan; hazards table.

### 1.2 Native-call chain and register control

- **1.2.1 Native-call x2/x3 dispatcher notes** — std::function
  invoke dispatcher found in 4 instruction-identical copies (ANECompiler
  24A446 `0x1abdeacd8` slot `0x1ebecbb98`, MPSGraph `0x23a642550`, libBNNS
  `0x245b46228`, MLIR_ML `0x28d6eb268`). Dispatcher reads `[x1+0x30]` as
  control word (`>=8`, bit1 selects `x0=P+0x18` vs `[P+0x18]`, bit2 enables
  second dispatch), callee `[[P+0x30]&~7]`, `x1=[P]`, `x2=[P+8]`,
  `x3=[P+0x10]`; dispatch 2 callee `[x8+0x10]`. It does not reopen `_mmap`
  (x4/x5 uncontrolled in single hop) or 64-bit returns. Air 24A437 invoke
  slot `0x1ebecba28 -> 0x1abde7cd8`; 24A446 slot `0x1ebecbb98 ->
  0x1abdeacd8`.
- **1.2.2 x4/x5 setter-composition notes** — libwebrtc
  setter `0x2b704be68` (24A446 slot `0x2da503848`; copies
  `0x2b704d300`/`0x2b704e764`, addends `0x1824`/`0x2024`; 24A437 targets
  `0x2b7006e68/0x2b7008300/0x2b7009764`, slots
  `0x2d2905c68/0x2d2905dc0/0x2d2905f18`) loads `x4=[X8+0x30]`,
  `x5=[X9+0x30]`, `x2=[X9+0x20]`, `x3=[X9+0x28]`, `x1=[X8+0x28]`;
  MediaToolbox dispatcher `0x196ff905c` (24A446 slot `0x1ea8d4168`, 24A437
  slot `0x1ea8d4158`) loads callee `[x0+0x20]`, `x0=[x0+0x28]` and preserves
  `x2-x5`; backup AddressBookLegacy `0x1b30a364c`. Composition uses
  `[P+0x30]=B|6` (bit1=1 avoids `_free([P+0x18])`, bit2=1 second dispatch),
  `P=h+0x700`, `B=h+0x740`, `Q=h+0x780`, `X8=h+0x800`, `X9=h+0x900`,
  `CNT=h+0x980`. `mach_msg2_trap` ABI and `_mmap` ABI tables; `_mmap`
  `x0..x5`; caveat `x1` at dispatcher target is signed callee qword.
- **1.2.3 x0–x5 final composition notes** — resolved 24A437
  addresses and gates: invoke `0x1ebecba28->0x1abde7cd8`; setter copies
  above; dispatcher `0x1ea8d4158->0x196ff905c`; `__platform_memset`
  `0x1e9c0cc88->0x18c377940`; `__platform_memmove`
  `0x1e9c0cc78->0x18c377fa0`; `_mach_vm_update_pointers_with_remote_tags`
  `0x271c334d8->0x237f16fb0`; `_mmap` `0x1e84fc4b8->0x237efdd8c`; `_getgid`
  `0x271421dc0->0x237f0431c`; pivot `0x1eb3a9308->0x1a353425c`; retcap
  `0x1ef1affa8->0x1d2b7ed30`. Gate rule: read slot+S, `(q & 0x7fffffffff) ==
  target+S`, read target code qwords, gate all three setter copies, fail
  closed; slide 16 KiB aligned `<0x20000000`. Exact truth at dispatcher:
  `x0=[P+0x40]`, `x1=[P+0x38]` signed callee qword (not caller-chosen),
  `x2=[X9+0x20]`, `x3=[X9+0x28]`, `x4=[X8+0x30]`, `x5=[X9+0x30]`; `x6/x7`
  inherited; `[P+0x30]=B|6`. Dynamic Air stages T0–T3 prepared, not run;
  Air `x3/x5` independent live proof open; the true x0–x5 B2 dispatcher was
  live-proven on vPhone Lemon 24A446 (see §1.2.8).
- **1.2.4 x0–x7 register-control notes** — cannot control
  `x0-x7` at one callee; best `x0-x5` at dispatch-2 (`x1` leftover/signed
  callee); `x6/x7` preserved by site N/pivot/invoke/retcap/setter/dispatcher
  but overwritten by `_mach_vm_update` (`w6=0x2030`, `x7=0`); 74 clean dual
  `x6/x7` ret-setters exist but all need `x4/x5` (dispatch-2 only); no clean
  delivery route; no pair composition through callee-saved regs; nesting
  second invoke blocked by `x1` contract; Mach still closed; verdict
  NOT-FEASIBLE for all `x0-x7`.
- **1.2.5 AAPCS64 register inventory** — AAPCS64 frame:
  `x0-x7` args/results, `x8` indirect-result/sret (not Darwin syscall number;
  Darwin trap number is `x16`), `x9-x15` temps, `x16/x17` IP0/IP1, `x18`
  platform, `x19-x28` callee-saved, `x29` FP, `x30` LR, `v0-v7` FP args,
  `v8-v15` callee-saved low 64 bits. Chain control: `x0-x3` invoke,
  `x4/x5` setter composition, `x6/x7` no, `x8` constrained chunk pointer,
  `x9/x10` partial, `x19/x20` seeded, `x21` dispatch 2, `x29/x30/sp` no
  value control, `pc` indirect-target control only, `v0-v7` not controlled
  (11 direct-load candidates, 2 hand-verified; 42 capture targets). `x16`
  PAC modifier note.
- **1.2.6 CVE-2026-145404 review** — third-party CVE-2026-145404 PoC is genuine DFG
  `Object.keys`/`Reflect.ownKeys` constant-folding type confusion but its
  "IA/0 native call" only reuses existing IA/0/0 `GOMT[0]` pointer (24A437
  slot `0x1eb3a6b08` -> `JSDOMWindowBase::supportsRichSourceInfo`
  `0x1a09bd948`) via `autiza` + `pacib #0x4911`; fixed target, `x0`/`x1` host
  ABI only; no PAC/TPRO/APRR/shared-cache gain; verdict NO-GO as new iOS
  primitive.
- **1.2.7 Mach callee harvest notes** — Mach callees
  not in the two `__AUTH` slabs; callable Mach-family targets concentrated in
  three dylddata mappings; `_mach_msg`/`_mach_port_*`/`task_*`/`thread_*` 0
  callable slots; callable ones include `_exc_server_routine`,
  `__Xexception_*`, `_mach_vm_update_pointers_with_remote_tags`,
  `_voucher_mach_msg_set`, `_xpc_dictionary_set_value`,
  `_xpc_remote_connection_*`; read-only slab harvest design; first benign
  `retcap -> _exc_server_routine` with `msgh_id` outside `[0x961,0x964]`.

- **1.2.8 Live x0–x5 B2 dispatcher notes (Lemon)** — true x0–x5 CoreGraphics
  B2 dispatcher (`0x183ece474`, Lemon slot `0x1e8fd8938`; Air/24A437 same B2
  slots `0x1e8fd8938` / `0x1e8fdb650`) was live-gated and executed on vPhone
  Lemon 27.0.1/24A446 via `site N -> pivot -> retcap -> invoke (bit1=1,
  bit2=1) -> libwebrtc setter -> B2 primary -> F`; all gates true, no
  WebContent crash. Live stages: `memset` (`x0=h+0x1c00`, `x1=0x41`,
  `x2=0x20`, distinct `x3/x4/x5`) wrote `0x41` x4 and retcap captured
  `0x11774e490`; 6-arg `_mmap` with `x0=0, x1=0x4000, x2=3, x3=0x1002,
  x4=0, x5=0` returned `0x107b5c000`; `x4=1` and `x5=1` took kernel EINVAL
  paths. This live-proves x0–x5 independence (including chosen `x1`) and
  return capture on 24A446. On Air 24A437 the standalone `x05_final.js`
  MediaToolbox composition gates/T1/T2/T2b remain unrun (blocked by
  unaligned `read64Any` gate reader; `x1` there is the signed callee qword),
  and Air B2 live gates/calls remain to be run.

### 1.3 Retcap gadget and live verification

- **1.3.1 Retcap preparation notes** — libcorecrypto
  retcap at `0x1d2b7ed30` (24A446 slot `0x1ef1b0348`; 24A437 slot
  `0x1ef1affa8`), 11 instructions, code qwords
  `0xa9be4ff4d503237f, 0x910043fda9017bfd, 0xf9400808aa0003f3,
  0xf9001260d63f091f, 0xa8c24ff4a9417bfd`, low32 `0xd65f0fff`; calls
  `callee=[P+0x10]` with `x0=P`, stores 64-bit `x0` to `[P+0x20]`; 9/9
  byte-exact across 24A446/24B119/24C5037i; `retcap -> _getgid` expected
  `0x1f5`; `sandbox_extension_issue_file` token recipe noted.
- **1.3.2 Retcap gate notes** — Guava
  24A437 retcap gate: slot `0x1ef1affa8` live `0x110a0001d2b7ed30` masks to
  `0x1d2b7ed30`; 24A446 slot `0x1ef1b0348` masks to `0x1d2c50000` (wrong
  function); slot drift `-0x3a0`; struct layout `P=h+0x700`, callee
  `C[226]`, return `C[228]`; invoke `bit1=1, bit2=0`, `x8=h+0x6f2 >= 8`;
  staging read back; live `_getgid` still HYPOTHESIS.
- **1.3.3 Retcap validation notes** — one
  `next()` made; sentinel `C[228]` stayed `0xdeadbeefdeadbeef`; cause: variant
  B pre-advance filled RBBI BreakCache so `next()` never reached
  `_utext_next32`/provider; `.ips` was unrelated post-pool JSC death.
- **1.3.4 Retcap final notes** —
  root cause: old probe called `t.next()` before planting fake pFuncs,
  filling `BreakCache`; fix: fresh iterator, no pre-advance, one `next()`,
  `u+0x20=0` written LAST; UText fields `u+0x18=0x1000000000000`,
  `u+0x28=0x8000000100000000`, `u+0x30=h`, `u+0x38=Tb`, `u+0x70=1`,
  `u+0x10=limit/x1`, `u+0x08=P`, `u+0x00=retcap_q`, `u+0x20=0` LAST; copy
  14 provider qwords from live `pf`, overwrite `T[4]` with pivot qword; write
  order accounts for `write64Any` IndexingHeader side effect on `a-8`;
  `retcap -> _getgid` helper modes raw/invoke/dispatch; mock 37/37.
- **1.3.5 Air live-check notes** — Air live
  verification: `chunkNativeStart=1` bug fixed by writing
  `u+0x20=0` LAST in `memop()`/`rec3Call()`; live `sys.memset`/`sys.memmove`
  readbacks, commpage ASB read, `sys.mmap`/`mapPage` pass, `sys.munmap`
  honest unverified call-completion, `retcap -> _getgid` live
  `ok:true ret:"0x1f5" retNum:501 sentinelIntact:false dispatched:true
  mode:"raw" trigger:"start0"`, Halfboard ASB widget live; `x05` live gates
  blocked by unaligned/read64Any gate reader (T1/T2 unrun).

### 1.4 `__jsc_ops` MemoryFill/MemoryCopy

- **1.4.1 JSC operations semantics** — `__DATA_CONST,__jsc_ops` has 1,984 IA/0/0 slots (1,822 JSC +
  162 WebCore); 900 JSC `Validate` siblings are x30-gated/unusable; two clean
  primitives: `operationMemoryFill` = `memset(x0,x1,x2)` and
  `operationMemoryCopy` = `memmove(x0,x1,x2)` (24A446 targets
  `0x19b75cf00`/`0x19b75cefc`, 24A437 slots
  `0x1eadc1868`/`0x1eadc1858`; code words `0x15268978`/`0x15266959`; GOT
  memset `0x1e8d12d58`, memmove `0x1e8d12d50`). ABI/argument frame:
  invoke dispatch 1 gives `x0=[P+0x18]`/`P+0x18`, `x1=[P]`, `x2=[P+8]`,
  `x3=[P+0x10]`; `[P+0x30]` control. Top candidates table C1–C5; verdict
  clean call-based arbitrary write/copy, no code exec, runtime HYPOTHESIS.
- **1.4.2 JSC operations live notes** — live
  Lemon 24A446 positive: MemoryFill filled `P+0x200` with `0x41`×`0x20`,
  MemoryCopy copied 8-byte live slot qword, zero-fill works; 24A437 invoke
  slot fails on 24A446 (use `0x1ebecbb98->0x1abdeacd8`); working shape
  `[P+0x30]=B|6` (bit1=1, bit2=1), dispatch 1 no-op `mov w0,#0; ret`,
  dispatch 2 CoreGraphics dispatcher `0x1840a68c0` loads `x0=[P+0x28]=DST`,
  `x6=[DST+0x40]=CAL`, `braaz x6`; no `_free` tail; G0 gates and live qwords.

### 1.5 `sys.mmap` / `sys.memmove` / `sys.munmap` / Halfboard

- **1.5.1 sys.mmap fix notes** — `sys.memmove`
  gate root cause: `read64Any` at 4-mod-8 target `0x19b75cefc` returned null;
  fix byte-safe `rdQ(a)` using two covering aligned qwords, mask/shift;
  `jscGate` reports `align`/masked code; MemoryCopy prefix `0x15266959`
  mask `0xffffffff`. `sys.memset`/`sys.memmove` shape is two-dispatch form
  `[P+0x30]=B|6`, dispatch 1 no-op, dispatch 2 CoreGraphics dispatcher,
  `x0=[P+0x28]=dst`, `x6=[dst+0x40]`, `braaz x6`, `x1=value/src`,
  `x2=count`, `x3=0`; limits `dst+0x40` R/W, `dst+0x38` touched by
  `write64Any`, count ≤ `0x100000`, never cache address. `sys.mmap(addr,opts)`
  fixed anonymous RW 16 KB page only: `len 0x4000`, `prot 3`, `flags 0x1012`,
  `fd -1`, `off 0`, `fixed:true`; rejects false/other options; `sys.mapPage`
  wrapper forces fixed; `sys.mmapFixed` same function; cannot map
  shared-cache/TPRO/permanent pages. Result shape
  `{ok,addr,len:0x4000,prot:3,flags:0x1012,fixed:true,ctx,flag,restored}`.
- **1.5.2 sys.memmove safety notes** — `sys.munmap` clean
  walk returns honest unverified
  `{ok:false,called:true,attempted:true,xe:'',mapped:true,removed:false,
  verified:false,verification:'unverified',wasMapped:true,gates}`; tracking
  retained/marked `munmap:'unverified'`; repeat fails closed
  `{ok:false,e:'unverified'}` with no second call; dry returns
  `verification:'dry'`; `mapFixedInner` requires `flag===1 && restored===true
  && !restoreErr`; restore failure returns `e:'restore'` and is not tracked;
  `snapshotTaken===false` enforces `restored:false`; auto-Halfboard is
  default ON at QEND with `?halfauto=0` opt-out (and `?sysextras=0` opts out
  of extras); manual injector unchanged.
- **1.5.3 sys.munmap API notes** — tracked-only
  `sys.munmap(addr,opts)`; `MAPPED = window.__ncMappedPages`; only tracked
  addresses, `len=0x4000` 16KB-aligned; critical denylist `<0x400000000`,
  `0xfffff0000..0x1000000000`, `0x7000000000..0x7800000000`, `>0x7fffffffff`;
  live gates `_munmap` slot `0x1e84fc4d0` -> target `0x237efe344` (24A446
  `0x237eff344`), code q0 `0xa9be4ff4d503237f` at 4-mod-8; invoke/D-A gates;
  call shape `x0=addr,x1=0x4000,x2=0`; REC-3 `rec3Call()` uses `X.mk`
  arrays and requires `u+0x20` already 0; dry plan fields; refusal shapes.

### 1.6 Native-call glue gates, panel, and on-device UI

- **1.6.1 Native-call gate analysis** —
  why a run stopped at `nc/slide` + `nc/notb`: `nc/notb` is post-restore
  primitive/window state, not offsets (`addrof` reads in-window `Hbuf` via
  `RGET(ARR,index)`); fake IndexingHeader at `XA-8` was clobbered
  (`pub=131073`, not `0x04000000`); `/pl/restored` restore converts ARR to
  ArrayStorage and `v=Barr` readback is circular; `nc/slide` bad read due to
  ArrayStorage layout (`[butterfly+0x10]`) and missing per-boot slide
  `S_live`; 24A437 `_stat64` row itself correct (`0x1e84fc308` ->
  `0x237efd83c`).
- **1.6.2 Native-call gate fix notes** — hook moved to
  `/pl/arr` (plus late `/pl/restored` fallback); fake header
  `0x0400000004000000` at `XA-8` re-planted/verified and before every row;
  window-independent `addrof` via `H[0]=o; retarget(Hbuf); ARR[0];
  restorePtr()`; derive `S_live` from live `pf` (`pfs=TBL.pf.addr`,
  `S=(pf&M)-pfs`, 16KiB aligned, `<0x20000000`), confirm against
  `_stat64.slot+S`; 24A437 `pf` proposal `0x1ea09c830` derived from 24A446
  `0x1ea09d830 - 0x1000`; beacon schema `nc/hook, nc/diag, nc/win, nc/slide,
  nc/noslide, nc/glue, nc/sum, nc/done`; row order `st -> rc4_ls0 -> rc4_op
  -> rc4_ls1 -> euid`; remaining clobber between `/pl/phasec` and
  `/pl/gckill_ad`; page-side re-plant suggestion.
- **1.6.3 Native-call gate hardening notes** — heal ladder only
  attempts rung if `rawR(a-8)` plausible (both header halves non-zero), walks
  upward, reads back each store, aborts on first miss; `pf`-gated slide
  proposal (`PFMIN 0x180000000 <= pf < PFMAX 0x400000000`, aligned, ±16 sweep
  only for accepted proposal); null stub fails closed (`stub == null` ->
  `nc/gateeuid`); `bail()` single exit emits `nc/sum`; `decof()` only `h`/`d`
  fields; `declist()` shared by `nc/sum` and panel; `euid` grouped
  `ofq`/`of` ret/ret32.
- **1.6.4 Native-call panel preparation notes** — no `<style>` ever
  (inline `style` attributes); panel out of `/pl/arr` path, built in one
  queued `setTimeout(0)` after landing; default OFF (`show=1` absent creates
  nothing), opt-in `?show=1` builds detached and attaches only with proof
  (`window.__rep.p >= 1` or `__pg.g === 1`), uses
  `document.body.replaceChildren(panel)` then lifts `display:none`; decimal
  display; Inspector hazards: `runRow(0)` read-only probe safe, `runRow(1+)`
  and `run()` refuse after restore unless `window.__ncUnsafe=true`; exact
  console messages.
- **1.6.5 Native-call preflight fix notes** — an early preflight saw `pf=n` because glue
  read only iterator cell + embedded form; fix: four layouts (iterator1/
  segments1/iterator2/segments2 × embedded/pointer, magic `0x345ad82c`),
  then bounded scan (max 32 candidates, 64 proposal tests `KMAX`, `readOk`
  range gate); `S_live` derivation order `prop -> confirm -> ±16 sweep ->
  scan`; beacon fields `ust` codes `i1e/s1e/i2e/s2e/i1p/.../scan/scan/pf/
  none`, `cok`, `c1`, `cs`, `c2`, `ut`, `cad/cnt/scr`, `pe` rule.
- **1.6.6 On-device UI notes** — generated glue from
  `native-call/airpage.py`; rows and panel; `nc-native.js` served with
  `?nc=1`; panel is log, attach surface is page globals
  (`read64Any`, `write64Any`, `read64`, `write64`, `addrof`, `fakeobj`,
  `__fake`, `__D`, `__nc`); no API object/buttons/timers; superseded by
  Native-call panel preparation notes for timing/style/opt-in behavior; live evidence panel
  and `__nc.runRow(0)` safe re-entry.

### 1.7 UI during exploit

- **1.7.1 UI during exploit notes** — `?iso=1` sets `document.documentElement.style.display='none'`
  in `isoQuiesce()` before release; parent style resolver is dangling R; any
  style/layout is UAF; operator blank from before release spawn until panel
  attaches; reporting goes quiet under `ISOND` (`log()` push only,
  `sendBeacon`, `GCW()` no-op); A1 pre-hide status via existing `#result`/
  `document.title`; A2 panel quiet timeline (`QSEEN` bounded stash of `/q1`,
  `/q2`); A3 pwn live status via `phase.json`; UI can be undone on miss only.
- **1.7.2 Host UI plan** —
  recommendation: stateful CLI + existing page, not TUI/GUI; `data/state/
  phase.json` atomic single-writer snapshot schema (`v,tag,roll,rolls,stage,
  pct,eta_s,hb,hb_age_s,state,silence_s,next,cls,since,pid,udid,port`);
  `/live/phase` additive; terminal status line, no ANSI when not TTY;
  `TICK` promote in quiet window; page live card above verdict; liveness fix
  so `running` never renders as failure.

---

## 2. ISO quiesce, repair, GC, and crash mitigations

### 2.1 Pre-D crash and the ISO lever series

- **2.1.1 Pre-D crash notes** — post-05:29Z
  pre-`/D` collapse is SIGSEGV at spray boundary, not hang; crash on next
  task after `destroyBtns()` before `uc1`; `?inb=1` emission ordering shows
  last stage `/in/dbfree` then `/stage/dbfree`, no `/in/uc1`; rules out
  `uc1/pe/ae/btn/trans/fill/scan`.
- **2.1.2 Pre-D mechanism notes** —
  fault is removed node's `Node` header already reallocated; `removeChild ->
  disconnectSubframes -> collectFrameOwners`; `Node+0x60 m_firstChild`;
  qword is another object's data; victim freed-and-reissued Node; opt-in
  `?dbnore=1` lever in `chainframe.html` avoids walking `btnHost.remove()`.
- **2.1.3 ISO split notes** — `?dbnore=1` inert
  before fix because frame didn't receive it; page forwards `dbnore`/`iso`
  only when set; split: release-only frame frees R, first surviving sibling
  runs `uc1`/`uc2`/`pe`; an early run proved flush works then died on first
  allocation (parent `Image` beacon); invariant no allocation/style work
  between flush and carrier.
- **2.1.4 ISO handoff notes** — the release frame
  hands off after free (`parent.__isoOnFreed(window)`) and returns; no
  scan/log/beacon/frameDump; parent `isoHandoff` runs modScan, sibling
  pre-flush `uc1`, combo `uc2,pe`, then `isoFinish`; emission order
  `/in/uc1 -> /stage/uc1 -> /in/uc2 -> /in/pe -> /stage/uc2 -> /stage/pe ->
  /D -> /final -> /batch3`; no `b3/scan/*` or `/done`.
- **2.1.5 ISO full-combo notes** —
  `__c43iso('full',n,mask,pe)` one call/task: `uc1(n)` -> `uc2()` ->
  `sprayPE`; no per-stage beacons; `/stage/uc1` no dump; `/stage/pe` claim
  signal; the combo returned, then died in the parent reporting loop at `pe`
  iteration before `/D`.
- **2.1.6 ISO full-combo ordering notes** — reorders:
  `__c43iso('full') -> isoFinish()` (`/D` then `/final`) -> `isoDump()` ->
  one `/combo` beacon; removes per-stage beacons/log; a run died at
  `/spawn3` +112ms with no `/D` (queued `?gcbuf` beacons lost).
- **2.1.7 ISO post-release quiet notes** — `ISOND` post-release
  quiet window set on handoff entry, cleared only on miss; `log()` push-only;
  `beacon()` uses `navigator.sendBeacon`/keepalive POST bypassing
  `GCBUF/GQARM`; fallback counted `SBFAIL`; `/combo` + `/batch3` carry
  `sbn/sbf`; a run landed/reported all on wire then died after `/batch3`
  before `/pl/install`.
- **2.1.8 ISO diagnostic marker notes** — diagnostic markers
  `/cont/enter,tick,p0..p40,last8,wdone,trig,unlink,a0,anc,e5,e7,preinst,
  postinst`; a run reached `last8`, `tick` never; death in async
  continuation/post-plant.
- **2.1.9 ISO GC telemetry notes** — `GCW(nm)` returns
  immediately under `ISOND` (GC telemetry not part of exploit); markers
  `prewd`/`postwd` split `wdone` gap; `mtick` microtask; a run stopped at
  `p30`, GCW no-op but still died; async fault reading dangling
  `Style::Scope::m_resolver`.
- **2.1.10 ISO quiesce notes** — `isoQuiesce()` in
  freeing spawn before spawn: flush `body.offsetHeight`, set
  `documentElement.style.display='none'`, flush again; removes parent and
  `#gc-frames` from layout/paint; markers `quiesce`/`quiesce_done`; miss path
  un-hides only on no-free; a run reached `prewd`, died before `postwd`.
- **2.1.11 ISO quiet plant notes** — under `ISOND` skip
  `plantMs`/`QB(3)`/`GCW`/markers between last8 and trigger; death was
  still inside the plant loop before `p40`.
- **2.1.12 ISO silent plant notes** — silent,
  allocation-free plant loop under `ISOND`: remove `cMK('enter')`,
  `cTick`, microtask, per-10 markers, `last8`, `Ts.push`, `pstep` reads,
  `performance.now`, hoist three property descriptor getters into `ISO_GD`
  pre-free; still failed (death in the silent window).
- **2.1.13 ISO compact stage-grammar notes** — an earlier run died inside
  `__w18install`; `env.quiet` makes `clog/log/elog/stage` cheap (stage only
  marker `qmark`), `stg(name,mk)` guard avoids literal allocation,
  `carlog` null, `scan[]` raw bigints; short stage marker grammar
  `1env 1g 1h 2wc 2hdr 3s<k> 3cs 3c 4p2 5cjs 6d instd selftest ok
  FAIL_<gate> rest`; page `cPl(n)` -> `/cont/pl_<n>`; crash store 25-log cap
  noted; a later crash stack was in static-property reify (`JITThunks::
  hostFunctionStub`).
- **2.1.14 ISO pre-materialised builtins notes** — an earlier run died in lazy
  static-function reification `setUpStaticFunctionSlot -> reifyStaticProperty
  -> VM::getHostFunction -> hostFunctionStub`; pre-materialise `ISO_FN`
  builtins before free (`Reflect.get/set/apply`, `Array.isArray`,
  `Object.getOwnPropertyDescriptor`, `Math.min/ceil/floor`,
  `String.fromCharCode`, `JSON.stringify`, `performance.now` bound) and use
  them post-free.
- **2.1.15 ISO style-flush notes** — a run died in the
  deferred rendering timer `Style::Scope::updateActiveStyleSheets ->
  Invalidator::invalidateStyle -> ElementRuleCollector`; pre-create release
  frame and flush every pending `Style::Scope` update before free; WebKit
  source notes on `scheduleUpdate`/`updateStyleIfNeeded`/`flushPendingUpdate`.
- **2.1.16 ISO marker-trim notes** — remove per-read
  `1g`/`1h` markers only on quiet path; stage-only install wire ~22 markers;
  fallback cannot be queued; a run landed then died in the same deferred style
  timer.
- **2.1.17 ISO explicit-callback notes** — page explicit callback
  `NCB` after `beacon0()`; `window.__ncBeacon` defined at script execution;
  `?nc=1` only; `nc/hook` added; an earlier record correction (grep missed
  unprefixed `nc/*` rows); a run reached full landing then the same style timer death.
- **2.1.18 ISO resolver-repair notes** — style crash is
  release frame's `Style::Scope::m_resolver == R`; repair uses raw 8-byte
  store 0 to `m_resolver` (not `RefPtr` release); null resolver supported by
  `analyzeStyleSheetChange` returning `Reconstruct`; block guarded by
  `plret`; installs died before repair ran.
- **2.1.19 ISO keys-hoist notes** — hoist
  `Object.keys` into `ISO_FN`/`plenv.KEYS`; a run reached `pl_instd`/`postinst`/
  `plret===true`; repair died on scan read `read64Any(0x100000010)` from
  Document qword `0x100000000`; no other lazy builtin left on tail.
- **2.1.20 ISO bounded-scan notes** — bound repair scan
  pointers `r39p`: `v>0x10000ffffn && v<0x200000000n` aligned, `r39span`
  length check, `r39dom`/`r39scope`; repair completed `p=0` (no scope
  holding R) and died ~0.6 s later in deferred style timer; `nr=0` not proof
  because shadow scopes missed.
- **2.1.21 ISO finder-rewrite notes** — finder rewrite:
  R test first `[dp][0][R]`; reject candidate inside Document (`dp <= q <
  dp+0x1000`); heal `XA-8`; use page E5 window writer (`write64`) because
  `write64Any` at `m_resolver` would grow butterfly (`m_shadowRoot==0` at
  `a-8`); a run reached repair then died in `operationGetByValOptimize`
  from window-independent addrof fallback (removed); `window.__rep` fields;
  still no live `rep1d`.
- **2.1.22 ISO document-wrapper notes** — two blockers fixed:
  `HEX(null)` in `/pl/restored` payload guarded; page's own Document wrapper
  cell below XA -> keep candidates, probe `m_wrapped` offsets and native
  Document back-pointer route (`StyleSheetList::m_document`,
  `Node::m_treeScope`), patch inline `[m_document][m_shadowRoot][m_resolver]`
  triple; a run got `p=0 nr=0` on 4 documents, died in Reader sampler
  (`appendTextContent` at 0x18) or in a scan PAC failure; `?detachpre=1`
  fallback.
- **2.1.23 ISO builtin-free finder notes** — removes all
  builtin calls from per-qword/per-candidate loops (pre-free BigInt offset
  table, reusable scratch arrays, BigInt compares, no slice/map/push in
  finder); batching reads via pre-bound `Array.prototype.slice`;
  retires scan for measured three-read `Document+0x5e8 -> DocumentScope`
  and `ShadowRoot+0xf8` route; three rolls landed none reached repair.
- **2.1.24 ISO direct-route notes** — `?unlink=1` dies in
  `#pD.remove()` -> `disconnectSubframes` -> `collectFrameOwners`; a run
  reached the direct route then died reading `document.doctype` (creates
  `JSDocumentType` via hostFunctionStub over damaged heap); fix drops
  `doctype` from getter list; another died in the Reader selector walk; still no
  `rep1d`.
- **2.1.25 Crash triage notes** — 2026-12-14 WebContent
  `.ips`: two SIGSEGVs at 0x18 in `SelectorDataList::execute` /
  ArticleFinder (Reader sampler) ~1 s after READY; one MTE sync fault
  `JSC::JSObject::putByIndex <- reflectObjectSet` in DOMTimer microtask
  (page's `SET`/`Reflect.set` OOB); four CPU-budget watchdogs inside pool
  decode (90 s CPU/95 s wall, ~95% peg; `poolq=50` shorter exposure not
  immunity); correction `c20a` was landed, not `wedge:pool`.

### 2.2 Reader sampler mitigation

- **2.2.1 Reader mitigation notes** — crash
  is `#pD` reached through `Element::innerText` renderer-less fallback
  `textContent(true)` (no `content-visibility` pruning); fault node D;
  best fix `?pdet=1` + `?iso=1`: never append `D` to `#pP` under ISO
  (`P.appendChild(D)` gated), keep `P` attached, no post-free DOM mutation;
  Rank 2 `?detachpre=1` (`window.__P.remove()` pre-spawn); Rank 3 innerText
  prototype patch insufficient/isolated-world; reject unlink/blank/styles.
- **2.2.2 Reader sampler crash notes** — crash is native CFRunLoop timer
  `AvailabilityDetectionScheduler::detectAvailabilityNow` ->
  ArticleFinder `querySelector`/`innerText`; `@0x18` deterministic null
  base+0x18; de-plant too late/narrow (last 8 of 50 sequential plants, then
  8 more writes); recommended fixes: native unlink `D.remove()` (best),
  make `D+0x48` poison non-yielding (one synchronous batch), detach before
  poison (`?detachpre=1`), fake node self-terminating, benign anchor, don't
  rely on Reader/Translate toggles or `?cv`.

### 2.3 Style/Scope, EDEN GC, and crash-register analysis

- **2.3.1 Crash-register analysis** — style crash `collectMatchingRulesForListSlow`
  with `x21=0x0000000b00000005`, `x25=...25` (RuleDataVector storage pointer
  non-pointer), `x22` main Document; a scan PAC failure is read path
  `Reflect.get(ARR,"<i>")` per qword + retarget host calls (not push/BigInt);
  Reader crash node `D`, `[D+0x70]=0` -> `[0+0x18]` far 0x18; fixes: batch
  reads via `ARR.slice`, in-window-only probing, no host calls in loops,
  pre-warm builtins, Reader create detached/unlink; style timer diagnostic.
- **2.3.2 Eden GC analysis** — Eden GC crash
  is concurrently-draining marker visiting cell with zero StructureID
  (`SlotVisitor::drain+320`, `ldr x8,[x8,#0x50]`, x8=0x300000000); `gckill`
  false-positive `"frozen"` because `evCell` is PreciseAllocation (bit3=1)
  so `(evCell & ~0x3FFF)+8` is not VM; correct VM reach: MarkedBlock cell
  `VM=*(u64*)((cell&~0x3FFF)+8)`, PreciseAllocation `VM=*(u64*)(cell-0x10)`;
  `Heap=VM+0x108`, veto byte `Heap+0x251 = VM+0x359`; patch sketch and
  expected `st:"frozen",ok:true,wrote:true,before:1,after:0`.
- **2.3.3 Style/Scope offsets** —
  `Document::m_styleScope` at `Document+0x5e8`; `Style::Scope` layout:
  `+0x18 m_document`, `+0x20 m_shadowRoot`, `+0x28 m_resolver`,
  `+0xd8 m_pendingUpdate`; `Resolver` 0x1a0 (416 B), `+0x20 m_ruleSets`,
  `+0x120 m_mediaQueryEvaluator`; crash is shadow scope's `:host` rule
  vector (`RuleSet+0xa8`, size at `+0xb4`); recommended finder constants
  `DOC_SCOPE 0x5e8`, `S_DOC 0x18`, `S_SHADOW 0x20`, `S_RESOLVER 0x28`,
  `SR_SCOPE 0xf8`, `W_WRAPPED 0x18`, `R_RULESETS 0x20`, `R_MQEVAL 0x120`,
  `RS_HOST 0xa8`, `RS_HOST_N 0xb4`; health test `buf === rs+0xb8`.
- **2.3.4 Persistence plan** — gate tab not
  GC-frozen: `/gckill` on every gate was `st="no-cell" ok=false
  vetoByte=null cell=null`, so READY tabs accepted with GC running; no
  shell command should allocate large JS and replies treated as
  address-stale unless selftest+rd canary agree; two killers survive
  de-plant (Reader sampler and post-handoff `putByIndex`/`Reflect.set`);
  gate tab not known to survive 5 s, `hold_qualified` default false.

### 2.4 Hold repair and WebContent death classification

- **2.4.1 Hold-repair notes** —
  corruption map: `EV.m_wrapped` (`evCell+0x18 := Barr+8-0x1c`, E3 ORs
  0x10 into `Barr+8`), orphaned `Barr` (butterfly overwritten across e2
  stages; restoration cannot undo a collection in window), `ARR[1]` qword
  ORed to `V0|0x10`, dangling `Style::Scope::m_resolver` under `?iso=1`,
  fake JSTouch wrapper refcount 3 on freed R, fake node `P` /
  `EventTargetData` at `P+0x10`, root multiplicity. `?repair=1` (post-E3
  fallback path only): capture `evWrap0` before overwrite, restore
  `evCell+0x18`, re-root `[arrCell+8]=Barr`, restore `ARR[1]=2.2`, rerun
  `defuseResolvers()`, beacon `/repair`; `holdcheck()`/`holdcheckJSON()`
  read-only liveness verdict (`arrFake`/`evAlias`/`corrupt`/`alive`),
  `holdcheck.pressure(mb,turns)` canary delta. M2 deliberately refused
  (dropping roots hands corrupted destructor to sweeper). Verification steps
  and abort rules; `?repair=1` flag alone tested live.
- **2.4.2 Air WebContent death notes** — five
  hold-era WebContent deaths: chain heap corruption (MTE + GC-sweep PAC +
  JIT PAC), inspector/eval probe (SIGBUS PROT_NONE dylddata read, inspector
  disconnect), none watchdog/jetsam in window; GC PAC failures spontaneous
  and leading cause INFERRED; expected death ~3 h after landing or ~3–6 min
  during pool/warm without mitigations; mitigations M1 neutralize aliased
  objects (restore `EV.m_wrapped`, re-root butterfly, repair resolver,
  refcount), M2 drop roots (not safe for corrupted destructors), M3 GC-quiet
  discipline, M4 limit inspector eval, M5 limit hold duration; exact
  page-level `holdcheck` snippet and verdict rule.
- **2.4.3 Air crash 2026-12-19** — fixes
  1 and 5 cited by `pwn_pagestate.py`: page heartbeat `/hb` every 5 s /
  reload detection; crash-store triage by process class (WebContent,
  dtscreencaptured, JetsamEvent, CPU resource) surfaced in hold status.
- **2.4.4 Air repair landing-failure notes** — repair page failed 3/3 before E3 because E3
  repair block is on post-install fallback/error path (success path returns
  at line 5640) and trailing `holdcheck` IIFE at load perturbs pre-landing
  heap/timing; `repair=1` flag alone on original page landed; Air deploy
  commit and test results; MTE landing-minute receipt non-terminating.

### 2.5 GC-quiet campaign and GC veto

- **2.5.1 GC-veto fix notes** — `addrof({})` is not a
  cell source; `rr()` has four null paths; use verified cells `cellEl`,
  `evCell`, `arrCell`; MarkedBlock reach `blk=cell&~0x3FFF`, `vm=*(blk+8)`,
  `veto=vm+0x359`; vote same vm across cells; guard triple
  `flag==1, m_isShuttingDown==0, m_mutatorShouldBeFenced==0` plus
  `m_deferralDepth`/eden callback cross-checks; store byte RMW, readback,
  `/gckill` + `/pl/veto`; gate unchanged (`g_install && g_selftest &&
  g_phasecap`); on-device `c23b` reached `guard-no-write` with sane=false.
- **2.5.2 GC-quiet notes** — the GC-quiet page variant
  was built from the earlier page via 39 hunks; scratch-buffer
  reuse (`SCR21`, `SCR8`, `ZERO8`, `F64S/U32S`, `F64W/U64W`, `ISLOT` memo)
  ~1,050–1,360 typed-array/scratch removals per doc; `?gcbuf=1` queues
  beacons from `/D` to terminal boundaries (capacity 128, `BQDROP`, flush
  at 8 terminal points; mid-window death loses chase beacons); `?gc=1`
  WeakRef/FinalizationRegistry canary telemetry (8 canaries, parse-time
  allocation, `GCW` at boundaries, `/gctel` and `/gcSeen`; deref undefined
  means some collection not necessarily full; 32-step cap); a VM-only
  diagnostic page variant; honesty markers.
- **2.5.3 GC-quiet2 notes** — `?quiet=1`
  pre-window GC-quiescence gate: 4 staggered WeakRef canaries (`QK=4`,
  `QMAX=200`), one canary per turn, check requires all alive two consecutive
  turns (`QGOOD>=2`), check turn zero-allocation, beacons `/quiet`, `/qre`,
  `/qgo`, `/qcap`; yields ≥6 turns for in-flight Concurrent GC/timers;
  stagger dilutes conservative stack false negative; latency/tradeoffs.
- **2.5.4 GC-veto alternatives** — `JSC::Heap::m_isSafeToCollect = 0` at `Heap+0x251`
  (`VM+0x108+0x251 = VM+0x359`); neighbours `+0x252 m_isShuttingDown`,
  `+0x253 m_mutatorShouldBeFenced`; first check in
  `collectIfNecessaryOrDefer`, second in `collect()`; never re-armed
  (`notifyIsSafeToCollect` once from VM ctor); absolute flag
  `*(u8*)(*(u64*)((cell&~0x3FFF)+8)+0x359)`; MarkedBlock-only caveat
  (PreciseAllocation needs `-0x10` header); `collectNow(Sync)` still
  mark-less sweep; teardown `RELEASE_ASSERT(m_heaps.isEmpty())`; not for
  worker heap.
- **2.5.5 In-chain GC-kill notes** —
  fold veto into chain after `/pl/phasec`; one 95-line hunk; read-only
  window `VM+0x348..0x377` + `VM+0x458`/`+0x4a8`; hard gate triple;
  positive-contradiction veto `m_deferralDepth != 0` or eden callback
  implausible; byte RMW on qword at `VM+0x358`, readback and `rwAlive`
  addrof; `/gckill` beacon schema; residuals and no restore 1.

---

## 3. Host pwn, recovery, server, and operator tools

### 3.1 Foreground process, streaming, and phase state

- **3.1.1 Foreground plan** —
  one process `./pwn --foreground`: asyncio main thread + server thread +
  stream; invariant "files are the record, stream is a view"; `bk_*`
  functions preserved one-for-one; line grammar `[HH:MM:SS] KIND  text`,
  kinds/levels (`REQ`2, `BCN`1, `FQ/LAUNCH/NAV`1, `ROLL/READY/TALLY/BOOT/
  WARN/ERR/END`0, `TICK`2); beacon dedup (server line only on tty); `/live/*`
  noise coalesced; TTY awareness/no ANSI when piped; ordering/backpressure
  (sink 10k, drops REQ then BCN echo, never blocks 204); byte-identical
  contracts for `beacons.log`, `beacons-decoded.log`, `w18-events.jsonl`,
  Crash log table, the loop log, PID ledger table, `target.env`,
  run dir files, `class.json`, `status.json`, `server.out` banner;
  `beacons.log` field 2 must not become `127.0.0.1`; may-change/dropped
  foreground paths.
- **3.1.2 Host UI plan** — see §1.7.
- **3.1.3 UI during exploit notes** — see §1.7.

### 3.2 Recovery, no-automation rolls, and manual-guided mode

- **3.2.1 Air recovery runbook** — integrated
  in-process server default; explicit attach mode; HOLD_OK keeps serving
  until interrupted/`--hold-for`; live hold watchdog (`HOLD_LOST` on reload/
  `nofake`); recovery state machine `OPEN -> POOL1 -> (NOFAKE -> FQ_RESTORE
  -> POOL2) -> GATES -> HOLD_PROOF`; boot gate always probes probeD even
  with GOOD lock; in-chain bad evidence revalidation; held-page safety;
  canonical `server.LEVERS`; fresh tags/DUPLICATE_TAG; lane lease; hold
  proof requirements (`pl/install`, `pl/selftest`, `pl/phasec`,
  `pl/restored`, `nc/done`, `budget`, `sum`/`final`, newest `/defuse`
  all-clear); exact exit codes 0,1,2,3,6,7,8,9,10,11; options; telemetry
  keys.
- **3.2.2 Manual guided mode** — driverless page-guided mode:
  guide static page same HTTPS origin; `/params`, `/status`, `/live/*`;
  probe vs full run levers (`probe=1&skippool=1`, `/probeD` D=0 bad,
  nonzero good; full `/D`, `/pl/*`, `/budget`, `/defuse`, `nc/*`); guide
  cannot see dead/hung renderer except absence; HTTPS mandatory for draw
  (HTTP selects EnhancedSecurity different TZone seed); `./pwn --rolls 0`
  serve-only; minimal server routes; v1 `guide.html`, `/g` redirect,
  `./pwn serve`; v2 short `/r/<tag>` + `/params` `probe_levers`; v3
  optional `?guide=1`/`?then=full`; what must not change.
- **3.2.3 No-automation roll notes** — `W18_AUTOMATION=off`
  mode table (HID open, first own beacon nav, no JS probe, pid+crash hold
  policy, skip cap/eval, `bk_park` DVT pkill); HID open procedure/tunables
  (`W18_HID_URLBAR_X/Y`, `W18_HID_TEXT_CHUNK`, `W18_OPEN_MODE`, etc.);
  short URL `/r/<tag>` 302; hold policy `crash_new && wc_pids==0` or
  `wc_pids==0` twice, crash alone never ends hold, hung renderer undetected;
  power assertion; known limits (DDI, unlocked screen, no eval/cap, paste
  fallback unmeasured).

### 3.3 Reliability supervisor, page state, and crash classes

- **3.3.1 Supervised hold report** — preflight draw gate +
  reboot-until-good + supervised hold report; probe tally and full-roll
  tables (`g1797605426a`, `g1797605976a` hold); cited by `pwn_reroll.py`
  as the supervised-hold-report-style markdown tally table shape (append-only one row
  per probe/reboot, empty tables included).
- **3.3.2 Beacon-quiet proposal** — beacon reporting
  cost (`new Image().src = url`) between plant (`D+0x48=P`) and de-plant
  (`/_d48`); what is permissible in the critical window; variants/A-B;
  cited by the page's beacon-quiet section.

- **3.3.3 Reliability plan** — practical 100% = verified hold or classified
  reason; retry arithmetic; supervisor/DeviceWorker; per-attempt state machine
  with deadlines (PREFLIGHT 120s, NAV 300s, LANDING 240s, INSTALL 180s,
  ROWS 240s, RESTORED 90s, HOLD 60s, KEEPER 30s, EVIDENCE 120s, DECIDE);
  early-death detection (`probe_tab` false twice, crash delta 30s, pid
  count, beacon silence, AROUT exit); retry policy table caps/backoffs
  (INFRA 10 circuit-break, PRE-INSTALL 20, GATE/ROW/TAIL 10, ROW-WEDGE 5,
  OPERATOR stop, EVIDENCE-LOST hard stop; budgets Air 30–40/6h, Guava 8,
  Lemon 10); fresh-prefix TagAlloc; watchdog per-phase asyncio timeout.
- **3.3.4 Hold-heartbeat notes** — additive
  page heartbeat/reload detector `pwn_pagestate.py`: reload counter from
  `w18-events.jsonl` GET rows (`reloads=max(0,page_gets-1)`,
  `same_url_reloads`, `/r/<tag>` hops as opens), page heartbeat last beacon,
  RUN_START/TERMINAL sets, `reload_after_nofake`, page_state priority
  `unknown/stale(900s)/reloaded/alive`, bounded tail 4000, 30s hold sample;
  HOLD line fields `page= reloads= hb=`, phase.json keys `page_state/
  page_reloads`, attempt record keys; opt-in `W18_PAGESTATE_END=1`
  (`STALE_NEED=2`), `W18_CRASH_END_CLASS`; crash class map
  `webcontent/gpu/networking/safariui/jetsam/dtscreencaptured/other`,
  `crashes_today` latest date; tests/caveats/review fixes (`device_day`,
  complete-line tail, inode reset).
- **3.3.5 Air crash 2026-12-19** — see §2.4.
- **3.3.6 Air HTTPS hold notes** — Air HTTPS hold
  handle: GOOD boot, probe tally table (read by
  `tools/chain_reliability_stats.py`), double-probe 20s rule after clock
  settle; canonical levers; full roll `g1797631649a`; defuse all-clear;
  crash receipt at landing did not end hold because HOLD-PROBE authoritative.

### 3.4 Server, TLS/cert bootstrap, beacon transport, cutover

- **3.4.1 Cutover notes** — cutover to repo-local server; TLS decision:
  serve accepted legacy leaf, not freshly minted leaf (`cut1` failed, `cut2`
  passed); `W18_CERT`/`W18_KEY` pinned pair bypasses mint/SAN recheck; CA
  full trust would allow fresh leaves; server.py/handlers.
- **3.4.2 Certificate install notes** — full
  trust mandatory (automation cannot click certificate interstitial);
  bootstrap order: `./serve-ca-profile.py --create` (`data/ca.pem`,
  `data/ca.key` 0600, `data/ca.mobileconfig` with DER root as
  `com.apple.security.root`), serve profile (Content-Type
  `application/x-apple-aspen-config`), full trust in Certificate Trust
  Settings, Web Inspector ON, Remote Automation ON; `serve-ca-profile.py`
  and `./pwn --serve-ca`; symptom→cause table; `target_gate.py automation/
  inspector` exit codes 0/3/2.
- **3.4.3 Beacon SSE implementation** — P0b keep-alive:
  `Handler.protocol_version = "HTTP/1.1"`, explicit `Connection:
  keep-alive`, remove `ssl.OP_NO_TICKET`, `do_POST` drains Content-Length;
  `beacons.log` record unchanged, written before 204; transport change not
  strictly comparable across restart; P1 `GET /live/stream` SSE events
  `summary`, `log`, `ping` 15s using same `w18live.summary/rows`.
- **3.4.4 vPhone backend notes** —
  vphone backend; one-writer lock via an atomic per-VM lock directory and
  owner line, exit 9 unless `--steal-lock`; `logs.crashes` keeps
  25 reports per process (falling count = turnover, pull by name); Lemon
  harness paths/commands; queue discipline (never `queue_clear` another
  tag; one writer); page serving shunt vs repo and measured byte parity.
- **3.4.5 File Browser mobile notes** — held chain page
  has no viewport meta so layout viewport 980 CSS px; fix in
  `tools/fb_inject.js`: mount iframe at `CONTENT_W=390`, `scale=innerWidth/
  390` (2.5128), `contentH=innerHeight/scale` (692.85), transform-origin
  0 0, resize listener; bridge `parent.window.sys/NCSYS/w18info`,
  `__ncTmpRoot`; mobile CSS breakpoints 640/480/420 in filebrowser.html;
  live verification values.

### 3.5 Quickstart, release manifest, terminology, tools

- **3.5.1 Quickstart notes** — clean-checkout setup lives in README
  `## Setup` (venv/pip install, `openssl`, `pymobiledevice3==11.75.0`
  CLI+module in the same Python, device/TLS prerequisites,
  `./pwn --check`); tested checkout versions (Python 3.14.9, Node v26.13.0,
  Clang 23.1.4, Apple clang 21.0.0, pymobiledevice3 11.75.0,
  capstone 5.0.7, websockets unknown/pin 15.0.1); legal IPSW/DSC hashes;
  offset tables are prebuilt in `native-call/offsets.json` (regeneration
  tooling is development-only and not shipped; `native-call/test_offsets.py`
  covers 179 checks); single supported path Air + Python pwn; honest
  scope/limits; manual live gate requirements
  (two GOOD probes 20s apart, fresh tag, live checks, reliability criteria).
- **3.5.2 Essential files notes** — curated release
  manifest: Tier 1 pwn/server/page/native-call (including shared
  `pwn_pmd.py` resolver), Tier 2 launcher/Browser, Tier 3 tests, Tier 4
  curated docs; research archive excluded; generated `nc-native.js`
  regeneration (verify with `native-call/airpage.py --check`); optional
  vPhone lane not required; vPhone support scripts `vphone_lib.py`,
  `vphone-driver.py`, and `vphone-ws.py` are shipped (stdlib-only, configured
  via `W18_VPHONE_*`, not wired into `./pwn`).
- **3.5.3 Terminology notes** — vocabulary: land/landed
  (`D != 0`), gate/gated (`/pl/install` ret true + `/pl/selftest`), installer
  `/pl/install`, stage-chain `/pl/*` progression, budget near-terminal GC
  pool budget quiescence, rung one native-call dispatch, row one planted
  qword record, roll one planted document+trigger, round-trip write→read,
  marker plant (`open(O_CREAT)` + `stat64`), full chain not yet achieved;
  "front-and-center marker" plan (stat-first, touch, stat-again; `chmod`
  needed because `_open` mode 000, slot unconfirmed).
- **3.5.4 Air HTTPS hold notes** parsed by
  `tools/chain_reliability_stats.py`.
- **3.5.5 File Browser mobile notes** cited by `tools/fb_inject.js`.
- **3.5.6 Certificate install notes** cited by `tools/trust-ca.sh`,
  `serve-ca-profile.py`, `pwn_foreground.py`.
- **3.5.7 Tests and offline validation** — 61 shipped test files:
  18 Python suites in `tests/test_*.py` plus 7 in `native-call/test_*.py`
  (Python 24/24), and 36 `tests/*.js` files consisting of 35 runnable JS
  tests (`tests/test_*.js` plus `tests/halfboard_validate.js`) and the
  shared harness `tests/nc124_world.js` (JS 35/35 runnable tests). The
  harness is loaded by the JS tests and is not run on its own. They run
  offline without a device: `python3 <test.py>` and `node <test.js>`.
  Requirements: `node` for JS, `openssl` for TLS/CA tests, and Chromium
  (or `CHROMIUM`) for the six browser suites (`halfboard_validate.js`,
  `test_fb_embed.js`, `test_filebrowser_coreipc.js`,
  `test_filebrowser_listdir.js`, `test_filebrowser_mounts.js`,
  `test_object_browser.js`). Coverage includes pwn preflight/
  supervisor/phase/pagestate/no-automation/recovery, boringfail TLS and
  embedded chain, setup/CA bootstrap/pmd resolution and `--check`, manual
  guided mode, w18 status view and hold repair, native-call offsets/rows/UI/
  gate analysis, and launcher/File Browser/CoreIPC/blob/sys_extras and chain
  contract tests. Some Python tests print `SKIP` lines for development-only
  inputs (internal research artifacts and dev-only helper scripts or tools
  not included in this release); those checks are optional. Full run:
  Python 24/24 pass, JS 35/35 pass.

---

## 4. Native-call offset tables, provenance, and attack surface

### 4.1 Per-build device offset tables

- **4.1.1 Device offset notes** — per-chip
  slot tables: A19 Pro 24A446 reference (7 libsqlite3 consumers at
  `0x1e84fc308…`; 18 containermanager producers slab `0x271425d80`, `_close
  0x271425f50`, relative offsets; pivot `0x1eb3a9358 -> 0x1a35342a8`);
  A19 Pro 24A437 (`libsystem_kernel __TEXT -0x1000`, containermanager
  `__AUTH -0x3FF0` to `0x271421d90`, pivot `-0x50` to `0x1eb3a9308 ->
  0x1a353425c`, `.25` unloaded tail `-0x10`); A20 24B156 `_x1` caches,
  new bases; cross-build deltas; same-build two-model slot tables identical
  (not byte-identical files); relative slab layout invariant; runtime detect
  model→chip→table, self-check `bit63=1, bit62=0, low32 == target -
  0x180000000`; readability caveat (`.54` readable-but-unproven, `.25`
  key-DA unmapped/dangerous).
- **4.1.2 Device offset table** — 306-row TSV cross-check
  used to derive the tables; it exists in the development-only offset-notes
  archive (32 KB) and is not shipped in this release.
- **4.1.3 Escalation survey** — 143-qword
  `libsystem_containermanager __AUTH` seam table (122 key-IA/div-0
  callable, 21 diversity-1); 122 targets distribution; no named bulk
  `x0=&ut` writers; `_writev` is the bulk read (`writev(fd, iovec, 1)` with
  iovec at `x1=*(ut+0x10)`, iovcnt=`x2=1`); `_stat`/`_fstat` controlled
  8-byte write via `st_size +0x60`; `_opendir`/`_filesec_init` low-32 heap
  leak via site A; `_fts_open` pointer deref; site register table (x1 from
  UText at N/C, x2 never from UText); Mach closed; `_mmap` slot exists but
  arity-closed; escalation ladder R1–R8; T0–T8 test recipes and T8
  pointer-leak caution; Appendix A all 143 slots.
- **4.1.4 Grapes writev notes** —
  Grapes iPhone99,11 24A446 cache byte-identical to Lemon `.54`/`.25`;
  `_writev` slot `0x27143cbf8 -> 0x237eff2c0`; T0 passed `st2=2` with
  PAC16 `0x2d62`; `_write`/`_stat64`/`_opendir`/`_filesec_init` controls
  also `st2=2`; S=0; offline simulation bugs/fixes; row verdicts.
- **4.1.5 Native-call target notes** — callable
  pool 3,044 reusable slots / 1,867 distinct functions; UTextFuncs table at
  `pf=0x1ea09d830` `tableSize=0x70`: `clone`+0x10, `nativeLength`+0x18,
  `access`+0x20 (`0x18f53d864`), `extract`+0x28, `replace/copy/
  mapOffsetToNative/mapNativeIndexToUTF16` NULL (+0x48 is why Site A needs
  forged table), `close`+0x50; `__AUTH_CONST` vtable pointers mostly
  address-diversified, only 3,044 IA/div-0/addrDiv-0; `objc_msgSend` key DA
  object-diversified; `write64Any` zero-double drop (`+0.0`/`-0.0`) and
  nonzero workaround.
- **4.1.6 Guava native-call notes** — Guava
  24A437 cache byte-identical to extracted 24A437/18,4 stock cache; slots:
  producer slab `0x271421d90`, `_open 0x2714220c8`, `_openat 0x2714220d8`,
  `_stat64 0x271422168`, `_write 0x271422190`, `_writev 0x271422198`,
  `_close 0x271421f60`, `_dup 0x271421f88`, `_lseek 0x271422088`, `_mkstemp
  0x2714220b8`; consumers unchanged; pivot `0x1eb3a9308 -> 0x1a353425c`;
  resolve/detect VM profile; device marker did not land (style resolver
  losing draw).
- **4.1.7 Olive fd-sweep notes** — Olive
  iPad17,1 24A446 cache is not Lemon's; same mapping shape but different
  content; slots re-derived from Olive's own cache: every key fd slot moved
  `-0x4000` (pivot `0x1eb3a5358`, `_fstat64 0x1e84f8320`, `_stat64
  0x1e84f8308`, `_read 0x1e84f8368`, print-chain callees unchanged); `_open`/
  `_close`/`_write` no key-IA slot in `.25`; landing blocked `D=0x0`
  (`pageY=0`), 9 docs/8 D=0 across 2 boots; pageY→clientX swap failed.
- **4.1.8 Lemon subcache-shift notes** — Lemon guest `.54` real
  layout; 8 mappings with different base deltas
  `0/+0x4000/+0xC000/+0x18000/+0x2C000`; one image five segments five
  deltas; containermanager `__AUTH` +0x16A70 to `0x27143c7f0`; 12 fd
  producer slots (`_open 0x27143cb28`, `_openat 0x27143cb38`, `_mkstemp
  0x27143cb18`, `_close 0x27143c9c0`, `_write 0x27143cbf0`, etc.); `_dup2`
  no key-IA slot; slab live and signed, PAC per-renderer; `_open` site N
  dispatch: `x0=&ut` path, `x1=[ut+0x10]` flags, `x2=1` mode; `/tmp` is
  symlink to the device's private var tmp directory; file creation/write/fd classification
  measured; open items (return discarded, chosen byte string via writev,
  15-byte path cap, PAC per renderer).

### 4.2 Guest-specific tables and slot derivations

- **4.2.1 Air native-call run notes** — module drives Lemon end-to-end: 5 landed docs, 36/36 rows;
  file-I/O round-trip reproduced (50,994 / 74,422 bytes of 0x5a, perm 600);
  marker demo `/tmp/afr-bc0de1` created at 09:10:34Z with `st_mode=0x8000`,
  `st_size=0`, `st_ino=0x64f55`, `st_birthtime=0x6b1fb28a`; known-name
  marker uses `_open` (mode 000) not `_mkstemp` (requires XXXXXX, mode 600);
  module fixes (`detect` VM name, Lemon `_mkstemp`, page-row emitter,
  `_base_writes` `ut+0x70=1`).
- **4.2.2 Native-call syscall-proof notes** — `_stat64` through site N, no pivot: slot
  `0x1e84fc308` live `0x3a59800237efe83c`, target `0x237efe83c`, S=0; site N
  contract `x0=&ut`, `x1=[ut+0x10]`, `x2=1`, `cbz w0`; planted qwords exact
  (`ut+0x00` path, `ut+0x10` buffer, `ut+0x18=0x0001000000000000`,
  `ut+0x20=1`, `ut+0x28=0x8000000100000000`, `ut+0x30` chunk, `ut+0x38=Tb`,
  `ut+0x70=1`, `Tb+0x20` callee, `Tb+0x48` nativeLength); `write64Any`
  drops zero doubles; measured rows `/etc/hosts` size 213 mode 0x81a4 ino
  0x83353, `/etc` 512, `/` ino 2, control untouched; `struct stat64` layout
  `st_mode +0x04`, `st_nlink +0x06`, `st_ino +0x08`, `st_size +0x60`,
  size `0x90`; `st_blocks`/`st_blksize` 0 unexplained; limits and next
  steps; `_open` side effect, `_getcwd`, `_gettimeofday`, `_access`.
- **4.2.3 File-I/O round-trip notes** — write→read round-trip proven (`_mkstemp`
  path rewritten in buffer, `_write` via pivot 0x5a, reopen O_RDONLY,
  `_read` one byte back, host pull 23,063 bytes); pivot reopens 34-byte
  long path (104,342 bytes 0x42); RUN 1 negative because `_open` mode 000
  (x2=1) not root; `_mkstemp` mode 0600 first return-value channel; writable
  device `/tmp` and its private var tmp target are the same dir, `/etc` refused, `/private/tmp` ENOENT, `/dev`
  refused; hard limits count=1, mode=1, fd inferred, no w0 channel, open
  burns fd table (~250), pivot eats x3 (4-arg closed); `_writev` unlock.

### 4.3 Weaponization, PAC, and Mach/XPC surface

- **4.3.1 Mach/XPC surface notes** — PAC rule: `braaz` authenticates IA/0/0; import cells
  key IA/0/0 callable, DA/div≠0 no, JIT/host-function no, C++ vtable only as
  consistent pair, ObjC unknown; target classes (a)–(g); arbitrary native
  call realism ranking; gadget classes G1–G7 (G1 loads/calls pointer proven,
  G2 context restore, G3 protection/JIT, G4 Mach/XPC/bootstrap, G5 allocator,
  G6 unbounded copy, G7 spawn); DOM wrapper `m_wrapped` plain pointer
  inferred, vtable pair signed.
- **4.3.2 Weaponization follow-up** — full-cache census 11,796,784 auth fixups / 147,881 callable
  slots / 101,207 unique targets; G1 770, G2 empty, G3 only `_mmap`, G4
  XPC leads, G5 `_free` 36/`_malloc` 25, G6 empty, G7 `_os_variant_*` only;
  WZ-2 harvest/call probe gates (env, build/slide, slot decode, readback,
  session, plant, return 501) and scan scope; WZ-3 static answer: `m_wrapped`
  plain at `jsNode_nodeValue` `ldr x0,[x1,#0x18]`; vptr `pacda` with object
  address discriminator, entries signed per entry/vtable address; NO for
  relocated pair; probe stages X0/X3/X1/X2.
- **4.3.3 Live PAC probe notes** — live
  Air probes: live PAC bits overwrite offline fields, only 39-bit masked VA
  and exact offline slot decidable; `_stat64/_geteuid/pivot/_getgid/_getegid/
  _getuid` live qwords table; WZ-2 repo probe fails closed on live PAC;
  adapted live probe 4/4 hits and `_getgid` call sink 501 `ok:1`; WZ-3
  X0/X3 confirmed (`m_wrapped` 0x18, same-class vtable agreement, swap
  works), X1 blocked by read memoization/m_data unreadable, static NO stands.

### 4.4 Additional syscall rows and IPSW pulls

- **4.4.1 Eval-socket and syscall attachment notes** — eval socket design (`<run>/eval/ctl.sock`,
  JSON-lines, same WebDriver session, hold only, no second WebInspector);
  row review: `_openat` descent fails EISDIR (`x2=1` O_WRONLY), opendir/
  readdir site A 32-bit sink, mmap x3–x5; Table A libsqlite3 Air cells
  (delta 0) and Table B containermanager Air cells (`-0x3ff0`); recipes for
  `/etc/hosts` stat/content read, `_access`, identity, `_getcwd`, paths,
  `chmod/unlink/mkdir/rmdir`, `mmap/munmap/readlink`; call-shape pitfalls
  table (x2=1, pivot x3 callee, site N discards w0, site A 32-bit sink,
  `V(u+0x10)` grows header at `u+8` / terminator clobber, R(addr) needs
  IndexingHeader at addr-8, one next()=k calls, fresh iterator, 2048 B row
  cap, path ≤15 B); beacon verdict decoding `st2` and early-abort codes.
- **4.4.2 Syscall surface notes** — Air table 13 slots vs 28 resolvable; slot additions
  `_getuid/_getgid/_getegid` etc; no portable slot for `_getpid/_getentropy/
  _pipe/_socket/_connect/_dup2/_posix_spawn/_fork/_execve/_setuid/_task_info/
  _mach_msg/_mprotect/_sysctl`; no generic svc gadget; sandbox deny default
  broad file-read, writable only appex tmp + extensions, no socket/connect;
  per-segment address deltas table; syscall gadget numbers (`mov x16,#...`).
- **4.4.3 Stat failure diagnostics Answers/Q1–Q4** —
  path terminator destroyed by next `V(u+0x10,...)` writing header at `u+8`
  (`publicLength:=1`), observed path `"/tmp/afr\x01"`; `cnt` is
  `chunkOffset` not `_open` return; site A only stores w0; `/tmp` not
  writable from WebContent (only appex container tmp + granted extensions);
  `write64Any(0)` zero-write caveat; recommended terminator fix/diagnostics.
- **4.4.4 IPSW pull notes** —
  selective IPSW dyld pulls; A20 24A446/24A437/24B156 27/27 census rows;
  `iPhone18,5_27.0_24A437` table 51 slots/48 measured; A19/A19 Pro same
  key-0 surface; per-chip deltas; add-only specs under
  `native-call/device-offsets/specs/`; remaining gaps.

---
