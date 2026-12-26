#!/usr/bin/env python3
"""test_ui.py -- offline checks for the on-device evidence log panel.

    python3 native-call/test_ui.py [--demo <out.html>]

What is asserted, none of it on a device:

  1. the generated script parses (`node --check`) and carries the panel
     markers -- and carries *no* interaction: no buttons, no inputs, no event
     listeners, no new global API object, no navigation, no extra timer;
  2. the DOM is only touched after the row run: the file's first `document.`
     is inside the panel section, and a stub page that runs the glue creates
     no node at all until the `/pl/restored` beacon fires;
  3. on the two paths a stub page can walk without the primitives -- a page
     that never reached READY (`nc/notready`) and a page with no
     read64Any/write64Any/addrof (`nc/noapi`) -- the beacon tags and payloads
     are the ones the pwn always saw, the panel is built anyway, and it says
     why the run stopped;
  4. on a stub page with the *real* guard chain and the *real* row loop but
     canned verdict strings, the whole log renders: `CHAIN COMPLETED`, the
     five rows with call/raw return/decoded return/fields, `0x1f5 = 501`, the
     open row's chunkOffset counter (never an fd), the stat rows' real
     birthtime, and the footer that names the existing globals;
  5. the UText/pFuncs side of the slide (`nc/slide`) under the shapes the
     device has shown (RESEARCH.md §1.6.5): the embedded form, the segments
     cell when the iterator cell's +0x10 is empty (`it0`), the POINTER form of
     fText (`ptrut`), a UText that moved inside the RBBI (found only by the
     bounded scan, `magic2`), a pFuncs with no magic (`pfonly`, fail closed at
     `nc/gatemagic`), and the nc43a shape (no chain, no UText: `nofind`).

`--demo <path>` also writes the panel's real DOM + CSS with the canned data, so
the layout can be looked at on the Mac at phone width (420 pt) without a
device.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import airpage   # noqa: E402
import offsets   # noqa: E402

FAIL = 0
PANEL_MARK = "the on-device evidence panel"
TMPROOT = tempfile.gettempdir()


def check(cond, msg):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAIL += 1


SHIM = r"""
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[2], "utf8");
const mode = process.argv[3] || "notready";
/* argv[5] = "noreplace": model an engine without Element.replaceChildren, so
   the attach fallback (detach child by child, then append) is exercised too. */
const NOREPLACE = process.argv[5] === "noreplace";

const created = [];                 /* every element the glue created */
function El(tag, host) {            /* host=true: the stub page's own nodes */
  const e = {
    tagName: String(tag).toUpperCase(), className: "", id: "", style: {},
    styleAttr: "", children: [], parentNode: null, _text: "", _ev: {},
    appendChild: function (c) {
      if (c.parentNode) {
        var i = c.parentNode.children.indexOf(c);
        if (i >= 0) c.parentNode.children.splice(i, 1);
      }
      this.children.push(c); c.parentNode = this; return c;
    },
    removeChild: function (c) {
      var i = this.children.indexOf(c);
      if (i >= 0) this.children.splice(i, 1);
      c.parentNode = null; return c;
    },
    replaceChildren: function () {
      var i;
      for (i = 0; i < this.children.length; i++) this.children[i].parentNode = null;
      this.children = [];
      for (i = 0; i < arguments.length; i++) this.appendChild(arguments[i]);
      return this;
    },
    setAttribute: function (k, v) {
      if (k === "style") { this.styleAttr = String(v); return; }
      this[k] = v;
    },
    addEventListener: function (t, f) {
      listeners++;
      this._ev[t] = f;
    }
  };
  if (NOREPLACE) e.replaceChildren = undefined;   /* exercise the fallback path */
  Object.defineProperty(e, "childNodes", {
    get: function () { return this.children; }
  });
  Object.defineProperty(e, "textContent", {
    get: function () { return this._text; },
    set: function (v) { this._text = String(v); this.children = []; }
  });
  if (!host) created.push(e);
  return e;
}
function allText(n, out) {
  out = out || [];
  if (n._text) out.push(n._text);
  for (var i = 0; i < n.children.length; i++) allText(n.children[i], out);
  return out;
}
function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function toHTML(n) {
  var tag = n.tagName.toLowerCase(), attrs = "", inner = n._text ? esc(n._text) : "", i;
  if (n.id) attrs += ' id="' + esc(n.id) + '"';
  if (n.className) attrs += ' class="' + esc(n.className) + '"';
  if (n.styleAttr) attrs += ' style="' + esc(n.styleAttr) + '"';
  for (i = 0; i < n.children.length; i++) inner += toHTML(n.children[i]);
  return "<" + tag + attrs + ">" + inner + "</" + tag + ">";
}
function countStyled(n) {
  var i, c = n.styleAttr ? 1 : 0;
  for (i = 0; i < n.children.length; i++) c += countStyled(n.children[i]);
  return c;
}
const html = El("html", true), body = El("body", true), head = El("head", true);
html.appendChild(body); html.appendChild(head);
const document = {
  createElement: El, body: body, head: head, documentElement: html,
  createTextNode: function (t) { const e = El("text"); e._text = String(t); return e; }
};
const beacons = [], nodesAt = [];
let listeners = 0;
/* argv[4]: the query string the page was loaded with ("?show=1" opts in). */
const win = {
  w18status: "pre-plant", w18ready: false,
  /* QEND() queues this after the terminal /budget boundary; the glue wraps it
     once arm() runs (see ncHalfboard in airpage.py). */
  __ncFbBoot: function () { win.__fbBootRuns = (win.__fbBootRuns || 0) + 1; },
  location: { search: process.argv[4] || "" }
};
/* the plain stub: a beacon that does NOT call back into the glue.  Only the
   nc37 arm() wrapper can see /pl/restored through this one (the fallback path). */
win.beacon = function (tag, text) {
  beacons.push([tag, String(text)]); nodesAt.push(created.length); return true;
};
/* the page-like beacon (mode "page"): serves its bytes, THEN calls the glue's
   hook, exactly like w18-gcquiet4-gck-quiet2-pq.html's beacon() after nc38. */
function pageBeacon(tag, text) {
  beacons.push([tag, String(text)]); nodesAt.push(created.length);
  var f = win.__ncBeacon;
  if (typeof f === "function") { try { f(tag, text); } catch (e) {} }
  return true;
}
const timers = [];
const sandbox = {
  window: win, document: document,
  performance: { now: function () { return 1.5; } },
  setTimeout: function (f, ms) { timers.push([f, ms]); return timers.length; },
  clearTimeout: function () {}, console: console,
  JSON: JSON, Math: Math, Date: Date, BigInt: BigInt, Intl: Intl,
  Number: Number, String: String, Object: Object, Array: Array,
  Error: Error, RegExp: RegExp, Boolean: Boolean
};
vm.createContext(sandbox);
vm.runInContext(src, sandbox, { filename: "nc-native.js" });

/* mode "page": WebKit kept the page's own `function beacon` binding no matter
   what arm() assigned to window.beacon -- that is exactly nc37a (the chain
   landed, zero nc/* beacons arrived).  Model it: drop arm()'s wrapper and let
   the page call its own declaration, which now calls __ncBeacon itself. */
const wrappedAtLoad = !!(win.beacon && win.beacon.__ncwrap);
const isPage = (mode === "page" || mode === "pagefull");
if (isPage) { win.beacon = pageBeacon; }

const out = {
  mode: mode, beaconsBefore: beacons.slice(),
  bodyKidsBefore: body.children.length, headKidsBefore: head.children.length,
  timers: timers.length, listenersBefore: listeners,
  hasUi: Object.prototype.hasOwnProperty.call(win, "w18ui"),
  hasNc: !!win.__nc, hasHook: typeof win.__ncBeacon === "function",
  wrapped: wrappedAtLoad
};

if (mode === "noapi") { win.w18ready = true; win.w18status = "ready"; }

/* "full"/"pagefull"/"late": the real guard chain and the real row loop, with a
   *modelled* fake window: XA/Hbuf/evCell as the install published them, the
   nc38a header clobber (0x20001 at XA-8), a retarget-based memory map, the
   slid _stat64/_geteuid slots plus the svc stub, and the UText/pFuncs chain.
   The row *bodies* are canned verdict strings, so everything the panel and the
   gates do -- heal, addrof self-check, slide confirmation, glue gate, RR/RT
   capture, decode, meaning, judge -- is the code the device runs. */

/* the per-build static pFuncs the generator emits (airpage.PF_STATIC); the
   Python side asserts the generated table carries exactly this value. */
var PFS = 0x1ea09d820n;
var SLIDE = 0x12340000n;                    /* 16 KiB aligned, < 0x20000000 */
/* "misalign": the live pFuncs is not 8-aligned, so it cannot propose a slide
   at all -- and the +-16 rung sweep must NOT run (it is a read surface). */
var PF = PFS + SLIDE + (mode === "misalign" ? 4n : 0n);
/* BI/TB live above 4 GiB, like every JSC heap pointer on the device: the glue
   refuses to READ a qword below 0x100000000 (a small integer is not a pointer),
   so a low stub address would silently make the UText chains untestable. */
var XA = 0x10fa3fa30n, HB = 0x113934248n, EVC = 0x10f474ac8n;
var S64 = 0x1e84fc308n, T64 = 0x237efd83cn;
var SEG = 0x1e84fc4a0n, TEG = 0x237efdb18n;
var PAC = 0x2d62800000000000n, BI = 0x160000000n, TB = 0x1700100n;
var PUB = 0x20000000, HDR = 0x2000000020000000n;
/* the fText POINTER form: [BI+0x88] is a pointer to the UText ("ptrut") */
var UT = 0x164000000n;

var pageNode = null;
if (mode === "full" || mode === "pagefull" || mode === "late" ||
    mode === "nowin" || mode === "noslide" || mode === "grow" ||
    mode === "misalign" || mode === "stubnull" || mode === "euddiff" ||
    mode === "rung3" || mode === "it0" || mode === "ptrut" ||
    mode === "magic2" || mode === "pfonly" || mode === "nofind") {
  win.w18ready = true; win.w18status = "ready";
  var mem = new Map();
  mem.set(XA - 8n, 0x0000000000020001n);        /* the nc38a clobber: pub=131073 */
  /* "grow": nothing below XA-8 looks like an IndexingHeader, so the verified
     ladder has no rung to stand on (the pre-nc42 glue would have planted
     anyway and let JSC grow V's butterfly). */
  if (mode !== "grow" && mode !== "rung3") {
    mem.set(XA - 16n, 0x0000000400000001n);    /* the one plausible starter */
  }
  /* "rung3": only XA-32 opens a rung, so the ladder must enter at k=3 and
     plant XA-24 -> XA-16 -> XA-8, verifying each one. */
  if (mode === "rung3") mem.set(XA - 32n, 0x0000000400000001n);
  /* "noslide": the slot at slot+SLIDE holds something else, so S cannot be
     confirmed and the glue must refuse to plant anything. */
  mem.set(S64 + SLIDE, mode === "noslide" ? 0x1111n : (PAC | (T64 + SLIDE)));
  mem.set(SEG + SLIDE, PAC | (TEG + SLIDE));    /* the live _geteuid slot */
  mem.set(TEG + SLIDE, 0xd4001001d2800330n);    /* mov x16,#0x19 ; svc #0x80 */
  /* the UText, in the forms the device has shown:
       full/pagefull/...   EMBEDDED at bi+0x88 (the 24A446 proof)
       "ptrut"             [bi+0x88] is a POINTER to it (the static form)
       "magic2"            the UText moved to bi+0x98 (scan-only)
       "pfonly"            a cache-range qword at bi+0x98 but no magic at all
       "nofind"            no chain and no UText anywhere (the nc43a shape)
       "it0"               the iterator cell's +0x10 is 0; segments still works */
  if (mode === "ptrut") {
    mem.set(BI + 0x88n, UT);
    mem.set(UT, 0x345ad82cn);
    mem.set(UT + 0x38n, PF);
  } else if (mode === "magic2") {
    mem.set(BI + 0x98n, 0x345ad82cn);
    mem.set(BI + 0xd0n, PF);
  } else if (mode === "pfonly") {
    mem.set(BI + 0x98n, PF);
  } else if (mode !== "nofind") {
    mem.set(BI + 0x88n, 0x345ad82cn);           /* UText magic */
    mem.set(BI + 0xc0n, PF);                    /* pFuncs at ut+0x38 */
  }
  var F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  function toD(q) { U8[0] = BigInt(q); return F8[0]; }
  function memGet(a) {
    /* "stubnull": the qword at the callee target cannot be read at all.  The
       pre-nc42 gate treated that as a pass (stub !== null && stub !== STUB). */
    if (mode === "stubnull" && a === TEG + SLIDE) return null;
    if (mem.has(a)) return mem.get(a);
    /* "nofind": neither chain's +0x10 holds anything on this boot */
    if (mode === "nofind" && (a & 0xfffn) === 0x10n) return 0n;
    /* "it0": the two ITERATOR cells (+0x902000, +0x903000) have no RBBI at
       +0x10; the two SEGMENTS cells still do */
    if (mode === "it0" && (a === 0x902010n || a === 0x903010n)) return 0n;
    if ((a & 0xfffn) === 8n) return TB;         /* cell + 0x08 (butterfly) */
    if ((a & 0xfffn) === 0x10n) return BI;      /* cell + 0x10 (RBBI) */
    return 0n;
  }
  function plausibleHdr(h) {
    return h != null && (h >> 32n) >= 1n && (h & 0xffffffffn) >= 1n;
  }
  var cells = new Map(), nextCell = 0x900000n, cur = null;
  function rawcell(o) {
    if (!cells.has(o)) { cells.set(o, nextCell); nextCell += 0x1000n; }
    return cells.get(o);
  }
  win.__EV = { ev: 1 };
  cells.set(win.__EV, EVC);                     /* w18info.evCell, published */
  win.__ARR = { length: 131073 };               /* the clobbered header's pub */
  Object.defineProperty(win.__ARR, "0", {
    get: function () { return (cur === null) ? undefined : toD(memGet(cur)); }
  });
  win.__H = {};
  Object.defineProperty(win.__H, "0", {
    set: function (o) { mem.set(HB, rawcell(o)); }
  });
  win.w18info = { base: "0x10fa3fa30", Hbuf: "0x113934248",
                  evCell: "0x10f474ac8" };
  /* the trace: every retarget (`rawR`, the out-of-window read) and every
     read64Any, in order -- so the tests can prove *which* addresses the glue
     touched and in what order (no static slot read, pf before any slot).
     `grown` records the stores that landed in a grown butterfly instead. */
  var trace = [], grown = [];
  function tr(kind, a) { trace.push([kind, String(a)]); }
  win.retarget = function (a) {
    if (typeof a !== "bigint") return false;
    tr("r", a);
    cur = a; return true;
  };
  win.restorePtr = function () { cur = null; return true; };
  win.read64Any = function (a) {
    if (typeof a !== "bigint") return null;
    tr("R", a);
    return memGet(a);
  };
  win.write64Any = function (a, q) {
    if (typeof a !== "bigint") return false;
    if (a === XA - 8n && mode === "nowin") return false;   /* unplantable */
    tr("w", a);
    /* an element-0 store goes THROUGH the IndexingHeader at a-8.  If that
       word cannot be a header, JSC grows V's butterfly and the store lands in
       the new buffer while write64Any still returns true -- the nc38a defect. */
    if (!plausibleHdr(memGet(a - 8n))) { grown.push(String(a)); return true; }
    mem.set(a, BigInt(q));
    /* the header at XA-8 IS ARR's IndexingHeader: JSC reads its publicLength
       back as ARR.length (that is how the glue verifies the re-plant) */
    if (a === XA - 8n) win.__ARR.length = Number(BigInt(q) & 0xffffffffn);
    return true;
  };
  win.addrof = function (o) {
    /* prims' addrof ends in the page read64 closure: dead while the header is
       not the planted one, exactly as /pl/gckarr_ad showed on the Air */
    if (win.__ARR.length !== PUB) return null;
    return rawcell(o);
  };
  /* "euddiff": the low 32 bits of the sink DISAGREE with the qword (of=0 vs
     ofq=0x1f5), so the summary must keep `ret32` -- de-duplication may only
     drop an identical second reading. */
  /* ofq = the FULL ut+0x28 qword (its high half is chunkLength 0x258,
     never return data); of = the low-32 verdict.  The w0-group dedup books
     ret=of first and adds ofq64 only on disagreement. */
  var euidRow = mode === "euddiff"
    ? '{"v":"euid:2:2:0:1f5:0:0x25800000000:0:345ad82c:1:258:0:1:345ad82c:1:258:0:1:n:n::"}'
    : '{"v":"euid:2:1:0:0:1f5:0x258000001f5:c0000000:345ad82c:1:258:0:1:345ad82c:1:258:0:1:n:n::"}';
  /* the nc122 identity rows: the euid verdict with the tag swapped (same
     22 fields, same 0x1f5 = 501 sink) */
  var idRow = function (tag) {
    return '{"v":"' + tag + ':2:1:0:0:1f5:0x258000001f5:c0000000:345ad82c:1:258:0:1:'
      + '345ad82c:1:258:0:1:n:n::"}';
  };
  var canned = [
    '{"v":"st:2:0x80200001b7efd83c:8020:2:0x80200001b7efeb18:8020:"}',
    /* the stat rows now read /etc/hosts (read-allowed in the sandbox): CH=1
       with real fields is the expected verdict on BOTH, and every direct-mode
       row reports t8 = the full ut+8 qword post-trigger (RESEARCH.md §4.4.3 Q4).
       /etc/hosts plants u+0 = 0x736f682f6374652f and u+8 = 0x7374. */
    '{"v":"rc4_ls0:2:1:1700000000:1700000100:213:81a4:501:501:20251114T221320Z:20251114T221340Z:0x7374:"}',
    '{"v":"rc4_op:2:/tmp/afr:3:0x100:"}',
    '{"v":"rc4_ls1:2:1:1700000000:1700000100:213:81a4:501:501:20251114T221320Z:20251114T221340Z:0x7374:"}',
    euidRow,
    idRow("id_e2"), idRow("id_u"), idRow("id_g"), idRow("id_eg"),
    /* the nc122 hs batch: stat + open(O_CLOEXEC) + the fd scan (bounded
       burst, every match named), then the captured bytes + close-all */
    '{"v":"hs1:0x10000001d:28/28:6:3:"}',
    '{"v":"hs2:3:28/28/28/28/28/28/28/28:3132333435363738:6:"}',
    '{"v":"cw:/System/Cryptexes/OS/System/Libr"}',
    /* the nc122 ur batch: /dev/urandom fd + the captured bytes */
    '{"v":"ur1:0x1000000f:0x3000002:28/28:3:"}',
    '{"v":"ur2:3:28/28/28/28:a7f30b11:3:"}',
    /* the nc122 ac batch (LAST in the page order), REBUILT per
       RESEARCH.md §4.4.1: the containing-shape rows were VACUOUS (every site-A
       store of _access's w0 is immediately overwritten by
       ucstrTextAccess's negative-index branch storing 0 -- 18f53d9f0 --
       of=0xffffffff unreachable).  The rebuilt family: clone-first
       first() rows (no tail -> the sink IS the callee's w0; lean 9-field
       verdict) for F_OK, pivot _open capability rows for the modes. */
    /* ac_cf: _access('/etc/hosts', F_OK) = 0 via first() */
    '{"v":"ac_cf:2:1:1:100:0:0x8000000100000000:c0000000:"}',
    /* ac_cfd: _access('/etc/n122-nope', F_OK) = -1 (ENOENT) -- THE CHANNEL
       PROOF: of=0xffffffff proves the first() sink carries real returns */
    '{"v":"ac_cfd:2:1:1:100:ffffffff:0x80000001ffffffff:c0000000:"}',
    /* acw_hw: W_OK open on the root-owned 0644 file -> DENIED ({e:nofd};
       Guava's answer is the discriminator) */
    '{"e":"nofd"}',
    /* acw_hx: O_EXEC open on a 0644 file -> DENIED (the mode proof) */
    '{"e":"nofd"}',
    /* acw_tw: the /private/tmp create -- Air DENIED; Guava books an ino */
    '{"e":"nofd"}',
    /* the SR6 batch (RESEARCH.md §4.4.2): lstat64 == stat64 on /etc/hosts
       (the same ino -- the sq-slab cell proof), readlink(/etc) -> the
       EINVAL honesty (a dir: the sentinel survived = linked:0 -- the x2=1
       pin means ONE byte is the most any readlink can capture), and the
       two /private/tmp writers Air DENIES (ms1's template survives
       UNRENDERED = ok:0 with the suffix intact; rn1's stat pair says the
       rename did not happen).  On Guava ms1/rn1 book the real names. */
    '{"v":"ls1:81a4:0x10000001d:28/28:"}',
    '{"v":"rd1:0:(none):28/28:"}',
    '{"v":"ms1:0:n:28/28:"}',
    '{"v":"rn1:0x0:0:28/28/28:"}'
  ];
  for (var r = 0; r < canned.length; r++) {
    (function (r) {
      win.__nc.rows[r][1] = function () { return canned[r]; };
    })(r);
  }
  /* nc42: the page writes its repair proof (window.__rep) on the iso path,
     after the rep2d flush and before y0/y1.  The panel's attach gate reads
     it.  Its `p` is the number of documents the repair patched. */
  win.__rep = { p: 1, win: 3, heal: 1, b: "0x1", pw: "0x2", pr: "0x3",
                pu: "0x4", R: "0x5", arr: "0x10fa3fa30", barr: "0x113934248",
                xa: "0x10fa3fa30", n: 2 };
  /* isoQuiesce() (page:243-244) leaves <html> display:none: the attach must
     lift it only after the body has been replaced by the panel */
  html.style.display = "none";
  /* the page's own DOM: the attach detaches it (body.replaceChildren) */
  pageNode = El("div", true); pageNode.id = "gc-frames";
  body.appendChild(pageNode);
}
/* the page's landing, as w18-gcquiet4-gck-quiet2-pq.html emits it: /pl/arr,
   then the restore, then /pl/restored -- all in ONE synchronous task.  The
   panel's queued task can only run after this returns, i.e. after QEND(). */
win.beacon(mode === "late" ? "RUNNC/pl/restored" : "RUNNC/pl/arr",
           '{"Barr":"0x1","v":"0x1"}');
if (mode !== "late") {
  win.beacon("RUNNC/pl/restored", '{"Barr":"0x1","v":"0x1"}');
}
/* the event-loop turn after the landing: run the zero-delay task(s) the glue
   queued (the panel's, when show=1) */
var timerErr = null, timerRuns = 0;
while (timers.length && timerRuns < 8) {
  var tt = timers.shift();
  timerRuns++;
  try { if (typeof tt[0] === "function") tt[0](); }
  catch (e) { timerErr = String(e && e.stack || e); }
}

out.beacons = beacons.slice();
out.nodesAt = nodesAt.slice();
out.trace = (typeof trace === "undefined") ? [] : trace;
out.grown = (typeof grown === "undefined") ? [] : grown;
out.bodyKidsAfter = body.children.length;
out.headKidsAfter = head.children.length;
out.listenersAfter = listeners;
out.ids = body.children.map(function (c) { return c.id; });
out.pageNodeGone = (typeof pageNode === "undefined") ? null
  : !body.children.some(function (c) { return c === pageNode; });
const panel = created.filter(function (c) { return c.id === "w18ui"; })[0];
out.panel = panel ? allText(panel).join(" | ") : null;
out.panelKids = panel ? panel.children.length : 0;
out.created = created.length;
out.attached = !!(panel && body.children.indexOf(panel) >= 0);
out.styled = panel ? countStyled(panel) : 0;
out.styleEls = created.filter(function (c) { return c.tagName === "STYLE"; }).length;
out.panelHasRootStyle = !!(panel && panel.styleAttr &&
  panel.styleAttr.indexOf("position:fixed") === 0);
out.htmlDisplay = String(html.style.display || "");
out.timerRuns = timerRuns;
out.timerErr = timerErr;
/* QEND's post-completion path: __ncFbBoot mounts the Load Browser button and
   only then may the Halfboard injector be fetched.  Call it twice like a
   repeated QEND and assert one script load (the halfLoaded guard). */
try { win.__ncFbBoot(); win.__ncFbBoot(); } catch (e) {}
out.fbBootRuns = win.__fbBootRuns || 0;
out.halfScripts = head.children.filter(function (c) {
  return c.tagName === "SCRIPT" &&
    String(c.src || "").indexOf("/tools/halfboard_inject.js") === 0;
}).length;
if (mode === "full") {
  out.demo = { html: panel ? toHTML(panel) : "" };
}
// a second terminal beacon must not re-run the rows (armed is one-shot): it
// goes through the original beacon and nothing else is emitted
const n1 = beacons.length;
win.beacon(mode === "late" ? "RUNNC/pl/restored" : "RUNNC/pl/arr", "{}");
out.rearmed = beacons.slice(n1).filter(function (b) {
  return b[0].indexOf("nc/") === 0;
}).length;
out.secondCall = beacons.length - n1;

/* the Inspector's re-entry, on the landed page: runRow(0) is the read-only
   probe and stays callable; runRow(i>0) and run() must refuse (a second heal
   would retarget XA-8 and destroy Barr) until window.__ncUnsafe is set. */
if (win.__pg && win.__pg.g) {
  var gr = {};
  try { gr.r0 = String(win.__nc.runRow(0)); } catch (e) { gr.r0 = "x:" + e; }
  try { gr.r1 = String(win.__nc.runRow(1)); } catch (e) { gr.r1 = "x:" + e; }
  try { gr.run = String(win.__nc.run()); } catch (e) { gr.run = "x:" + e; }
  win.__ncUnsafe = true;
  try { gr.r1u = String(win.__nc.runRow(1)); } catch (e) { gr.r1u = "x:" + e; }
  win.__ncUnsafe = false;
  gr.beacons = beacons.length;
  out.guard = gr;
}
process.stdout.write(JSON.stringify(out));
"""


# ---- nc38: the page's own beacon(), extracted verbatim ---------------------
# The dispatcher and beacon0() are copied out of the HTML by their own markers
# and run in node against stubs, so the *page* half of the hook is executed, not
# just grepped: the hook must be called AFTER the beacon's bytes, it must not be
# able to lose or delay a beacon, and NCB null must be the old behaviour.
PAGE_SEL = ("var SBOK=0,SBFAIL=0,SBFETCH=0;", "/* nc25 (RESEARCH.md §2.1.6)")

PAGE_JS = r"""
const calls = [], imgs = [], sent = [], fetches = [];
function Image() { imgs.push(this); }
var navigator = { sendBeacon: function (u) { sent.push(u); return SBRET; } };
function fetch(u, o) { fetches.push([u, o]); return { catch: function () {} }; }
var SBRET = true;
__PAGE__
function hook(tag, text) { calls.push(tag + "|" + text); }
const out = {};
/* (a) default path: NCB null -> one Image, no hook, nothing else */
beacon("T/pl/restored", "x");
out.a_imgs = imgs.length; out.a_calls = calls.length;
/* (b) hook set -> the beacon is queued FIRST, the hook runs after it */
NCB = hook;
beacon("T/pl/restored", "y");
out.b_imgs = imgs.length; out.b_calls = calls.slice();
out.b_url = imgs[imgs.length - 1].src;
/* (c) a throwing hook cannot lose the beacon */
NCB = function () { throw new Error("boom"); };
let threw = null;
try { beacon("T/pl/restored", "z"); } catch (e) { threw = String(e); }
out.c_threw = threw; out.c_imgs = imgs.length;
/* (d) ISOND + sendBeacon true: sendBeacon, then the hook */
NCB = hook; ISOND = true; SBRET = true;
beacon("T/pl/restored", "s");
out.d_sent = sent.length; out.d_calls = calls.length; out.d_imgs = imgs.length;
/* (e) ISOND + sendBeacon false: the keepalive POST, then the hook, no queue */
SBRET = false;
beacon("T/pl/restored", "f");
out.e_fetch = fetches.length; out.e_calls = calls.length;
out.e_queue = BN; out.e_sbfail = SBFAIL; out.e_sbfetch = SBFETCH;
process.stdout.write(JSON.stringify(out));
"""


def page_checks() -> None:
    """Run the page's real beacon()/beacon0() against stubs (nc38 hook)."""
    html = (Path(__file__).resolve().parent.parent /
            "w18-gcquiet4-gck-quiet2-pq.html").read_text(encoding="utf-8")
    if PAGE_SEL[0] not in html or PAGE_SEL[1] not in html:
        check(False, "page beacon() found by its markers")
        return
    a = html.index(PAGE_SEL[0])
    b = html.index(PAGE_SEL[1], a)
    src = html[a:b]
    check("function beacon(tag,text){ beacon0(tag,text); if(NCB)" in src,
          "the page's beacon() calls the glue hook after beacon0()")
    check("var NCB=null;" in html, "NCB is declared null (default path)")
    check("NCB=(q.get('nc')==='1'&&typeof window.__ncBeacon==='function')"
          "?window.__ncBeacon:null;" in html,
          "NCB is bound only for ?nc=1 with the glue present")
    node = shutil.which("node")
    if not node:
        print("SKIP  page beacon() node checks (node not installed)")
        return
    tmp = tempfile.mkdtemp(prefix="ncui-", dir=TMPROOT)
    try:
        path = os.path.join(tmp, "pagebeacon.js")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("var ISOND=false, GCBUF=false, BQ=[], BN=0, BQDROP=0, "
                     "GQARM=false;\n" + PAGE_JS.replace("__PAGE__", src))
        p = subprocess.run([node, path], capture_output=True, text=True)
        if p.returncode != 0:
            check(False, "page beacon() runs in node:\n" + p.stderr.strip())
            return
        r = json.loads(p.stdout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check(r["a_imgs"] == 1 and r["a_calls"] == 0,
          "NCB null: the beacon is byte-for-byte the old one (%d Image, %d hook)"
          % (r["a_imgs"], r["a_calls"]))
    check(r["b_imgs"] == 2 and r["b_calls"] == ["T/pl/restored|y"],
          "NCB set: /pl/restored is queued first, then the hook runs")
    check(r["b_url"] == "/beacon/T%2Fpl%2Frestored?y",
          "the hook cannot change the beacon URL (%r)" % r["b_url"])
    check(r["c_threw"] is None and r["c_imgs"] == 3,
          "a throwing hook is swallowed and the beacon still goes out")
    check(r["d_sent"] == 1 and r["d_calls"] == 2 and r["d_imgs"] == 3,
          "ISOND + sendBeacon: sent, then the hook (no Image)")
    check(r["e_fetch"] == 1 and r["e_calls"] == 3,
          "ISOND + sendBeacon false: keepalive POST, then the hook")
    check(r["e_queue"] == 0 and r["e_sbfail"] == 1 and r["e_sbfetch"] == 1,
          "the nc37 fallback still never queues (%s)" % r)


def run_shim(js_path: str, mode: str, query: str = "?show=1",
             noreplace: bool = False) -> dict:
    """Run the generated glue against the stub page.

    `query` is the page URL's query string: `?show=1` is the panel's opt-in,
    and the empty string is the default (nothing built, nothing attached).
    """
    tmp = tempfile.mkdtemp(prefix="ncui-", dir=TMPROOT)
    try:
        shim = os.path.join(tmp, "shim.js")
        with open(shim, "w", encoding="utf-8") as fh:
            fh.write(SHIM)
        p = subprocess.run(["node", shim, js_path, mode, query,
                            "noreplace" if noreplace else ""],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit("node shim failed (%s):\n%s" % (p.returncode, p.stderr))
        return json.loads(p.stdout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# The demo page has no stylesheet of its own for the panel: every panel element
# carries an inline style attribute, exactly like the phone gets.  The one
# <style> below is the demo host's page reset, never part of the glue.
DEMO = ("<!doctype html>\n<html><head><meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<title>w18 native-call evidence panel (offline demo)</title>\n"
        "<style>html{display:block}html,body{margin:0;padding:0;background:#000}"
        "</style></head>\n<body>%s</body></html>\n")


def write_demo(js: str, out_path: str) -> None:
    """Render the panel with the canned full-path data to a standalone HTML."""
    tmp = tempfile.mkdtemp(prefix="ncui-", dir=TMPROOT)
    try:
        path = os.path.join(tmp, "nc-native.js")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(js)
        res = run_shim(path, "full")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    demo = res.get("demo") or {}
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(DEMO % demo.get("html", ""))
    print("wrote %s (%d bytes)" % (out_path, os.path.getsize(out_path)))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    demo_path = None
    if "--demo" in argv:
        i = argv.index("--demo")
        if i + 1 >= len(argv):
            raise SystemExit("--demo needs a path")
        demo_path = argv[i + 1]

    table = offsets.resolve("iPhone18,4", "24A437")
    js, seq = airpage.render(table)
    tags = [t for t, _ in seq]

    # ---- 1. the file itself ------------------------------------------------
    check("w18 native-call evidence" in js, "panel title present")
    check('root.id = "w18ui"' in js, "panel root built")
    check("window.w18ui" not in js, "no new global API object")
    check("window.__nc" in js, "window.__nc kept")
    at = js.find(PANEL_MARK)
    check(at > 0, "panel section comment present")
    first_dom = js.find("document.")
    check(first_dom > at,
          "no document.* before the panel section (first at %d, panel at %d)"
          % (first_dom, at))
    check(js.count("document.") == js[at:].count("document."),
          "every document.* use lives in the panel section (%d)"
          % js.count("document."))
    check('createElement("button")' not in js and 'createElement("input")' not in js,
          "no buttons or inputs")
    check("addEventListener" not in js, "no event listeners")
    check("location.reload" not in js and "location.href" not in js,
          "no navigation or reload in the glue")
    check("setInterval" not in js, "no interval timer")
    check(js.count("setTimeout") == 2,
          "two timers only: the arm() poll and the panel's queued task")
    check("(?:^|[?&])show=1" in js and "window.location" in js,
          "the panel is opt-in through ?show=1 (read, never navigated)")
    check("(?:^|[?&])halfauto=0" in js and "HALFAUTO" in js and
          "if (!HALFAUTO && !SYSEXTRAS)" in js,
          "auto-Halfboard is on by default; ?halfauto=0 opts out")
    check('createElement("style")' not in js and "appendChild(stl)" not in js,
          "no <style> element is ever created (SubQ advisory #2 item 1)")
    check('setAttribute("style"' in js and js.count('setAttribute("style"') >= 2,
          "panel elements carry INLINE style attributes instead")
    check("replaceChildren" in js,
          "the attach replaces the body's children (detaches the run DOM)")
    check('de.style.display === "none"' in js and 'de.style.display = "block"' in js,
          "the <html> display:none (page:244) is lifted only after the detach")
    check("function ui(" not in js and "ui(boom)" not in js,
          "the panel is out of the /pl/arr hook path (no ui() in runOnce)")
    check("function queueUI(" in js and "function buildUI(" in js and
          "function showUI(" in js and "function attachUI(" in js,
          "panel: queueUI -> showUI -> (proof) buildUI -> attachUI")
    check("function proof(" in js and "window.__rep" in js and
          "window.__pg" in js and "pg.g === 1" in js,
          "attach is gated on repair proof (__rep.p / __pg.g)")
    check("window.__ncUnsafe" in js and "restored" in js and
          "refused: the page restored" in js,
          "runRow/run refuse a re-heal on a restored page (__ncUnsafe escape)")

    # the row bodies and beacon call sites are what they always were
    for tag, row in seq:
        check(("window.beacon('nc/%s'" % tag) in row,
              "row %s still beacons nc/%s itself" % (tag, tag))
    check("bc(tag, p);" in js, "runOnce still reports each row through bc(tag, p)")
    check('bc("done", ROWS.length);' in js, "nc/done still sent last")

    # nc41: the hook tag, the heal, and the slide sources the tests model
    check('tag.slice(-7) === "/pl/arr"' in js,
          "the hook fires on /pl/arr (before the page's restore)")
    check('tag.slice(-12) === "/pl/restored"' in js,
          "the late /pl/restored fallback is still matched")
    check("addr: 0x1ea09d820n" in js,
          "the table carries the DERIVED 24A437 static pFuncs (0x1ea09d820)")
    check("DERIVED" in js and "24A446" in js,
          "the static pFuncs says where it came from")
    check("W(a, HDR)" in js and "0x2000000020000000n" in js,
          "the glue re-plants the 0x2000000020000000 IndexingHeader")
    check("window.retarget" in js and "window.restorePtr" in js,
          "the glue reads through the primitive's retarget path")

    tmp = tempfile.mkdtemp(prefix="ncui-", dir=TMPROOT)
    try:
        path = os.path.join(tmp, "nc-native.js")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(js)
        node = shutil.which("node")
        if not node:
            print("SKIP  node checks (node not installed)")
            print("\n%s" % ("PASS: file checks passed (node checks skipped)"
                            if not FAIL else "FAIL: %d check(s) failed" % FAIL))
            return 0 if not FAIL else 1
        p = subprocess.run([node, "--check", path], capture_output=True,
                           text=True)
        check(p.returncode == 0, "node --check nc-native.js%s"
              % ("" if p.returncode == 0 else "\n" + p.stderr.strip()))

        # ---- 2. nothing during the landing task; the panel waits ----------
        nt = run_shim(path, "notready")
        check(nt["bodyKidsBefore"] == 0 and nt["headKidsBefore"] == 0,
              "no DOM before the page's terminal beacon (body %d, head %d)"
              % (nt["bodyKidsBefore"], nt["headKidsBefore"]))
        check(nt["timers"] == 0, "no timer started at parse time")
        check(nt["listenersBefore"] == 0 and nt["listenersAfter"] == 0,
              "no event listener registered anywhere")
        check(nt["beaconsBefore"] == [],
              "no beacon before the page's own terminal call")
        check(nt["hasUi"] is False, "window.w18ui does not exist")
        check(nt["hasNc"] is True, "window.__nc is still installed pre-landing")
        got = [b[0] for b in nt["beacons"]]
        check(got == ["RUNNC/pl/arr", "nc/hook", "nc/notready",
                      "RUNNC/pl/restored"],
              "notready path beacons exactly %s" % got)
        check(nt["beacons"][1][1] == "wrap/arr",
              "nc/hook names the arm() wrapper route and the tag (%r)"
              % nt["beacons"][1][1])
        check(nt["beacons"][2][1] == "pre-plant",
              "nc/notready payload is w18status (%r)" % nt["beacons"][2][1])
        check(nt["rearmed"] == 0 and nt["secondCall"] == 1,
              "a second /pl/arr re-runs nothing (one passthrough beacon)")
        check(nt["nodesAt"] and all(n == 0 for n in nt["nodesAt"]),
              "no node is created while any beacon is on the wire (%s)"
              % nt["nodesAt"])
        check(nt["created"] > 0 and nt["attached"] is False,
              "show=1 builds the panel but the missing proof keeps it hidden "
              "(created %d, attached %s)" % (nt["created"], nt["attached"]))
        check(nt["bodyKidsAfter"] == 0 and nt["headKidsAfter"] == 0
              and nt["styleEls"] == 0,
              "a hidden panel touches neither body nor head and adds no <style> "
              "(body %d, head %d, style %d)"
              % (nt["bodyKidsAfter"], nt["headKidsAfter"], nt["styleEls"]))
        check(nt["timerRuns"] == 1 and not nt["timerErr"],
              "the queued task runs once, after the landing (%s / %s)"
              % (nt["timerRuns"], nt["timerErr"]))
        check(nt["fbBootRuns"] == 2,
              "QEND's __ncFbBoot still runs on every call (%s)"
              % nt["fbBootRuns"])
        check(nt["halfScripts"] == 1,
              "auto-Halfboard is on by default: injector loads once after "
              "__ncFbBoot (%s)" % nt["halfScripts"])
        ho = run_shim(path, "notready", "?show=1&halfauto=0")
        check(ho["fbBootRuns"] == 2 and ho["halfScripts"] == 0,
              "?halfauto=0 opts out: no injector script (%s/%s)"
              % (ho["fbBootRuns"], ho["halfScripts"]))
        hi = run_shim(path, "notready", "?show=1&halfauto=1")
        check(hi["fbBootRuns"] == 2 and hi["halfScripts"] == 1,
              "?halfauto=1 still enables: injector loads once after "
              "__ncFbBoot (%s/%s)" % (hi["fbBootRuns"], hi["halfScripts"]))
        pn = nt["panel"] or ""
        check("w18 native-call evidence" in pn, "panel shows its title")
        check("STOPPED" in pn, "panel says STOPPED when the rows never ran")
        check("nc/notready" in pn and "never reached READY" in pn,
              "panel names the beacon it stopped at and why")
        for tag in tags:
            check(tag in pn, "panel lists row %s even though it did not run" % tag)
        check("not run: the glue stopped before this row" in pn,
              "unrun rows say why they are empty")
        check("landing w18ready=false" in pn, "panel reports the landing state")
        check("beacons RUNNC/pl/restored" not in pn,
              "panel lists only this file's beacons (nc/*)")

        # ---- 3. no primitives -> nc/noapi, panel built but still hidden ---
        na = run_shim(path, "noapi")
        got2 = [b[0] for b in na["beacons"]]
        check(got2 == ["RUNNC/pl/arr", "nc/hook", "nc/noapi",
                       "RUNNC/pl/restored"],
              "noapi path beacons exactly %s" % got2)
        check(na["beacons"][2][1] == "undefined/undefined/undefined",
              "nc/noapi payload unchanged (%r)" % na["beacons"][2][1])
        check("read64Any / write64Any / addrof are not all functions" in (na["panel"] or ""),
              "panel names the missing primitives")
        check(na["attached"] is False and na["bodyKidsAfter"] == 0,
              "no proof -> no attach, even with show=1")

        # ---- 3b. default: show=1 absent -> nothing is built at all --------
        hd = run_shim(path, "full", "")
        check(hd["created"] == 0 and hd["panel"] is None,
              "default OFF: not one element created (%d)" % hd["created"])
        check(hd["styleEls"] == 0 and hd["headKidsAfter"] == 0,
              "default OFF: no <style>, head untouched")
        check(hd["timerRuns"] == 0,
              "default OFF: the panel's task is never queued (%d)" % hd["timerRuns"])
        check(hd["ids"] == ["gc-frames"] and hd["pageNodeGone"] is False,
              "default OFF: the page's own DOM is untouched (%s)" % hd["ids"])
        check(hd["htmlDisplay"] == "none",
              "default OFF: <html> stays display:none (%r)" % hd["htmlDisplay"])
        check([b[0] for b in hd["beacons"]][-2:] == ["nc/done",
                                                    "RUNNC/pl/restored"],
              "the row run and its beacons are unchanged without show=1")

        # ---- 4. the full path: real guard chain + row loop + panel -------
        fu = run_shim(path, "full")
        want = ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win", "nc/diag2",
                "nc/slide", "nc/glue", "nc/st", "nc/rc4_ls0", "nc/rc4_op",
                "nc/rc4_ls1", "nc/euid", "nc/id_e2", "nc/id_u", "nc/id_g",
                "nc/id_eg", "nc/hs1", "nc/hs2", "nc/cw", "nc/ur1", "nc/ur2",
                "nc/ac_cf", "nc/ac_cfd", "nc/acw_hw", "nc/acw_hx",
                "nc/acw_tw",
                "nc/ls1", "nc/rd1", "nc/ms1", "nc/rn1",
                "nc/sum", "nc/done",
                "RUNNC/pl/restored"]
        check([b[0] for b in fu["beacons"]] == want,
              "full path beacon order is hook, diag, win, diag2, slide, glue, "
              "rows, done -- then the page's own /pl/restored")
        check(fu["beacons"][-1][1] == '{"Barr":"0x1","v":"0x1"}',
              "the passthrough beacon is the page's own payload")
        check([b[0] for b in fu["beacons"] if b[0].startswith("nc/")][-1]
              == "nc/done", "nc/done is still the glue's last beacon")
        check(fu["nodesAt"] and all(n == 0 for n in fu["nodesAt"]),
              "the panel's first node is created only after the landing task "
              "(%s)" % fu["nodesAt"][:3])
        check(fu["attached"] is True and fu["ids"] == ["w18ui"],
              "show=1 + proof: the panel is attached (%s)" % fu["ids"])
        check(fu["pageNodeGone"] is True,
              "the attach detaches the run DOM (document.body.replaceChildren)")
        check(fu["htmlDisplay"] == "block",
              "the <html> display:none is lifted only after the detach (%r)"
              % fu["htmlDisplay"])
        check(fu["styleEls"] == 0 and fu["headKidsAfter"] == 0,
              "no <style> element anywhere; head untouched")
        check(fu["styled"] > 20 and fu["panelHasRootStyle"],
              "%d panel elements carry an inline style attribute" % fu["styled"])
        check(fu["timerRuns"] == 1 and not fu["timerErr"],
              "one queued task, no throw (%s / %s)"
              % (fu["timerRuns"], fu["timerErr"]))
        check(fu["demo"]["html"].count(' style="') == fu["styled"] and
              "<style" not in fu["demo"]["html"],
              "the demo renders inline styles only")
        check(dict((b[0], b[1]) for b in fu["beacons"])["nc/done"] == str(len(seq)),
              "nc/done payload is the row count (%r)"
              % dict((b[0], b[1]) for b in fu["beacons"])["nc/done"])
        pay = dict((b[0], b[1]) for b in fu["beacons"])
        d1 = pay.get("nc/diag", "")
        check("len=131073" in d1, "nc/diag reports the clobbered ARR.length (%r)" % d1)
        check("h=0x20001" in d1, "nc/diag reports the qword at XA-8")
        check("ad=n" in d1, "nc/diag shows prims addrof dead before the re-plant")
        check("ev=0x10f474ac8" in d1,
              "nc/diag reports w18info.evCell for the addrof self-check")
        check("own=0x9" in d1,
              "nc/diag's window-independent addrof works before the re-plant")
        wn = pay.get("nc/win", "")
        check("len0=131073" in wn and "len1=536870912" in wn,
              "nc/win reports the length before and after the re-plant (%r)" % wn)
        check("ok=1" in wn and "h=0x2000000020000000" in wn,
              "nc/win verifies the planted 0x2000000020000000 header")
        d2 = pay.get("nc/diag2", "")
        check("adok=1" in d2 and "ad=n" not in d2,
              "nc/diag2: prims addrof works again after the re-plant (%r)" % d2)
        check("tb=0x1700100" in d2, "nc/diag2 reports the fake table's butterfly")
        sl = pay.get("nc/slide", "")
        check("S=0x12340000" in sl, "nc/slide derives S_live (%r)" % sl)
        check("src=pf" in sl and "conf=1" in sl,
              "nc/slide confirms S against the table's _stat64 slot")
        check("pfs=0x1ea09d820" in sl and "pf=0x1fc3dd820" in sl,
              "nc/slide reports the static pFuncs and the live one (static+slide)")
        gl = pay.get("nc/glue", "")
        check("m=1" in gl and "pe=1" in gl, "nc/glue: UText magic and pFuncs")
        check("stub=0xd4001001d2800330" in gl,
              "nc/glue reads the _geteuid svc stub at target+S")
        check("tm=0x237efdb18" not in gl,
              "nc/glue addresses the _geteuid slot slid, not static")
        p = fu["panel"] or ""
        check("CHAIN COMPLETED" in p, "panel reports CHAIN COMPLETED")
        check("23 of 23 rows returned a verdict" in p,
              "panel counts the verdicts (5 proven + 4 id + 2 hs + cw + 2 ur " +
              "+ 5 ac + 4 sr6)")
        check("_geteuid() -> 0x1f5 = 501" in p,
              "euid row decodes the RETURN (of, ret32) to 0x1f5 = 501 -- not " +
              "ofq's full qword (0x258000001f5 = 2576980378101, whose high " +
              "half is chunkLength: RESEARCH.md §4.4.1)")
        check("501 was expected" not in p,
              "no false '501 was expected' (meaning() reads of, not ofq)")
        check("  (ofq64)" not in p and "  (ret32)" not in p,
              "no ofq64/ret32 dec labels: the return is booked once as ret")
        check("_getuid() -> 0x1f5 = 501" in p and
              "_geteuid() [2nd cell] -> 0x1f5 = 501" in p,
              "the identity rows decode with their own callee names")
        check("_access('/etc/hosts', F_OK) -> 0x0 = 0 (ALLOWED)" in p,
              "the clone row decodes of as the callee return: ALLOWED")
        check("PROOF the " in p and "channel works" in p,
              "ac_cfd's -1 is decoded as THE CHANNEL PROOF (of=0 would " +
              "have meant the ICU short-circuit and vacuous probes)")
        check('ret   {"e":"nofd"}' in p,
              "the capability rows' denial is the {e:nofd} abort -- the row " +
              "refuses before arming anything (a successful probe, not a " +
              "row failure); the DENIED reading is in the call text")
        check("uid 501" in p and "return channel is live" in p,
              "euid row names the uid and the return channel")
        check("_stat64 slot matches 0x237efd83c" in p,
              "st row compares the slot with the table target")
        check(p.count("filled the struct: the file exists") == 2,
              "both rc4 stat rows read as 'file exists' (CH=1, /etc/hosts)")
        check(p.count("birthtime 20251114T221320Z") == 2,
              "both stat rows show the real birthtime")
        check('_open("/tmp/afr") cnt 0x3 = 3' in p,
              "rc4_op decodes the counter")
        check("chunkOffset" in p and "NOT an fd" in p,
              "rc4_op says the counter is chunkOffset, not an fd")
        check("0x100 = 256" in p, "rc4_op's t8 shows the 0x100 terminator qword")
        check("0x1f5 = 501" in p, "verdict fields show hex = decimal")
        check("euid:2:1:0:0:1f5:0x258000001f5" in p,
              "panel keeps the raw verdict string next to the decode")
        check("0 ms" in p, "panel reports per-row timing")
        check("beacons nc/diag -> nc/win" in p and "-> nc/done" in p,
              "panel lists the beacon sequence")
        check("read64Any(addr)" in p and "runRow(i)" in p and "fakeobj(cell)" in p,
              "footer names the existing globals for Inspector attach")
        # the judge lines carry the verdict class ("   PASS · 0 ms · ...");
        # the call texts quote RESEARCH.md §4.4.3, so the bare substring is not a
        # verdict -- match the rendered "   FAIL ·" line instead
        check("PASS" in p and "   FAIL \u00b7" not in p,
              "no failing row on the clean run")
        check("not run" not in p, "every row ran on the clean run")

        # ---- 4b. the decimal summary: additive, row payloads untouched ----
        check("rc4_op.cOff=3" in pay.get("nc/sum", ""),
              "nc/sum prints rc4_op's counter as decimal, labelled cOff: %r"
              % pay.get("nc/sum"))
        check("rc4_op.fd" not in pay.get("nc/sum", ""),
              "nc/sum never labels the open row's counter an fd")
        check("euid.ret=501" in pay.get("nc/sum", ""),
              "nc/sum prints _geteuid's 0x1f5 as 501")
        check("rc4_ls1.size=213" in pay.get("nc/sum", "") and
              "rc4_ls1.birth=20251114T221320Z" in pay.get("nc/sum", ""),
              "nc/sum prints the stat size as decimal and the birth stamp as ISO")
        check("rc4_ls0.size=213" in pay.get("nc/sum", ""),
              "nc/sum prints the ls0 stat fields too (CH=1 now)")
        check("rc4_ls1.mode=0o100644(reg)" in pay.get("nc/sum", ""),
              "nc/sum prints the stat mode as octal + file type: %r"
              % pay.get("nc/sum"))
        check("rc4_ls1.mtime=20251114T221340Z" in pay.get("nc/sum", ""),
              "nc/sum prints the mtime stamp as ISO")
        check("0x1f5" not in pay.get("nc/sum", "") and
              "0x" not in pay.get("nc/sum", ""),
              "nc/sum carries no hex: %r" % pay.get("nc/sum"))
        check(pay.get("nc/rc4_op", "") == '{"v":"rc4_op:2:/tmp/afr:3:0x100:"}',
              "the rc4_op verdict string is byte-identical to what the pwn saw "
              "(%r)" % pay.get("nc/rc4_op"))
        check(pay.get("nc/euid", "") ==
              '{"v":"euid:2:1:0:0:1f5:0x258000001f5:c0000000:345ad82c:1:258:0:1:'
              '345ad82c:1:258:0:1:n:n::"}',
              "the euid verdict string is byte-identical to what the pwn saw")
        nctags = [b[0] for b in fu["beacons"] if b[0].startswith("nc/")]
        check("nc/sum" in nctags and nctags[-1] == "nc/done",
              "nc/sum comes after the rows and nc/done is still last")
        check("   dec   0x3 = 3  (cOff)" in p,
              "panel renders the open row's counter as hex = decimal, labelled cOff")
        check("   dec   0x1f5 = 501  (ret)" in p,
              "panel renders the euid return as 0x1f5 = 501")
        check("   dec   20251114T221320Z  (birth)" in p,
              "panel renders the stat birthtime as the ISO stamp")
        check("   dec   0o100644(reg)  (mode)" in p,
              "panel renders the stat mode as octal + file type")
        check("sum   " in p and "rc4_op.cOff=3" in p and "euid.ret=501" in p,
              "panel shows the nc/sum line the wire got, verbatim")
        check("gate S=0x12340000 = 305397760" in p,
              "the gate line decodes the slide as hex = decimal")

        # ---- 5. nc38: the page's own hook, with arm()'s wrapper gone -----
        # nc37a's exact condition: the page kept calling its own `function
        # beacon` no matter what window.beacon had been reassigned to, so the
        # only route left is the page's explicit NCB(tag,text) call.
        pg = run_shim(path, "page")
        check(pg["hasHook"] is True,
              "window.__ncBeacon exists at script execution (before the page)")
        check(pg["wrapped"] is True,
              "arm() still installs its wrapper as the fallback")
        g3 = [b[0] for b in pg["beacons"]]
        check(g3 == ["RUNNC/pl/arr", "nc/hook", "nc/notready",
                     "RUNNC/pl/restored"],
              "page hook runs with the wrapper bypassed: %s" % g3)
        check(pg["beacons"][1][1] == "arr",
              "nc/hook names the page hook route and the tag (%r)"
              % pg["beacons"][1][1])
        check(pg["bodyKidsBefore"] == 0 and pg["headKidsBefore"] == 0,
              "no DOM before /pl/arr on the hook path")
        check(pg["created"] > 0 and pg["attached"] is False and
              pg["bodyKidsAfter"] == 0,
              "page hook: built, hidden without proof, body untouched")
        check(pg["rearmed"] == 0 and pg["secondCall"] == 1,
              "a second /pl/arr re-runs nothing on the hook path")

        # the whole row set through the page hook: the nc37a condition, fixed
        pf = run_shim(path, "pagefull")
        check([b[0] for b in pf["beacons"]] ==
              ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win", "nc/diag2",
               "nc/slide", "nc/glue", "nc/st", "nc/rc4_ls0", "nc/rc4_op",
               "nc/rc4_ls1", "nc/euid", "nc/id_e2", "nc/id_u", "nc/id_g",
                "nc/id_eg", "nc/hs1", "nc/hs2", "nc/cw", "nc/ur1", "nc/ur2",
                "nc/ac_cf", "nc/ac_cfd", "nc/acw_hw", "nc/acw_hx",
                "nc/acw_tw",
                "nc/ls1", "nc/rd1", "nc/ms1", "nc/rn1",
                "nc/sum", "nc/done",
               "RUNNC/pl/restored"],
              "all rows run when only the page hook fires")
        check(pf["beacons"][1][1] == "arr",
              "pagefull nc/hook payload is 'arr'")
        pf_panel = pf["panel"] or ""
        check("CHAIN COMPLETED" in pf_panel,
              "pagefull panel reports CHAIN COMPLETED")
        check("_geteuid() -> 0x1f5 = 501" in pf_panel,
              "pagefull panel decodes the euid row")
        check(pf["attached"] is True and pf["ids"] == ["w18ui"],
              "pagefull: shown, and the body holds only the panel")
        check(pf["beaconsBefore"] == [],
              "pagefull: nothing on the wire before the page's own call")

        # ---- 6. /pl/restored only (an older page): latehook, no plants --
        lt = run_shim(path, "late")
        check([b[0] for b in lt["beacons"]] ==
              ["RUNNC/pl/restored", "nc/hook", "nc/diag", "nc/latehook"],
              "late /pl/restored stops after the read-only diagnostics")
        check(lt["beacons"][1][1] == "wrap/restored",
              "late nc/hook names the fallback tag (%r)" % lt["beacons"][1][1])
        ltn = lt["panel"] or ""
        check("STOPPED" in ltn and "nc/latehook" in ltn and
              "nothing is planted" in ltn,
              "late hook panel says why nothing was planted")
        check(lt["attached"] is True and lt["ids"] == ["w18ui"],
              "a page that PASSED repair shows its stopped log (__rep.p=1)")

        # ---- 6b. fail-closed: S cannot be confirmed -> nothing planted ----
        ns = run_shim(path, "noslide")
        nst = [b[0] for b in ns["beacons"]]
        check(nst == ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win",
                      "nc/diag2", "nc/slide", "nc/noslide",
                      "RUNNC/pl/restored"],
              "an unconfirmed slide stops after nc/slide: %s" % nst)
        nsp = dict((b[0], b[1]) for b in ns["beacons"])
        check("conf=0" in nsp.get("nc/slide", ""),
              "nc/slide says conf=0 (%r)" % nsp.get("nc/slide"))
        check(nsp.get("nc/noslide", "").startswith("S="),
              "nc/noslide reports the proposal (%r)" % nsp.get("nc/noslide"))
        check("nc/glue" not in nst and "nc/done" not in nst,
              "no gate and no row ran without a confirmed slide")
        check("STOPPED" in (ns["panel"] or "") and "nc/noslide" in (ns["panel"] or ""),
              "panel says where it stopped (noslide)")

        # ---- 6c. fail-closed: the header is unplantable -> no rows ---------
        nw = run_shim(path, "nowin")
        nwt = [b[0] for b in nw["beacons"]]
        check(nwt == ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win",
                      "nc/diag2", "nc/slide", "nc/glue", "nc/nowin",
                      "RUNNC/pl/restored"],
              "an unplantable header still reports diag/win/slide/glue: %s" % nwt)
        nwp = dict((b[0], b[1]) for b in nw["beacons"])
        check("ok=0" in nwp.get("nc/win", ""),
              "nc/win says the re-plant did not take (%r)" % nwp.get("nc/win"))
        check("conf=1" in nwp.get("nc/slide", ""),
              "the slide is still derived and confirmed without the window")
        check("stub=0xd4001001d2800330" in nwp.get("nc/glue", ""),
              "the _geteuid stub is still read without the window")
        check("nc/st" not in nwt and "nc/done" not in nwt,
              "no row runs with a dead window")
        nwpan = nw["panel"] or ""
        check("STOPPED" in nwpan and "nc/nowin" in nwpan and
              "nothing was planted" in nwpan,
              "panel says why the rows did not run (nowin)")

        # ---- 6d. SubQ Savant #2: the heal ladder is verified --------------
        # (i) no rung stands on a plausible IndexingHeader -> the ladder must
        # refuse every store and report ok=0.  The old glue planted anyway and
        # JSC grew V's butterfly while write64Any returned true.
        gr = run_shim(path, "grow")
        grt = [b[0] for b in gr["beacons"]]
        check(grt == ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win",
                      "nc/diag2", "nc/slide", "nc/glue", "nc/nowin",
                      "RUNNC/pl/restored"],
              "an implausible header stops the run at nc/nowin: %s" % grt)
        grp = dict((b[0], b[1]) for b in gr["beacons"])
        check("ok=0" in grp.get("nc/win", "") and "st=0" in grp.get("nc/win", ""),
              "nc/win reports ok=0 with no plant attempted (%r)"
              % grp.get("nc/win"))
        check("h16=0x0" in grp.get("nc/win", ""),
              "nc/win reports the (absent) XA-16 header it refused to stand on")
        check(gr["grown"] == [] and not [t for t in gr["trace"] if t[0] == "w"],
              "no store was attempted with an implausible header (%s / %s)"
              % (gr["grown"], [t for t in gr["trace"] if t[0] == "w"]))
        check("len1=131073" in grp.get("nc/win", ""),
              "the header was left alone (ARR.length still the clobbered value)")
        check("nc/st" not in grt and "nc/done" not in grt,
              "no row ran against the window the ladder refused")

        # (ii) a plausible rung deeper down: the ladder enters there and every
        # plant is read back before the next rung is attempted.
        r3 = run_shim(path, "rung3")
        r3p = dict((b[0], b[1]) for b in r3["beacons"])
        check("ok=1" in r3p.get("nc/win", "") and "rung=3" in r3p.get("nc/win", ""),
              "the ladder enters at the deepest plausible rung (%r)"
              % r3p.get("nc/win"))
        check("st=3" in r3p.get("nc/win", ""),
              "three rungs planted (XA-24 -> XA-16 -> XA-8): %r"
              % r3p.get("nc/win"))
        check(r3["grown"] == [],
              "every rung's store landed in place, none grew the butterfly (%s)"
              % (r3["grown"],))
        check([t for t in r3["trace"] if t[0] == "w"] ==
              [["w", str(0x10fa3fa30 - 24)], ["w", str(0x10fa3fa30 - 16)],
               ["w", str(0x10fa3fa30 - 8)]],
              "the stores are exactly the three rungs, in ladder order (%s)"
              % [t for t in r3["trace"] if t[0] == "w"])

        # (iii) a plant that write64Any refuses is not retried forever: one
        # attempt, verified, then abort (nowin mode).
        nwr = [t for t in nw["trace"] if t[0] == "w"]
        check(nwr == [],
              "a refused write64Any leaves no store in the trace (%s)" % (nwr,))

        # ---- 6e. SubQ Savant #2: the slide reads no static slot -----------
        # nc38a's `0x16a54000080` was a read of the *static* slot VA on a slid
        # boot: an invalid read read64Any cannot catch.  The proposal must come
        # from pf, and the only cache read may be slot + cS.
        s64, slide = 0x1e84fc308, 0x12340000
        rtrace = fu["trace"]
        cache_reads = [t for t in rtrace if t[0] in ("R", "r") and
                       0x180000000 <= int(t[1]) < 0x400000000]
        check([t[1] for t in cache_reads][:1] == [str(s64 + slide)],
              "the first cache read is the slid slot, not the static one (%s)"
              % [t[1] for t in cache_reads][:3])
        check(str(s64) not in [t[1] for t in rtrace],
              "the static _stat64 slot VA is never read")
        pf_at = [i for i, t in enumerate(rtrace) if t[0] == "r" and t[1] == str(0x160000000 + 0xc0)]
        slot_at = [i for i, t in enumerate(rtrace) if t[0] in ("R", "r") and t[1] == str(s64 + slide)]
        check(pf_at and slot_at and pf_at[0] < slot_at[0],
              "the pFuncs read precedes the slot confirmation (%s vs %s)"
              % (pf_at[:1], slot_at[:1]))
        # no_slide: the proposal IS aligned, so the +-32 sweep runs -- and every
        # read it makes is still slot + cS (65 reads: 1 confirm + 64 sweep).
        nsl = [t for t in ns["trace"] if t[0] in ("R", "r") and
               0x180000000 <= int(t[1]) < 0x400000000]
        check(len(nsl) == 65 and all(int(t[1]) >= s64 + slide - 32 * 0x4000 and
                                     int(t[1]) <= s64 + slide + 32 * 0x4000
                                     for t in nsl),
              "the aligned proposal sweeps only slot+cS (%d reads, all in band)"
              % len(nsl))
        check(slide % 0x4000 == 0,
              "the swept proposal (the slide itself) is 16 KiB aligned, which "
              "is what licenses the sweep")

        # misaligned pFuncs -> no proposal, so NO cache read at all
        ma = run_shim(path, "misalign")
        mat = [b[0] for b in ma["beacons"]]
        map_ = dict((b[0], b[1]) for b in ma["beacons"])
        check(mat == ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win",
                      "nc/diag2", "nc/slide", "nc/noslide",
                      "RUNNC/pl/restored"],
              "a misaligned pFuncs stops at nc/noslide: %s" % mat)
        check("pfm=0" in map_.get("nc/slide", "") and
              "prop=n" in map_.get("nc/slide", "") and
              "src=none" in map_.get("nc/slide", ""),
              "nc/slide says why nothing was proposed (%r)" % map_.get("nc/slide"))
        check([t for t in ma["trace"] if t[0] == "R"] == [],
              "an unaligned proposal sweeps nothing: no cache read at all (%s)"
              % ([t for t in ma["trace"] if t[0] == "R"],))

        # ---- 6e-bis. the UText chains, and the bounded scan (nc43a) ------
        # nc43a read the iterator cell +0x10 only and the embedded form only,
        # and reported pf=n -- so nc/slide now prints every chain and every
        # form, and can find the UText without trusting one offset.
        core = ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win", "nc/diag2",
                "nc/slide", "nc/glue", "nc/st", "nc/rc4_ls0", "nc/rc4_op",
                "nc/rc4_ls1", "nc/euid", "nc/id_e2", "nc/id_u", "nc/id_g",
                "nc/id_eg", "nc/hs1", "nc/hs2", "nc/cw", "nc/ur1", "nc/ur2",
                "nc/ac_cf", "nc/ac_cfd", "nc/acw_hw", "nc/acw_hx",
                "nc/acw_tw",
                "nc/ls1", "nc/rd1", "nc/ms1", "nc/rn1",
                "nc/sum", "nc/done",
                "RUNNC/pl/restored"]

        def slide_of(mode):
            r = run_shim(path, mode)
            d = dict((b[0], b[1]) for b in r["beacons"])
            return r, d.get("nc/slide", ""), d.get("nc/glue", ""), d

        # (i) the full path now names the chain that supplied the UText
        fu_sl = pay.get("nc/slide", "")
        for f in ("cok=1111", "c1=", "bi=0x160000000", "u=0x160000088",
                  "mg=0x345ad82c", "pf1=0x1fc3dd820", "cs=", "sb=", "su=",
                  "smg=", "spf=", "bi2=", "u2=", "mg2=", "pf2=",
                  "ut=0x160000088", "ust=i1e", "ux=0x345ad82c",
                  "cad=0", "cnt=1", "scr=0"):
            check(f in fu_sl, "nc/slide reports %r (%r)" % (f, fu_sl))
        check("pe=1" in pay.get("nc/glue", "") and
              "ust=i1e" in pay.get("nc/glue", ""),
              "nc/glue names the UText source and the two-chain agreement")

        # (ii) the iterator field is empty, the SEGMENTS cell still holds the
        # RBBI: the run must still derive and confirm S (src=pf, ust=s1e).
        it, its, itg, itp = slide_of("it0")
        check([b[0] for b in it["beacons"]] == core,
              "a dead iterator field still runs: %s" % [b[0] for b in it["beacons"]])
        check("bi=0x0" in its and "smg=0x345ad82c" in its,
              "nc/slide shows WHICH chain broke (%r)" % its)
        check("S=0x12340000" in its and "conf=1" in its and "ust=s1e" in its,
              "the segments chain supplies a confirmed S (%r)" % its)
        check("pf=0x1fc3dd820" in its, "the live pFuncs came from that chain")

        # (iii) fText is a POINTER to the UText (the static form): the pointer
        # is dereferenced once, the magic checked there, and pf read at u+0x38.
        pt, pts, ptg, ptp = slide_of("ptrut")
        check([b[0] for b in pt["beacons"]] == core,
              "the pointer form of fText still runs: %s"
              % [b[0] for b in pt["beacons"]])
        check("mg=0x164000000" in pts and "ust=i1p" in pts and
              "ut=0x164000000" in pts,
              "the pointer form is followed once and used (%r)" % pts)
        check("S=0x12340000" in pts and "conf=1" in pts,
              "the pointer form confirms the same S (%r)" % pts)

        # (iv) the UText moved inside the RBBI (bi+0x98): the scan finds it,
        # reads its pFuncs at +0x38, and the slot confirms the proposal.
        mg2, mg2s, mg2g, mg2p = slide_of("magic2")
        check([b[0] for b in mg2["beacons"]] == core,
              "the scan path runs the rows: %s" % [b[0] for b in mg2["beacons"]])
        check("mg=0x0" in mg2s and "src=scan" in mg2s and
              "ust=scan" in mg2s and "ut=0x160000098" in mg2s and
              "ux=0x345ad82c" in mg2s,
              "the scan reports the UText it found and its magic (%r)" % mg2s)
        check("cad=1" in mg2s and "cnt=1" in mg2s and "conf=1" in mg2s,
              "one candidate, one proposal, one confirming read (%r)" % mg2s)
        check(str(s64) not in [t[1] for t in mg2["trace"]],
              "the scan still never reads the static _stat64 slot")
        scr = [t for t in mg2["trace"] if t[0] in ("R", "r") and
               0x180000000 <= int(t[1]) < 0x400000000]
        # 3 = the slide scan's own reads; mountSys (nc124) then reads each
        # sys-table slot once, live, gated -- bounded (one read per slot),
        # all at slot+S.  The delta must be exactly the table's size (no
        # scan explosion).
        sys_n = js[js.find("sys: {"):]
        sys_n = sys_n[:sys_n.find("}}")].count('target:')
        # + 4 = the glue's own gated reads (the geteuid stub, pf+0x18/0x20,
        # the slide's re-reads) -- all bounded, all at slot+S.  The sys slab
        # starts BELOW the _stat64 slot (the sqlite __AUTH slab's _access
        # 0x...2d8), so the old >= s64+slide bound is wrong; what must hold
        # is: every read is a known slot/pf address, never a scan proposal.
        slot_b = js[js.find("sys: {"):]
        slot_b = slot_b[:slot_b.find("}}")]
        import re as _re
        slot_vals = [int(x, 16) for x in _re.findall(r"slot: 0x([0-9a-f]+)n", slot_b)]
        ok_addrs = set(v + slide for v in slot_vals)
        ok_addrs.add(s64 + slide)          # the slide's own confirming read
        ok_addrs.add(0x1e84fc4a0 + slide)  # the geteuid gate
        ok_addrs.add(0x1fc3dd838)          # pf+0x18/0x20 (the stub's table)
        ok_addrs = {a for a in ok_addrs}
        extra_ok = all(min(ok_addrs, key=lambda a: abs(a - int(t[1]))) != None
                       for t in scr)
        near = all(any(abs(int(t[1]) - a) <= 0x400 for a in ok_addrs)
                   or int(t[1]) >= 0x1fc3dd000  # the pf region
                   for t in scr)
        check(len(scr) <= 3 + sys_n + 4 and near,
              "the scan adds no cache read but the confirming ones + the " +
              "bounded glue/sys slot reads (scan=3, sys=%d, got %d)"
              % (sys_n, len(scr)))

        # (v) a pFuncs found by the scan with NO UText magic: S is still
        # reported (the scan proved it) but the gate refuses, fail closed.
        pf1, pf1s, pf1g, pf1p = slide_of("pfonly")
        check([b[0] for b in pf1["beacons"]] ==
              ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win", "nc/diag2",
               "nc/slide", "nc/glue", "nc/gatemagic", "RUNNC/pl/restored"],
              "a pFuncs without a UText magic stops at nc/gatemagic: %s"
              % [b[0] for b in pf1["beacons"]])
        check("src=scan" in pf1s and "conf=1" in pf1s and
              "ust=scan/pf" in pf1s and "ux=0x0" in pf1s,
              "nc/slide reports the scan-only pFuncs and S (%r)" % pf1s)
        check("m=0" in pf1g and "nc/st" not in [b[0] for b in pf1["beacons"]],
              "no row runs against a UText the gate could not identify")

        # (vi) the nc43a shape exactly: no chain, no UText anywhere -> the
        # beacon says where it broke and nothing is planted or read.
        nf, nfs, nfg, nfp = slide_of("nofind")
        check([b[0] for b in nf["beacons"]] ==
              ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win", "nc/diag2",
               "nc/slide", "nc/noslide", "RUNNC/pl/restored"],
              "no UText at all stops at nc/noslide: %s"
              % [b[0] for b in nf["beacons"]])
        check("pf=n" in nfs and "src=none" in nfs and "conf=0" in nfs and
              "bi=0x0" in nfs and "sb=0x0" in nfs and "ust=none" in nfs and
              "cad=0" in nfs,
              "nc/slide names every chain it read and why it stopped (%r)" % nfs)
        check([t for t in nf["trace"] if t[0] == "R"] == [],
              "nothing is read from the cache without a proposal (%s)"
              % ([t for t in nf["trace"] if t[0] == "R"],))
        check("nc/glue" not in [b[0] for b in nf["beacons"]],
              "the gate never runs without a confirmed S")

        # ---- 6f. SubQ Savant #2: a null stub fails closed ------------------
        sn = run_shim(path, "stubnull")
        snt = [b[0] for b in sn["beacons"]]
        check(snt == ["RUNNC/pl/arr", "nc/hook", "nc/diag", "nc/win",
                      "nc/diag2", "nc/slide", "nc/glue", "nc/gateeuid",
                      "RUNNC/pl/restored"],
              "an unreadable callee qword stops at nc/gateeuid: %s" % snt)
        snp = dict((b[0], b[1]) for b in sn["beacons"])
        check("stub=n" in snp.get("nc/glue", ""),
              "nc/glue reports the null stub (%r)" % snp.get("nc/glue"))
        check("nc/st" not in snt and "nc/done" not in snt,
              "no row is armed against an unverified callee")

        # ---- 6g. the summary's group de-duplication ------------------------
        # ofq and of are the same ut+0x28 qword at two widths: identical values
        # are one line, a disagreement keeps both.
        check("ofq64" not in pay.get("nc/sum", "") and
              "euid.ret=501" in pay.get("nc/sum", ""),
              "nc/sum books only the return (of): the ofq qword's high half "
              "is chunkLength, never return data (%r)" % pay.get("nc/sum"))
        check("   dec   0x1f5 = 501  (ret)" in p,
              "the panel's dec line books the return once, labelled ret")
        ed = run_shim(path, "euddiff")
        edp = dict((b[0], b[1]) for b in ed["beacons"])
        check("euid.ret=0" in edp.get("nc/sum", ""),
              "the sink's own reading is booked as ret (%r)" % edp.get("nc/sum"))
        check("   dec   0x0 = 0  (ret)" in (ed["panel"] or ""),
              "the panel keeps the ret line (the raw ofq field shows the "
              "full qword beside it)")
        check([b[0] for b in ed["beacons"] if b[0].startswith("nc/")][-2:]
              == ["nc/sum", "nc/done"],
              "nc/sum is still the second-to-last glue beacon")

        # ---- 6h. the attach fallback (no Element.replaceChildren) ---------
        nr = run_shim(path, "full", "?show=1", noreplace=True)
        check(nr["attached"] is True and nr["ids"] == ["w18ui"],
              "without replaceChildren the detach-and-append fallback attaches")
        check(nr["pageNodeGone"] is True and nr["htmlDisplay"] == "block",
              "the fallback removes every page child, then shows <html>")

        # ---- 6i. the Inspector re-entry: runRow(0) only -------------------
        gd = fu.get("guard") or {}
        check(gd.get("r0", "").startswith('{"v":"st:'),
              "runRow(0) still runs on the landed page (read-only probe): %r"
              % gd.get("r0"))
        check("refused" in gd.get("r1", "") and
              "V.butterfly=Barr" in gd.get("r1", ""),
              "runRow(i>0) refuses: a re-heal would destroy Barr (%r)"
              % gd.get("r1"))
        check("refused" in gd.get("run", ""),
              "window.__nc.run() refuses on the landed page (%r)" % gd.get("run"))
        check(gd.get("r1u", "").startswith('{"v":"rc4_ls0:'),
              "window.__ncUnsafe=true is the one-call escape hatch (%r)"
              % gd.get("r1u"))
        check(gd.get("beacons") == len(fu["beacons"]) + fu["secondCall"],
              "no refused/escape-hatch call emits a beacon (%s vs %s)"
              % (gd.get("beacons"), len(fu["beacons"]) + fu["secondCall"]))

        # ---- 7. the real page's beacon(): the hook is called, and last ---
        page_checks()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if demo_path:
        write_demo(js, demo_path)
    print("\n%s" % ("PASS: all panel checks passed" if not FAIL
                    else "FAIL: %d check(s) failed" % FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
