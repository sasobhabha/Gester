#!/usr/bin/env python3
"""test_quiet_panel.py -- offline checks for the panel's quiet-window section.

    python3 native-call/test_quiet_panel.py

A2 of RESEARCH.md §1.7.1: the generated panel must show the
/q1//q2 quiet-window timeline (the ordered stage ids + relative ms the page
reported between /D and the install handoff, and at the run's end) plus a
one-line explanation of why the screen was blank.  All asserted offline, on a
stub page, none of it on a device:

  1. source shape: the hook stashes /qN reports BEFORE the /pl/arr gate, the
     stash is bounded (<= 4 entries, 900 chars each), and the capture adds no
     DOM, no timer and no beacon of its own;
  2. with /q1 and /q2 fired through the page's hook before the landing, the
     panel renders both payloads and the "why blank" line, and the panel is
     still built/attached only after the rows' task (queueUI -> showUI);
  3. with no /q report reaching the glue, the section says so instead of
     silently disappearing;
  4. the bound holds: a burst of /qN reports renders at most 4 lines, and a
     900+-char payload is cut at 900;
  5. the capture is passive: firing /qN reports changes no beacon the pwn
     sees (the nc/* sequence is exactly the notready path's), and the /qN tags
     are never confused with /pl/arr or /pl/restored (the hook still fires).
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
TMPROOT = tempfile.gettempdir()


def check(cond, msg):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAIL += 1


# A stub page: just enough DOM for the notready path (buildUI + attachUI),
# with a page-like beacon that serves its bytes THEN calls the glue's hook,
# exactly like w18-gcquiet4-gck-quiet2-pq.html's beacon() after nc38.
SHIM = r"""
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[2], "utf8");
const QUIET = JSON.parse(process.argv[3] || "[]");   /* [/qN beacons to fire] */
const BURST = process.argv[4] === "burst";

const created = [];
function El(tag, host) {                 /* host=true: the stub page's nodes */
  const e = {
    tagName: String(tag).toUpperCase(), className: "", id: "", style: {},
    styleAttr: "", children: [], parentNode: null, _text: "",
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
    }
  };
  Object.defineProperty(e, "childNodes", { get: function () { return this.children; } });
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
const html = El("html", true), body = El("body", true);
html.appendChild(body);
const document = { createElement: El, body: body, documentElement: html };
const beacons = [], nodesAt = [];
const win = {
  w18status: "pre-plant", w18ready: false,
  location: { search: "?show=1" }        /* the panel's opt-in */
};
/* nc42: the page writes its repair proof on the iso path; p >= 1 is what the
   panel's attach gate accepts (proof()).  The page's own DOM (the panel
   replaces it) and the <html> display:none isoQuiesce leaves behind are
   modelled too, so attach lifts the hide exactly as on device. */
win.__rep = { p: 1, n: 2 };
html.style.display = "none";
const pageNode = El("div", true); pageNode.id = "gc-frames";
body.appendChild(pageNode);;
function pageBeacon(tag, text) {
  beacons.push([tag, String(text)]); nodesAt.push(created.length);
  var f = win.__ncBeacon;
  if (typeof f === "function") { try { f(tag, text); } catch (e) {} }
  return true;
}
win.beacon = pageBeacon;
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

/* the page's quiet reports, served exactly like the page serves them: the
   bytes go out first, then the hook sees them -- BEFORE /pl/arr, which is
   the real order too (/q1 is flushed at the install handoff, before the
   write64 retarget the rows ride on). */
for (var i = 0; i < QUIET.length; i++) {
  win.beacon(QUIET[i][0], QUIET[i][1]);
}
/* the burst case: six segments, only the first four may be kept */
if (BURST) {
  for (var s = 1; s <= 6; s++) {
    win.beacon("RUNNCb2/q" + s, '{"seg":' + s + ',"n":1,"q":"x@' + s + '"}');
  }
}
const nBefore = beacons.length;
/* the landing: /pl/arr (the rows ride inside this hook call), then the
   page's restore -- all in ONE synchronous task, like the page emits it. */
win.beacon("RUNNC/pl/arr", '{"Barr":"0x1","v":"0x1"}');
win.beacon("RUNNC/pl/restored", '{"Barr":"0x1","v":"0x1"}');
/* the event-loop turn after the landing: the panel's queued task */
while (timers.length) { var tt = timers.shift(); try { tt[0](); } catch (e) {} }

const panel = created.filter(function (c) { return c.id === "w18ui"; })[0];
const out = {
  beacons: beacons.slice(),
  nodesAt: nodesAt.slice(),
  attached: !!(panel && body.children.indexOf(panel) >= 0),
  pageNodeGone: !body.children.some(function (c) { return c === pageNode; }),
  htmlDisplay: String(html.style.display || ""),
  panel: panel ? allText(panel).join(" | ") : null,
  created: created.length,
  nBefore: nBefore
};
process.stdout.write(JSON.stringify(out));
"""

Q1 = ('{"seg":1,"end":0,"n":12,"drop":0,"ms":1408,'
      '"q":"write@0>pstep@1>wdone@4>t0@5>_d48@6>t1@7>t2@9>W@11"}')
Q2 = ('{"seg":2,"end":1,"n":8,"drop":0,"ms":9000,'
      '"q":"a0@0>a5skip@1>anchor@3>e2@5>e5a@7>e7@8"}')


def run_shim(js_path, quiet=(), burst=False):
    tmp = tempfile.mkdtemp(prefix="ncq-", dir=TMPROOT)
    try:
        shim = os.path.join(tmp, "shim.js")
        with open(shim, "w", encoding="utf-8") as fh:
            fh.write(SHIM)
        p = subprocess.run(["node", shim, js_path,
                            json.dumps([list(q) for q in quiet]),
                            "burst" if burst else ""],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit("node shim failed:\n%s" % p.stderr)
        return json.loads(p.stdout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    table = offsets.resolve("iPhone18,4", "24A437")
    js, _seq = airpage.render(table)

    # ---- 1. the generated source: capture shape ---------------------------
    check("var QSEEN = [];" in js, "the hook keeps a parse-time QSEEN stash")
    check("QSEEN.length < 4" in js,
          "the stash is bounded at 4 entries")
    check("/\\/q[1-9]$/.test(tag)" in js.replace("\\\\", "\\"),
          "the hook matches tags ending /q1../q9 (nothing else)")
    cap = js.find("QSEEN.length < 4")
    gate = js.find("var kind = hit(tag);", cap)
    check(0 < cap < gate,
          "the stash happens BEFORE the /pl/arr|/pl/restored gate, so the "
          "/qN reports are kept even though the gate ignores them")
    check("String(text).slice(0, 900)" in js,
          "each stashed payload is cut at 900 chars")
    check("quiet window" in js and "why blank:" in js,
          "the panel has a quiet-window section with the why-blank line")
    check("dangling Style::Scope" in js and "RESEARCH.md §1.7.1" in js,
          "the why-blank line names the root cause and the research entry")

    tmp = tempfile.mkdtemp(prefix="ncq-", dir=TMPROOT)
    try:
        path = os.path.join(tmp, "nc-native.js")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(js)
        p = subprocess.run(["node", "--check", path], capture_output=True,
                            text=True)
        check(p.returncode == 0, "node --check the generated glue")

        # ---- 2. with /q1 and /q2: the timeline renders -------------------
        r = run_shim(path, quiet=(("RUNNCb2/q1", Q1), ("RUNNCb2/q2", Q2)))
        pnl = r["panel"] or ""
        check(r["attached"] is True and r["htmlDisplay"] == "block",
              "show=1 + proof: the panel still attaches and lifts the hide "
              "(%s/%r)" % (r["attached"], r["htmlDisplay"]))
        check(r["pageNodeGone"] is True,
              "the attach still replaces the body's children")
        check("quiet window" in pnl and "/cont/quiesce_pre" in pnl,
              "the section names the window: quiesce_pre to the panel")
        check("q1 " + Q1 in pnl,
              "the /q1 line is rendered with its full stage timeline")
        check("q2 " + Q2 in pnl,
              "the /q2 line is rendered with its end-of-run timeline")
        check("write@0>pstep@1" in pnl and "a0@0>a5skip@1>anchor@3" in pnl,
              "the relative-ms stage ids of both segments are readable")
        check(pnl.count("why blank:") == 1,
              "exactly one why-blank line")
        check("?iso=1 hides <html>" in pnl and "Style::Scope" in pnl,
              "the why-blank line says what hid the screen and why")
        # the /qN capture is passive and pre-panel: no node existed while any
        # beacon (the /qN ones included) was on the wire
        check(r["nodesAt"] and all(n == 0 for n in r["nodesAt"]),
              "no node is created while any beacon is on the wire (%s)"
              % r["nodesAt"])
        # the hook still gates: the nc/* sequence is exactly the notready
        # path's, so the capture changed nothing on the wire
        got = [b[0] for b in r["beacons"] if b[0].startswith("nc/")]
        check(got == ["nc/hook", "nc/notready"],
              "the quiet reports add no beacon and the landing still fires "
              "the hook exactly once (%s)" % got)
        check([b[0] for b in r["beacons"]][:2] == ["RUNNCb2/q1", "RUNNCb2/q2"],
              "the /qN reports reach the stub page's wire in order")

        # ---- 3. no /q report: the section says so ------------------------
        r0 = run_shim(path)
        pnl0 = r0["panel"] or ""
        check("no /q1 or /q2 report reached the glue" in pnl0,
              "without quiet reports the section explains their absence")
        check("why blank:" in pnl0,
              "the why-blank line shows even with no timeline (a default "
              "roll still had its blank window)")

        # ---- 4. the bound: burst + truncation ---------------------------
        rb = run_shim(path, quiet=(("RUNNCb2/q1", Q1),), burst=True)
        pnlb = rb["panel"] or ""
        kept = [t for t in pnlb.split(" | ")
                if t.strip().startswith("q") and "@" in t]
        # q1 (Q1) .. q4 kept from the burst: Q1 first, then segments 2..6 ->
        # 6 candidates, capped at 4 stashes total
        check(len(kept) == 4,
              "at most 4 quiet lines render no matter how many /qN reports "
              "fire (%d)" % len(kept))
        check('"seg":5' not in pnlb and '"seg":6' not in pnlb,
              "the 5th and 6th burst segments are dropped, not rendered")
        rt = run_shim(path, quiet=(("RUNNCb2/q1", '{"pad":"' + "x" * 2000 +
                                                          '","q":"y"}'),))
        line = [t for t in (rt["panel"] or "").split(" | ")
                if t.strip().startswith("q1 ")][0]
        check(len(line.strip()) == 3 + 900,
              "a 2000-char payload is cut at 900 chars (%d)" % len(line.strip()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n%s" % ("PASS: all quiet-panel checks passed" if not FAIL
                    else "FAIL: %d check(s) failed" % FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
