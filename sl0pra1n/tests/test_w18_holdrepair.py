#!/usr/bin/env python3
"""Offline tests for hold repair (RESEARCH.md §2.4.1) -- no device, no browser.

    python3 tests/test_w18_holdrepair.py

What is enforced, statically or in node against stubs:

  1. syntax: every inline <script> of the page still parses (check-page-js.py when present);
  2. when git history is present, the pre-landing page is the pre-ee94595 page: the whole document up to the
     install block is byte-identical to `ee94595^`, the two trailing script
     blocks are byte-identical (the load-time holdcheck IIFE is gone), and the
     line diff against that page contains no replacement or deletion -- only
     marked repair insertions;
  3. the repair runs at the end of the SUCCESS path (after the rows and the
     post-rows defuse, before the terminal /budget and the `return`), and the
     E3 repair stays on the fallback path; without ?repair=1 the only thing the
     success path evaluates is the flag lookup;
  4. holdcheck is defined lazily inside the repair branch only: no
     window.holdcheck at load, and none when the flag is absent;
  5. in node, the repair branch is extracted VERBATIM and run with stubs:
     repair=0 does one URL lookup and nothing else (no read, no write, no
     beacon, no global); repair=1 books arrOk:1/evOk:1/dfz:1, keeps the payload
     in window.__holdrepair, and leaves holdcheckJSON()/holdcheck.pressure()
     defined with a clean verdict;
  6. holdcheck, extracted VERBATIM, classifies clean / E3-alias / XA-fake /
     non-pointer cells from raw qwords only, and never dereferences them.
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "w18-gcquiet4-gck-quiet2-pq.html")
N = [0]

# the landing point: the chain's prims-install block.  Everything before it is
# the pre-landing path (load, pool, spray, trigger, a/e stages).
LANDING = "if(typeof window.__w18install!=='function'){"


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


html = open(PAGE, encoding="utf-8").read()

# ---- 1. syntax ------------------------------------------------------------
checker = os.path.join(ROOT, "check-page-js.py")
if os.path.exists(checker):
    p = subprocess.run([sys.executable, checker, PAGE],
                       capture_output=True, text=True)
    ok(p.returncode == 0 and "FAIL" not in p.stdout,
       "syntax: every inline <script> of the page parses")
else:
    print("SKIP  syntax check (check-page-js.py not shipped)")

# ---- 2. the pre-landing page is the pre-ee94595 page ----------------------
BLOCK = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S)


def scripts(text):
    return [m.group("body") for m in BLOCK.finditer(text)
            if "src=" not in m.group("attrs") and m.group("body").strip()]


nb = scripts(html)
p = subprocess.run(["git", "-C", ROOT, "show",
                    "ee94595^:w18-gcquiet4-gck-quiet2-pq.html"],
                   capture_output=True, text=True)
if p.returncode != 0 or not p.stdout:
    print("SKIP  pre-ee94595 git-history checks (commit not present)")
else:
    old = p.stdout
    OLD_RETRY_BLOCK = (
        "    let at=0; try{ at=parseInt(sessionStorage.getItem('c43try-'+RUNID)"
        "||'0',10)||0; }catch(e){}\n"
        "    const RT=parseInt(q.get('retry')||'0',10);\n"
        "    log('FAIL no fake touch (try '+at+'/'+RT+') mism='+mism+' diag='+"
        "JSON.stringify(diag)); beacon(RUNID+'/nofake', JSON.stringify({at,RT,"
        "mism,diag}));\n"
        "    if(at<RT){ try{ sessionStorage.setItem('c43try-'+RUNID,String(at+1)); "
        "}catch(e){} setTimeout(()=>location.reload(),300); return; }\n"
        "    beacon(RUNID+'/done',JSON.stringify({err:'no-fake'})); "
        "window.__done=true; return; }")
    NEW_NOFAKE_BLOCK = (
        "    log('FAIL no fake touch mism='+mism+' diag='+JSON.stringify(diag)); "
        "beacon(RUNID+'/nofake', JSON.stringify({mism,diag}));\n"
        "    beacon(RUNID+'/done',JSON.stringify({err:'no-fake'})); "
        "window.__done=true; return; }")
    ok(old.count(OLD_RETRY_BLOCK) == 1,
       "retry-removal: the pre-ee94595 page carries the old retry block once")
    ok(html.count(NEW_NOFAKE_BLOCK) == 1 and "c43try-" not in html and
       "q.get('retry')" not in html and "location.reload" not in html,
       "retry-removal: page-level retry/sessionStorage/self-reload is gone; "
       "nofake emits nofake + done err:no-fake directly")
    old = old.replace(OLD_RETRY_BLOCK, NEW_NOFAKE_BLOCK)
    i, j = html.find(LANDING), old.find(LANDING)
    ok(i > 0 and j > 0 and html[:i] == old[:j],
       "pre-landing: every byte before the install block is the pre-ee94595 "
       "page with only the retry-removal change (%d bytes)" % i)
    ob = scripts(old)
    ok(len(nb) == len(ob) == 3, "pre-landing: the page still has 3 inline scripts")
    ok(nb[1] == ob[1] and nb[2] == ob[2],
       "pre-landing: the trailing script blocks are byte-identical (no load-time "
       "holdcheck IIFE)")
    import difflib
    sm = difflib.SequenceMatcher(None, old.splitlines(True), html.splitlines(True),
                                autojunk=False)
    tags = set(t for t, a, b, c, d in sm.get_opcodes())
    ok(tags <= {"equal", "insert"},
       "pre-landing: the page is the pre-ee94595 page (minus page retry) plus "
       "insertions only (no other statement replaced or deleted)")

# ---- 3. the repair gate and its placement --------------------------------
ok(html.count("q.get('repair')==='1'") == 2,
   "gate: ?repair=1 is read at exactly two post-landing points (success + E3)")
i_gate = html.index("if(q.get('repair')==='1'){")
i_rest = html.index("beacon(PLTAG+'/pl/restored'")
i_rep = html.index("beacon(PLTAG+'/repair'")
i_bud = html.index("beacon(PLTAG+'/budget'", i_gate)
i_ret = html.index("return;", i_bud)
ok(i_rest < i_gate,
   "order: the success-path repair sits after the rows' butterfly restore")
ok(i_gate < i_rep < i_bud < i_ret,
   "order: it runs before the terminal /budget and before the success return")
i_e3gate = html.index("q.get('repair')==='1'", i_ret)
ok(i_e3gate > i_ret and html.index("beacon(RUNID+'/repair'", i_ret) > i_ret,
   "fallback: the E3 repair is still there, after the success return")
ok("window.__EV=null" not in html and "window.__fake=null" not in html,
   "M2: no root drop of __EV/__fake is performed (refused, see the report)")
ok(html.count("window.__holdrepair=hrp;") == 1 and
   html.count("window.__holdrepair=rp;") == 1,
   "repair: both repair passes keep their payload in window.__holdrepair")

# ---- 4. holdcheck is lazy -------------------------------------------------
i_hc = html.index("window.holdcheck = function")
ok(html.count("window.holdcheck = function") == 1 and i_gate < i_hc < i_bud,
   "holdcheck: defined exactly once, inside the success repair branch")
ok("holdcheck" not in nb[2],
   "holdcheck: the trailing script has no holdcheck (nothing at load)")
ok(re.search(r"^\(function \(\) \{$", html, re.M) is None,
   "holdcheck: the IIFE is not at top level")
ok(html[:i_gate].count("window.holdcheck") == 0,
   "holdcheck: no window.holdcheck exists before the repair point")

# ---- 5a. the repair branch, verbatim, in node -----------------------------
k = html.index("}catch(e){ try{ beacon(PLTAG+'/repairerr'", i_gate)
branch = html[i_gate:k]
ok(branch.rstrip().endswith("})();\n                        }"),
   "repair: the success branch is extracted verbatim from the page")

NODE = r"""
const src = require("fs").readFileSync(process.argv[2], "utf8");
const arrCell = 0x100000000n, evCell = 0x100000100n, Barr = 0x200000000n,
      evReal = 0x300000000n;
function run(qv) {
  const calls = { reads: [], writes: [], beacons: [], dfz: 0 };
  const mem = {};
  mem[arrCell + 8n] = Barr;
  mem[evCell + 0x18n] = evReal;
  const q = { get: (k) => (k === 'repair' ? qv : null) };
  const read64Any = (a) => { calls.reads.push(a.toString(16));
    return (a in mem) ? mem[a] : null; };
  const write64Any = (a, v) => { calls.writes.push(a.toString(16));
    mem[a] = v; return true; };
  const HEX = (v) => '0x' + v.toString(16);
  const beacon = (t, d) => calls.beacons.push([t, d]);
  const win = {
    __ARR: {}, __EV: {}, __D: {}, __H: [], __H2: [], __P2: [],
    __touches: [1], __lists: [1], w18info: { base: '0x111000000' },
    addrof: (o) => (o === win.__ARR ? arrCell : evCell),
    read64Any: (a) => (a in mem) ? mem[a] : null,
    defuseResolvers: () => { calls.dfz++; }
  };
  const fn = new Function('q', 'read64Any', 'write64Any', 'evCell', 'arrCell',
                          'Barr', 'HEX', 'beacon', 'PLTAG', 'window', src);
  fn(q, read64Any, write64Any, evCell, arrCell, Barr, HEX, beacon, 'runid', win);
  return { calls, win };
}
const off = run(null);
const on = run('1');
const hc = on.win.holdcheckJSON ? JSON.parse(on.win.holdcheckJSON()) : null;
process.stdout.write(JSON.stringify({
  off: { reads: off.calls.reads.length, writes: off.calls.writes.length,
         beacons: off.calls.beacons.length, dfz: off.calls.dfz,
         hc: typeof off.win.holdcheck, hcj: typeof off.win.holdcheckJSON,
         hr: typeof off.win.__holdrepair },
  on: { reads: on.calls.reads.map(String), writes: on.calls.writes.map(String),
        beacons: on.calls.beacons.map((b) => [b[0], JSON.parse(b[1])]),
        dfz: on.calls.dfz, hc: typeof on.win.holdcheck,
        hcj: typeof on.win.holdcheckJSON,
        hp: typeof (on.win.holdcheck && on.win.holdcheck.pressure),
        hr: on.win.__holdrepair, verdict: hc && hc.verdict,
        corrupt: hc && hc.corrupt, alive: hc && hc.alive }
}));
"""

tmp = tempfile.mkdtemp(prefix="w18hold-")
try:
    nodef = os.path.join(tmp, "repair-branch.js")
    srcf = os.path.join(tmp, "repair-branch-src.js")
    with open(nodef, "w", encoding="utf-8") as fh:
        fh.write(NODE)
    with open(srcf, "w", encoding="utf-8") as fh:
        fh.write(branch + "\n")
    p = subprocess.run(["node", nodef, srcf], capture_output=True, text=True)
    ok(p.returncode == 0, "repair: the branch runs in node (verbatim page code)")
    import json
    r = json.loads(p.stdout)
    ok(r["off"]["reads"] == 0 and r["off"]["writes"] == 0 and
       r["off"]["beacons"] == 0 and r["off"]["dfz"] == 0,
       "repair=0: no memory read/write, no beacon, no defuse")
    ok(r["off"]["hc"] == "undefined" and r["off"]["hcj"] == "undefined" and
       r["off"]["hr"] == "undefined",
       "repair=0: no holdcheck/holdcheckJSON/__holdrepair global is created")
    ok(len(r["on"]["beacons"]) == 1 and r["on"]["beacons"][0][0] == "runid/repair",
       "repair=1: exactly one /repair beacon")
    rp = r["on"]["beacons"][0][1]
    ok(rp["arrOk"] == 1 and rp["evOk"] == 1 and rp["dfz"] == 1,
       "repair=1: arrOk:1 evOk:1 dfz:1 (butterfly, m_wrapped, defuse)")
    ok(r["on"]["hc"] == "function" and r["on"]["hcj"] == "function" and
       r["on"]["hp"] == "function",
       "repair=1: holdcheck, holdcheckJSON and holdcheck.pressure exist after")
    ok(r["on"]["hr"] and r["on"]["hr"]["arrOk"] == 1,
       "repair=1: the payload is kept in window.__holdrepair")
    ok(r["on"]["verdict"] == "clean" and r["on"]["corrupt"] is False and
       r["on"]["alive"] is True,
       "repair=1: holdcheckJSON reports a clean, alive verdict")
finally:
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

# ---- 5b/6. holdcheck, verbatim, in node -----------------------------------
m = re.search(r"\(function \(\) \{\n\s+function hx\(v\).*?\n\s*\}\)\(\);", html, re.S)
ok(m is not None, "holdcheck: the IIFE is extracted verbatim from the page")
src = m.group(0)
ok("window.holdcheck = function ()" in src and
   "window.holdcheck.pressure = function (mb, turns)" in src,
   "holdcheck: both the verdict function and the pressure probe are exposed")

NODE = r"""
const src = require("fs").readFileSync(process.argv[2], "utf8");
function mk(edge, wrap, opts) {
  opts = opts || {};
  const asked = [];
  const win = {
    __ARR: { name: "ARR" }, __EV: { name: "EV" }, __D: {}, __H: [], __H2: [],
    __P2: [], __touches: [], __lists: [], w18info: { base: "0x111000000" },
    addrof: (o) => o.name === "ARR" ? 0x100000000n : 0x100000100n,
    read64Any: (a) => { asked.push(a.toString(16));
      if (a === 0x100000008n) return edge;
      if (a === 0x100000118n) return wrap;
      throw new Error("unexpected deref " + a.toString(16)); }
  };
  if (opts.noPrims) delete win.read64Any;
  (new Function("window", src))(win);
  const out = win.holdcheck();
  out.asked = asked;
  return out;
}
const r = {};
r.clean = mk(0x200000000n, 0x300000000n);
r.alias = mk(0x200000000n, 0x200000000n - 0x14n);
r.xa    = mk(0x111000000n, 0x300000000n);
r.nonptr= mk(3n, 0x300000000n);
r.noprims = mk(0n, 0n, { noPrims: true });
r.pressure = typeof mk(0x200000000n, 0x300000000n).ok === "boolean";
process.stdout.write(JSON.stringify(r));
"""

tmp = tempfile.mkdtemp(prefix="w18hold-")
try:
    nodef = os.path.join(tmp, "holdcheck.js")
    srcf = os.path.join(tmp, "holdcheck-src.js")
    with open(nodef, "w", encoding="utf-8") as fh:
        fh.write(NODE)
    with open(srcf, "w", encoding="utf-8") as fh:
        fh.write(src + "\n")
    p = subprocess.run(["node", nodef, srcf], capture_output=True, text=True)
    ok(p.returncode == 0, "holdcheck: runs in node (verbatim page code)")
    import json
    r = json.loads(p.stdout)
    ok(r["clean"]["verdict"] == "clean" and r["clean"]["corrupt"] is False,
       "holdcheck: two plausible, non-aliased pointers -> clean")
    ok(r["alias"]["evAlias"] is True and r["alias"]["corrupt"] is True and
       r["alias"]["verdict"] == "corrupted-alive",
       "holdcheck: m_wrapped == arrEdge-0x14 (the E3 alias) -> corrupted-alive")
    ok(r["xa"]["arrIsXA"] is True and r["xa"]["arrFake"] is True,
       "holdcheck: [arrCell+8] == XA -> fake butterfly flag")
    ok(r["nonptr"]["arrFake"] is True,
       "holdcheck: a non-pointer [arrCell+8] -> fake butterfly flag")
    ok(r["noprims"].get("err") == "no-prims",
       "holdcheck: without the primitives it reports no-prims, never throws")
    ok(all("100000008" in a or "100000118" in a for a in r["clean"]["asked"]),
       "holdcheck: only the two cell fields were read (no deref of the values)")
finally:
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

print("ALL PASS (%d checks)" % N[0])
