/* nc117 offline test: the pwn-integrated read-only WebInspector proof (?cap=1).

   The acceptance goal left open by nc120a (SUBQ-PLAN2 §1): WebInspector
   read-only attachability/evidence captured WITHOUT killing the pwn session
   (nc105a: a mid-hold PARALLEL attach killed the claim).  The design reuses
   the pwn's own automation session -- the same `session.execute_script` the
   hold probe already runs once per tick -- never a second attach.

   Contract under test (arroll.py):

     1. CAP_JS evaluates read-only exactly: location.href, w18info.base,
        read64Any(base), addrof(__D), __nc.runRow(0), panel #w18ui
        textContent, <html> display, __pg.g, __rep -- each field isolated in
        its own try/catch, one JSON return.
     2. ONLY runRow(0) is ever called: run()/runRow(i>0) re-plant through the
        armed window after /pl/restored and destroy Barr (nc-native.js:752-775).
        Row 0 is the read-only slot probe ("nothing planted").
     3. textContent, not innerText: innerText is layout-dependent and may be
        "" under the isoQuiesce display:none (the panel root is only lifted
        by attachUI after proof()).
     4. The capture is wired into the hold loop guarded by
        cap_on && !cap_done && alive && el >= CAP_AT_S (after y1 by
        construction: hold only starts once install+selftest+phasec gated),
        booked once as drv/cap through marker(..., cap=3500).
     5. capture_proof reuses probe_timeout() and the same execute_script
        wait_for shape as probe_tab (the pwn's one session).

   The JS half runs CAP_JS verbatim against a mocked page world (the mock
   mirrors the real page: w18info.base is a HEX() STRING -- prims sets
   `base: HEX(XA)`; runRow returns the row's J() JSON; #w18ui carries
   textContent).  The Python half is asserted structurally (arroll.py is
   imported by the pwn in-process; the statements and their guards are the
   contract).

   Run: node tests/test_nc117_cap.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

const ARROLL = process.argv[2] || path.join(__dirname, '..', 'arroll.py');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const arrollSrc = fs.readFileSync(ARROLL, 'utf8');

/* ---- extract CAP_JS verbatim from the Python source ----
   CAP_JS is a parenthesized concatenation of double-quoted Python literals;
   collect them and concatenate with Python escape rules (the committed
   literals use no backslashes, but unescape anyway so the test survives
   benign edits). */
function extractCapJs(src) {
  const start = src.indexOf('CAP_JS = (');
  if (start < 0) throw new Error('CAP_JS not found in ' + ARROLL);
  const end = src.indexOf('\n\n\ndef cap_wanted', start);
  if (end < 0) throw new Error('CAP_JS block end not found');
  const block = src.slice(start, end);
  const lits = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  let m;
  while ((m = re.exec(block)) !== null) lits.push(m[1]);
  if (!lits.length) throw new Error('no string literals in CAP_JS block');
  return lits.map((s) => s
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, '\\')).join('');
}

const CAP_JS = extractCapJs(arrollSrc);

/* ---- the mock: a held, gated, healthy-chain page world ----
   Values echo nc120a's beacons (base/addrof family 0x10f../0x112..,
   S=0x19f0000, rep {p,win,heal}) so a mis-read field cannot pass by
   accident.  The mock's base is a STRING: prims sets `base: HEX(XA)`. */
function mockWorld(overrides) {
  const rowCalls = [];
  const D = { __v: 'ARR' };
  const w = {
    rowCalls, D,
    window: Object.assign({
      w18info: { base: '0x10f25ba80', stage: 'installed' },
      read64Any: (a) => {
        if (typeof a !== 'bigint' || a <= 0n) throw new TypeError('bad addr');
        return 0x8000074be404000n;      /* the planted-table header family */
      },
      addrof: (o) => (o === D ? 0x10fd8c4f0n : 0n),
      __D: D,                           /* the page's document object (page:719) */
      __nc: { runRow: (i) => { rowCalls.push(i); return '{"v":"st:..."}'; } },
      __pg: { g: 1, S: 0x19f0000 },
      __rep: { p: true, win: 1, heal: 1 },
    }, overrides && overrides.window),
    location: { href: 'https://192.0.2.4:8443/w18-gcquiet4-gck-quiet2-pq.html'
      + '?os=1699717277&iso=1&dbnore=1&nc=1&cap=1' },
    document: Object.assign({
      getElementById: (id) => (id === 'w18ui'
        ? { textContent: 'gate S=0x19f0000 (pf) \u00b7 read64Any=function' }
        : null),
      documentElement: { style: { display: 'none' } },
    }, overrides && overrides.document),
  };
  return w;
}

function evalCapJs(w) {
  /* execute_script wraps the script in a function body -- `return` at top
     level, exactly like WebDriver/pymobiledevice3 does. */
  const fn = new Function('window', 'location', 'document', CAP_JS);
  return JSON.parse(fn(w.window, w.location, w.document));
}

/* ---- A. the healthy-world capture: all 9 fields, exact mock values ---- */
const wA = mockWorld(null);
const outA = evalCapJs(wA);
const KEYS = ['href', 'base', 'rd0', 'D', 'row0', 'ui', 'hdisp', 'pg', 'rep'];
ok(KEYS.every((k) => k in outA), 'A all 9 proof fields present: ' + Object.keys(outA).join(','));
ok(Object.keys(outA).length === 9, 'A exactly 9 fields (one JSON return)');
ok(outA.href === wA.location.href, 'A href = the roll URL (cap=1 visible: '
  + /cap=1/.test(outA.href) + ')');
ok(outA.base === '0x10f25ba80', 'A base = w18info.base verbatim (HEX string)');
ok(outA.rd0 === '0x8000074be404000', 'A rd0 = read64Any(BigInt(base)) as 0x-hex');
ok(outA.D === '0x10fd8c4f0', 'A D = addrof(window.__D) as 0x-hex');
ok(outA.row0 === '{"v":"st:..."}', 'A row0 = the runRow(0) return');
ok(wA.rowCalls.length === 1 && wA.rowCalls[0] === 0, 'A exactly one runRow call, index 0 (got '
  + JSON.stringify(wA.rowCalls) + ')');
ok(outA.ui === 'gate S=0x19f0000 (pf) \u00b7 read64Any=function',
  'A ui = #w18ui textContent (readable under display:none)');
ok(outA.hdisp === 'none', 'A hdisp = documentElement.style.display booked separately');
ok(outA.pg === '1', 'A pg = String(__pg && __pg.g)');
ok(outA.rep === '{"p":true,"win":1,"heal":1}', 'A rep = JSON.stringify(__rep)');

/* ---- B. isolation: one exploding field must not sink the others ---- */
{
  const full = mockWorld(null);
  full.window.read64Any = () => { throw new TypeError('boom'); };
  const outB = evalCapJs(full);
  ok(outB.rd0 === 'x:boom', 'B exploding read64Any -> rd0 = x:boom (got ' + outB.rd0 + ')');
  ok(outB.base === '0x10f25ba80' && outB.D === '0x10fd8c4f0' && outB.pg === '1'
     && outB.href === full.location.href && outB.rep === '{"p":true,"win":1,"heal":1}',
     'B the other 8 fields survive the rd0 throw');
  ok(full.rowCalls.length === 1 && full.rowCalls[0] === 0,
     'B runRow(0) still ran exactly once');
}
{
  const full = mockWorld(null);
  full.document.getElementById = () => { throw new Error('nodoM'); };
  const outC = evalCapJs(full);
  ok(outC.ui === 'x:nodoM', 'C exploding getElementById -> ui = x:nodoM');
  ok(outC.rd0 === '0x8000074be404000' && outC.row0 === '{"v":"st:..."}',
     'C the memory fields survive the DOM throw');
}
{
  const full = mockWorld(null);
  full.document.getElementById = () => null;   /* panel never attached */
  const outD = evalCapJs(full);
  ok(outD.ui === null, 'D #w18ui absent -> ui=null (itself a verdict), no throw');
  ok(outD.hdisp === 'none', 'D hdisp still booked when the panel is absent');
}

/* ---- E. hard safety rules on the committed CAP_JS (structural) ---- */
ok(CAP_JS.startsWith('return (function(){') && CAP_JS.endsWith('})();'),
   'E CAP_JS shape: one IIFE, one JSON.stringify return');
ok(/__nc\.runRow\(0\)/.test(CAP_JS), 'E runRow(0) is the only row invocation');
ok(!/__nc\.run\(/.test(CAP_JS), 'E run() is never called (re-plants, destroys Barr)');
ok(!/runRow\(\s*[^\s0)]/.test(CAP_JS), 'E runRow(i>0) is never called');
ok(!/write64Any|write64|fakeobj|containing|__fake|putByVal|\.fill\(/.test(CAP_JS),
   'E no write/primitive verbs in CAP_JS (read-only by construction)');
ok(/getElementById\('w18ui'\)/.test(CAP_JS) && /textContent/.test(CAP_JS)
   && !/innerText/.test(CAP_JS),
   'E panel read via textContent, never innerText (display:none-safe)');
ok(!/window\.beacon|location\s*=\s*|navigate|reload|\.close\(\)/.test(CAP_JS),
   'E no page-side booking/navigation from the driver eval');

/* ---- F. the arroll.py wiring (structural: the pwn imports it in-process) ---- */
ok(/def marker\(tag, what, payload="", cap=400\):/.test(arrollSrc)
   && /urllib\.parse\.quote\(payload\[:cap\]\)/.test(arrollSrc),
   'F marker() grew the cap kwarg and slices payload[:cap]');
ok(/marker\(tag, "cap", json\.dumps\(pay, separators=\(",", ":"\)\), cap=3500\)/.test(arrollSrc),
   'F the proof is booked as drv/cap with cap=3500 (server truncates nothing)');
ok(/CAP_AT_S = 30\.0/.test(arrollSrc) && /W18_CAP_AT/.test(arrollSrc),
   'F CAP_AT_S=30 default, W18_CAP_AT override');
ok(/def cap_wanted\(url, plan=None\):/.test(arrollSrc)
   && /for k, v in effective_pairs\(url, plan\):/.test(arrollSrc)
   && /return str\(v\) == "1"/.test(arrollSrc),
   'F cap_wanted reads ?cap=1 from the effective roll params (plan-aware, '
   + 'still the == "1" opt-in)');
ok(/cap_on = cap_wanted\(url, plan\)/.test(arrollSrc) && /cap_done = False/.test(arrollSrc),
   'F hold loop arms cap_on/cap_done next to the probe state (plan passed)');
ok(/if cap_on and not cap_done and alive and el >= CAP_AT_S:/.test(arrollSrc),
   'F capture guard: once, on a live tab, at/after CAP_AT_S');
ok((arrollSrc.match(/await capture_proof\(/g) || []).length === 1,
   'F exactly one capture call site (one eval per roll, no repeat attach)');
ok(arrollSrc.indexOf('next_probe = el +') < arrollSrc.indexOf('if cap_on and not cap_done'),
   'F the capture sits inside the probe tick, after the cadence update');
ok(/rec\["cap"\] = "done@%\.0fs" % el/.test(arrollSrc),
   'F AROUT records the capture second (rec["cap"])');
ok(/await asyncio\.wait_for\(session\.execute_script\(CAP_JS, \[\]\), to\)/.test(arrollSrc)
   && /to = probe_timeout\(\)/.test(arrollSrc),
   'F capture_proof = the probe_tab session/timeout shape (the pwn\'s ONE session)');
ok(/pay\.update\(ok=0, err="timeout\(%\.0fs\)" % to\)/.test(arrollSrc),
   'F a wedged JS thread books ok=0 err=timeout (itself a verdict)');
ok(/pay\.update\(ok=1, v=str\(val\)\[:3000\]\)/.test(arrollSrc),
   'F the proof JSON is booked (v capped at 3000 < the 3500 marker cap)');
ok(!/_get_screenshot_as_base64|screenshot_as_base64|cdp_screencast/.test(arrollSrc),
   'F no WebDriver screenshot in the capture path (SUBQ-PLAN2 \u00a71.4: skipped)');

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
