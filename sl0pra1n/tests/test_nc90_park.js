/* nc90 offline test: the window park discipline.

   nc85a/nc88a/nc89a died in microtask drains at await boundaries with a
   putByIndex beyond public length over the forged 4 GiB butterfly (the
   commpage/JIT reservations).  The fix has three parts, all in
   prims-portable-15.js + the page:

     1. disarmWin()/armWin(): V's butterfly leaves XA for the parks (Barr,
        its real butterfly), so the dormant header at XA-8 is inert while
        nothing points at it; one P2 element-0 write each.
     2. RHOME: the retarget discipline's restore target.  untgt()/clearV()
        used to hardcode XA -- the first read64Any in a disarmed block would
        have silently RE-ARMED the wide window across the parks.  Now the
        restore goes to the home (XA armed, Barr parked).
     3. the fast-put gates (ww/winWriteRaw, the page's write64): a put is
        only licensed on the fresh header (every expressible index is then
        in-bounds and the store is direct); a damaged XA-8 header must take
        the header-independent retarget write.

   The test extracts the real functions from the committed prims file and
   runs them against a mock of the V-field mechanics (the field is one
   BigInt; setField writes it; nothing else).  The page parts are asserted
   structurally (the page is a 4716-line HTML file; the exact statements and
   their position in the flow are the contract).

   Run: node tests/test_nc90_park.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

const PRIMS = process.argv[2] || path.join(__dirname, '..', 'prims-portable-15.js');
const PAGE = process.argv[3] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const primsSrc = fs.readFileSync(PRIMS, 'utf8');
const pageSrc = fs.readFileSync(PAGE, 'utf8');

/* ---- pull the install-scope functions we exercise, verbatim ---- */
function grab(name, src) {
  const start = src.indexOf('function ' + name + '(');
  if (start < 0) throw new Error(name + ' not found in ' + PRIMS);
  let depth = 0, i = src.indexOf('{', start);
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unterminated ' + name);
}

/* ---- the mock: the V-field is one BigInt; P2 is ready (WOFF = 0n) ---- */
const XA = 0x11225bbd0n;
const Barr = 0x11225a100n;
let field = XA;                 /* V's m_butterfly field */
let RHOME = XA;
const ctx = {
  XA, Barr, WOFF: 0n, W: { '0': 0 }, RHOME,
  fieldOf: null, setField: null, readField: null, writeField: null,
  P2OK: null, tgt: null, untgt: null, clearV: null,
  armWin: null, disarmWin: null, winArmed: null,
  isAddr: (v) => typeof v === 'bigint' && v > 0x10000n && v < 0x1000000000000n && (v & 7n) === 0n,
  f64: (q) => { const b = BigInt(q); return (b > 0xfff7ffffffffffffn || (b & 0x7ff0000000000000n) === 0x7ff0000000000000n) ? NaN : Number(b); },
  HEX: (v) => (v === null || v === undefined) ? null : '0x' + v.toString(16),
  elog: () => {}
};
/* fieldOf/setField through the mock field (the P2 element-0 mechanics):
   the real ones read/write W[WOFF] and bit-cast; the mock keeps the BigInt
   directly so the assertions are exact. */
ctx.P2OK = () => true;
ctx.fieldOf = () => ctx.field;
ctx.setField = (q) => { if (!ctx.isAddr(q)) return false; ctx.field = q; return true; };
ctx.readField = () => ctx.field;
ctx.writeField = (q) => { ctx.field = q; return ctx.field === q; };

/* the real control flow, verbatim out of prims. */
const names = ['tgt', 'untgt', 'clearV', 'armWin', 'disarmWin', 'winArmed'];
const sandboxFn = new Function('ctx', `
  const { XA, Barr, isAddr, HEX, elog, f64 } = ctx;
  let RHOME = ctx.RHOME;
  let field = ctx.field;
  const Vcell = XA;                        /* arrCell+8 = XA+8: in-window, as on device */
  const END = XA + 0x100000000n;
  const inside = (a) => typeof a === 'bigint' && a >= XA && a < END && (a & 7n) === 0n;
  const fieldOf = () => field;
  const setField = (q) => { if (!isAddr(q)) return false; field = q; return true; };
  const readField = () => field;
  const writeField = (q) => { field = q; return field === q; };
  const P2OK = () => true;
  const WOFF = 0n, W = { '0': 0 };
  ${names.map(n => grab(n, primsSrc)).join('\n')}
  return { tgt, untgt, clearV, armWin, disarmWin, winArmed,
           getRHOME: () => RHOME, getField: () => field };
`);
const api = sandboxFn({ XA, Barr, field: XA, RHOME: XA, isAddr: ctx.isAddr, HEX: ctx.HEX, elog: ctx.elog, f64: ctx.f64 });

/* ---- 1. armed: the retarget cycle restores to XA (the old behavior) ---- */
ok(api.getField() === XA, 'A pre: the field starts on XA');
ok(api.tgt(XA + 0x1000n) === true, 'A tgt to an in-window base');
ok(api.getField() === XA + 0x1000n, 'A the field followed the retarget');
ok(api.untgt() === true && api.getField() === XA, 'A untgt restores XA while armed');
ok(api.getRHOME() === XA, 'A RHOME is XA while armed');

/* ---- 2. the park: disarm, retarget, and the restore goes to BARR ---- */
ok(api.disarmWin() === true, 'B disarmWin');
ok(api.getField() === Barr, 'B the field is on Barr');
ok(api.getRHOME() === Barr, 'B RHOME moved to Barr');
ok(api.winArmed() === false, 'B winArmed false while parked');
ok(api.tgt(XA + 0x1000n) === true, 'B a retarget still works parked');
ok(api.untgt() === true && api.getField() === Barr, 'B untgt restores BARR, not XA (the regression)');
ok(api.clearV() === true && api.getField() === Barr, 'B clearV restores BARR while parked');

/* ---- 3. re-arm before the hook ---- */
ok(api.armWin() === true, 'C armWin');
ok(api.getField() === XA && api.getRHOME() === XA, 'C the field and RHOME are back on XA');
ok(api.winArmed() === true, 'C winArmed true again');
ok(api.clearV() === true && api.getField() === XA, 'C clearV restores XA while armed');

/* ---- 4. fail-closed states ---- */
const grown = api.disarmWin();           /* armed -> parked */
ok(grown === true && api.getField() === Barr, 'D parked for the grow case');
/* a JSC grow moved the butterfly somewhere else entirely: neither XA nor Barr */
const grownFn = new Function('ctx', `
  const { XA, Barr, isAddr, HEX, elog, f64 } = ctx;
  let RHOME = Barr;
  let field = 0x123456780n;   /* the grown butterfly: unknown state */
  const fieldOf = () => field;
  const setField = (q) => { if (!isAddr(q)) return false; field = q; return true; };
  const readField = () => field;
  const writeField = (q) => { field = q; return field === q; };
  const P2OK = () => true;
  const WOFF = 0n, W = { '0': 0 };
  ${names.map(n => grab(n, primsSrc)).join('\n')}
  return { armWin, disarmWin, getField: () => field };
`);
const g2 = grownFn({ XA, Barr, field: 0x123456780n, RHOME: Barr, isAddr: ctx.isAddr, HEX: ctx.HEX, elog: ctx.elog, f64: ctx.f64 });
ok(g2.disarmWin() === false && g2.getField() === 0x123456780n, 'D disarmWin refuses an unknown state untouched');
ok(g2.armWin() === true && g2.getField() === XA, 'D armWin still forces XA from an unknown state');

/* ---- 5. the fast-put gate: a damaged header never fast-puts ---- */
const wwSrc = grab('ww', primsSrc);
ok(/RGET\(V, "length"\) !== 0x20000000/.test(wwSrc), 'E ww gates the fast put on the fresh header');
ok(/write64Any\(a, q\)/.test(wwSrc), 'E ww falls back to the retarget write');
const wwrSrc = grab('winWriteRaw', primsSrc);
ok(/RGET\(V, "length"\) !== 0x20000000\) return false/.test(wwrSrc), 'E winWriteRaw fails closed on a damaged header');
const rrSrc = grab('rr', primsSrc);
ok(/P2OK\(\) && fieldOf\(\) !== XA\) return null/.test(rrSrc) || /P2OK\(\) && fieldOf\(\) !== XA/.test(grab('wr', primsSrc)),
   'E the window get refuses while disarmed (no silent Barr reads)');
ok(/RHOME/.test(grab('tgt', primsSrc)) && /RHOME/.test(grab('untgt', primsSrc)), 'E tgt/untgt restore to RHOME');
ok(/tgt\(RHOME\)/.test(grab('clearV', primsSrc)), 'E clearV restores to RHOME');

/* ---- 6. the page: the park discipline is wired at the right stages ---- */
ok(pageSrc.indexOf("cMK('postinst')") > 0, 'F the page has the postinst marker');
const post = pageSrc.indexOf("cMK('postinst')");
const dis = pageSrc.indexOf('window.disarmWin');
const vsb = pageSrc.indexOf("'/vs'");
const gk8 = pageSrc.indexOf('const gk8=');
ok(dis > post && post > 0, 'F disarmWin is called after postinst');
ok(vsb > 0 && vsb < dis, 'F the /vs booking beacon precedes the disarm');
ok(gk8 > dis, 'F the gckill block (the gkRead parks) runs after the disarm');
ok(pageSrc.indexOf('window.armWin') > pageSrc.indexOf("if(ISOND){ try{ await plant8(XA-0x08n") === false ||
   pageSrc.indexOf('window.armWin') < pageSrc.lastIndexOf('await plant8(XA-0x08n,0x2000000020000000n)'),
   'F armWin precedes the pre-hook heal');
const arrB = pageSrc.indexOf("beacon(PLTAG+'/pl/arr'");
ok(pageSrc.indexOf('window.armWin') < arrB, 'F armWin precedes the /pl/arr hook');
const hook = pageSrc.indexOf('hit(tag)');
ok(pageSrc.indexOf("write64(arrCell+0x08n,Barr)") > arrB, 'F the chain-owned restore follows the hook');
/* the page's own write64 gate */
const w64 = pageSrc.indexOf("RGET(ARR,'length')!==0x20000000");
ok(w64 > 0 && w64 < post, 'F the page write64 gate sits in the E5 block (before postinst)');

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
