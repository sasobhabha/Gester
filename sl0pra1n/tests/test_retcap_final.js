/* tests/test_retcap_final.js -- offline end-to-end tests for
   native-call/retcap_final.js (RESEARCH.md §1.3.4).

   Uses the existing nc124 RAM world (tests/nc124_world.js) for the chunk,
   NCX primitives and RAM read/write, and replaces only Intl.Segmenter with
   a trigger model faithful to the 24A437 ICU path:
     - a fresh iterator's first next() calls the UText provider;
       chunkNativeStart=0 skips setNativeIndex(0) and reaches _utext_next32
       with x1=[ut+0x10]; chunkNativeStart=1 takes setNativeIndex(0) with x1=0;
     - a pre-advanced iterator is served by the warm BreakCache and never
       calls the provider (the Guava capgid sentinel failure);
     - the model executes the planted call chain (pivot, retcap, invoke with
       the bit1=1 selector, D-A, _getgid, and a test-only 64-bit echo callee).

   Run: node tests/test_retcap_final.js
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const W = require('./nc124_world.js');

const ROOT = path.join(__dirname, '..');
const NC = path.join(ROOT, 'nc-native.js');
const HELPER = path.join(ROOT, 'native-call', 'retcap_final.js');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const U64 = 0xffffffffffffffffn;
const M = 0x7fffffffffn;
const ECHO_SLOT = 0x2a0001000n, ECHO_TGT = 0x2a0000000n;
const RC = { slot: 0x1ef1affa8n, target: 0x1d2b7ed30n };
const PV = { slot: 0x1eb3a9308n, target: 0x1a353425cn };
const IV = { slot: 0x1ebecba28n, target: 0x1abde7cd8n };
const DA = { slot: 0x1e8fe5fc8n, target: 0x184191238n };
const GID = { slot: 0x271421dc0n, target: 0x237f0431cn };

function writeQ(RAM, a, q) {
  a = BigInt(a); q = BigInt(q) & U64;
  for (let i = 0n; i < 8n; i++) {
    const at = a + i, w = at & ~7n, sh = 8n * (at & 7n);
    const cur = RAM.get(w) || 0n;
    const b = Number((q >> (8n * i)) & 0xffn);
    RAM.set(w, (cur & ~(0xffn << sh)) | (BigInt(b) << sh));
  }
}
function qword(target, S) { return 0x8000000000000000n | (target + S); }
function readQ(RAM, a) {
  a = BigInt(a);
  let q = 0n;
  for (let i = 0n; i < 8n; i++) {
    const at = a + i, w = at & ~7n, sh = 8n * (at & 7n);
    const b = ((RAM.get(w) || 0n) >> sh) & 0xffn;
    q |= b << (8n * i);
  }
  return q;
}

function addGates(world, S) {
  const RAM = world.RAM;
  const RC_PFX = [0xa9be4ff4d503237fn, 0x910043fda9017bfdn,
    0xf9400808aa0003f3n, 0xf9001260d63f091fn, 0xa8c24ff4a9417bfdn,
    0x3900201fd65f0fffn];
  writeQ(RAM, RC.slot + S, qword(RC.target, S));
  for (let i = 0; i < 6; i++) writeQ(RAM, RC.target + S + 8n * BigInt(i), RC_PFX[i]);
  writeQ(RAM, PV.slot + S, qword(PV.target, S));
  writeQ(RAM, PV.target + S, 0xd61f087fa9400003n);
  writeQ(RAM, IV.slot + S, qword(IV.target, S));
  writeQ(RAM, IV.target + S, 0xa9bd57f6d503237fn);
  writeQ(RAM, DA.slot + S, qword(DA.target, S));
  writeQ(RAM, DA.target + S, 0xb40000c8f9400008n);
  writeQ(RAM, GID.slot + S, qword(GID.target, S));
  writeQ(RAM, ECHO_SLOT + S, qword(ECHO_TGT, S));
}

function installSegModel(world, S) {
  const RAM = world.RAM;
  const kernel = world.kernel;
  kernel.providerCalls = [];
  kernel.cacheServed = 0;
  kernel.gidCalls = 0;
  kernel.retcapCalls = 0;
  kernel.pivotCalls = 0;
  kernel.invokeCalls = 0;
  kernel.daCalls = 0;
  kernel.echoCalls = 0;
  kernel.echoArgs = [];
  let seq = 1;

  function isKnown(q) {
    if (q == null) return false;
    const t = BigInt(q) & M;
    return t === RC.target + S || t === PV.target + S || t === GID.target + S ||
           t === IV.target + S || t === DA.target + S || t === ECHO_TGT + S;
  }
  function dispatch(q, x0, x1, x2, x3) {
    if (q == null) throw new Error('null callee');
    const t = BigInt(q) & M;
    if (t === RC.target + S) {
      kernel.retcapCalls++;
      const P = BigInt(x0);
      const cal = RAM.get(P + 0x10n);
      if (cal == null) throw new Error('retcap null [P+0x10]');
      const ret = dispatch(cal, P, x1, x2, x3) & U64;
      RAM.set(P + 0x20n, ret);
      return ret;
    }
    if (t === PV.target + S) {
      kernel.pivotCalls++;
      const a = BigInt(x0);
      const q3 = RAM.get(a);
      const nx0 = RAM.get(a + 8n);
      if (q3 == null || nx0 == null) throw new Error('pivot bad [ut]');
      return dispatch(q3, nx0, x1, x2, x3);
    }
    if (t === GID.target + S) {
      kernel.gidCalls++;
      return 0x1f5n;
    }
    if (t === IV.target + S) {
      kernel.invokeCalls++;
      const P = BigInt(x1);
      const x8 = RAM.get(P + 0x30n);
      if (x8 == null || x8 < 8n) throw new Error('invoke selector <8');
      if ((x8 & 2n) === 0n) throw new Error('invoke bit1=0 free tail');
      if ((x8 & 4n) !== 0n) throw new Error('invoke bit2 unexpected');
      const B = x8 & ~7n;
      const cal = RAM.get(B);
      const x0v = P + 0x18n;
      const x1v = RAM.get(P) || 0n;
      const x2v = RAM.get(P + 8n) || 0n;
      const x3v = RAM.get(P + 0x10n) || 0n;
      return dispatch(cal, x0v, x1v, x2v, x3v);
    }
    if (t === DA.target + S) {
      kernel.daCalls++;
      const P3 = BigInt(x0);
      const P2 = RAM.get(P3);
      if (P2 == null) throw new Error('DA bad [P3]');
      const x0v = RAM.get(BigInt(P2) + 8n) || 0n;
      const cal = RAM.get(BigInt(P2) + 0x10n);
      const x2v = RAM.get(BigInt(P2) + 0x30n) || 0n;
      return dispatch(cal, x0v, x1, x2v, x3);
    }
    if (t === ECHO_TGT + S) {
      kernel.echoCalls++;
      kernel.echoArgs.push({ x0: BigInt(x0), x1: BigInt(x1),
                             x2: BigInt(x2), x3: BigInt(x3) });
      return (0x1122334455667788n ^ BigInt(x1)) & U64;
    }
    throw new Error('unknown callee target 0x' + t.toString(16));
  }

  function Seg() {
    return {
      segment: function () {
        const srcBi = 0x190000000n + BigInt(seq++) * 0x10000n;
        return {
          containing: function () { return null; },
          [Symbol.iterator]: function () {
            const bi = 0x1a0000000n + BigInt(seq++) * 0x10000n;
            const u = bi + 0x88n;
            RAM.set(u, 0x345ad82cn);
            RAM.set(u + 0x10n, 600n);
            RAM.set(u + 0x18n, 600n);
            RAM.set(u + 0x20n, 0n);
            RAM.set(u + 0x28n, 0x100n);
            RAM.set(u + 0x30n, world.__hb);
            RAM.set(u + 0x38n, world.w.window.__pg.pf);
            const itCell = 0x140000000n + BigInt(seq++) * 0x100n;
            RAM.set(itCell + 0x10n, bi);
            const st = { warm: false, calls: 0, path: null };
            const it = { __cell: itCell };
            it[Symbol.iterator] = function () { return it; };
            it.next = function () {
              st.calls++;
              if (st.warm) {
                kernel.cacheServed++;
                return { value: undefined, done: true };
              }
              const Tb = RAM.get(u + 0x38n);
              const pq = Tb == null ? null : RAM.get(Tb + 0x20n);
              const start = RAM.get(u + 0x20n) || 0n;
              let path, x1;
              if (start > 0n) {
                /* setNativeIndex(0): i<chunkNativeStart -> provider, x1=0 */
                path = 'setNativeIndex'; x1 = 0n;
              } else {
                /* setNativeIndex(0) skipped; _utext_next32: x1=[ut+0x10] */
                path = '_utext_next32'; x1 = RAM.get(u + 0x10n) || 0n;
              }
              st.path = path;
              if (isKnown(pq)) {
                kernel.providerCalls.push({ path: path, x1: x1.toString(16) });
                dispatch(pq, u, x1, 1n, pq);
              }
              st.warm = true;
              return { value: undefined, done: true };
            };
            return it;
          }
        };
      }
    };
  }
  world.w.Intl = { Segmenter: Seg };
}

function boot(allowZero, S, opts) {
  opts = opts || {};
  const world = W.makeWorld();
  if (allowZero) {
    const orig = world.w.window.write64Any;
    const zeroW = function (a, q) {
      a = BigInt(a);
      if (BigInt(q) === 0n) {
        if (opts.zeroSideEffect) {
          /* mimic the live IndexingHeader bump: writing A also bumps A-8 */
          world.RAM.set(a, 0n);
          return true;
        }
        world.RAM.set(a, 0n);
        return true;
      }
      return orig(a, q);
    };
    world.w.window.write64Any = zeroW;
    world.w.write64Any = zeroW;
  } else {
    /* explicit zero-drop wrapper: the base mock models live Air/Guava
       (zero accepted), so this test world installs the old refusal itself */
    const orig = world.w.window.write64Any;
    const dropZeroW = function (a, q) {
      if (BigInt(q) === 0n) return false;
      return orig(a, q);
    };
    world.w.window.write64Any = dropZeroW;
    world.w.write64Any = dropZeroW;
  }
  const src = fs.readFileSync(NC, 'utf8');
  const ctx = W.runGlue(world, src, null);
  world.w.window.__pg.S = BigInt(S);
  addGates(world, BigInt(S));
  installSegModel(world, BigInt(S));
  vm.runInContext(fs.readFileSync(HELPER, 'utf8'), ctx, { filename: 'retcap_final.js' });
  return { world, ctx, win: world.w.window, S: BigInt(S) };
}

/* ---- 1. installation / attachment ------------------------------------- */
{
  const b = boot(true, 0x15088000n);
  const sys = b.win.sys;
  ok(typeof b.win.__ncRetcap === 'function', '1 __ncRetcap is exposed');
  ok(typeof sys.retcap === 'function', '1 sys.retcap is attached');
  ok(b.win.NCSYS === sys && sys.retcap === b.win.__ncRetcap,
     '1 NCSYS aliases sys and the same function');
  const hp = sys.help();
  ok(hp && typeof hp.retcap === 'string' && /sys\.retcap/.test(hp.retcap),
     '1 sys.help() documents retcap');
}

/* ---- 2. Air-like primitive (write64Any accepts 0): raw _getgid --------- */
{
  const b = boot(true, 0x15088000n);
  const k = b.world.kernel;
  const r = b.win.sys.retcap('_getgid', { expect: '0x1f5' });
  ok(r && r.ok === true && r.ret === '0x1f5' && r.retNum === 501,
     '2 raw _getgid returns 0x1f5 (' + JSON.stringify(r && {e:r.e,ret:r.ret,ok:r.ok}) + ')');
  ok(r && r.sentinelIntact === false && r.dispatched === true,
     '2 sentinel was overwritten by the return store');
  ok(r && r.trigger === 'start0' && r.mode === 'raw' && r.xe === '',
     '2 fresh iterator start=0 (no pre-advance) triggered cleanly');
  ok(k.providerCalls.length >= 1 && k.providerCalls[0].path === '_utext_next32' &&
     k.providerCalls[0].x1 === '1',
     '2 first provider call came from _utext_next32 with x1=1');
  ok(k.pivotCalls >= 1 && k.retcapCalls >= 1 && k.gidCalls >= 1,
     '2 pivot -> retcap -> _getgid all ran');
  ok(k.cacheServed === 0, '2 no warm-cache skip');
}

/* ---- 3. raw fallback start=1 when zero store is dropped (Guava-like) -- */
{
  const b = boot(false, 0n);
  const k = b.world.kernel;
  const r = b.win.sys.retcap('_getgid', { expect: 0x1f5n });
  ok(r && r.ok === true && r.ret === '0x1f5' && r.trigger === 'start1',
     '3 zero-drop world raw fallback start=1 returns 0x1f5');
  ok(k.providerCalls.length >= 1 && k.providerCalls[0].path === 'setNativeIndex' &&
     k.providerCalls[0].x1 === '0',
     '3 fallback first provider call came from setNativeIndex with x1=0');
  ok(k.gidCalls >= 1 && r.sentinelIntact === false,
     '3 pivot/retcap ignore x1=0 and still capture _getgid');
}

/* ---- 4. invoke mode (bit1=1, bit2=0) + 64-bit echo callee -------------- */
{
  const b = boot(true, 0x15088000n);
  const k = b.world.kernel;
  const x1 = 0x111n, x2 = 0x222n, x3 = 0x333n;
  const r = b.win.sys.retcap({ slot: ECHO_SLOT, target: ECHO_TGT },
    { mode: 'invoke', x1: x1, x2: x2, x3: x3, expect: 0x1122334455667788n ^ x1 });
  ok(r && r.ok === true && r.ret === '0x1122334455667699',
     '4 invoke bit1=1 captured 64-bit echo return (' + r.ret + ')');
  ok(r && r.selector && /2$/.test(r.selector),
     '4 selector has bit1=1, bit2=0 (' + (r && r.selector) + ')');
  ok(k.invokeCalls === 1 && k.echoCalls === 1,
     '4 invoke dispatcher ran exactly once');
  const a = k.echoArgs[0];
  ok(a && a.x0 === BigInt(r.h) + 0x818n && a.x1 === x1 && a.x2 === x2 && a.x3 === x3,
     '4 invoke delivered x0=P2+0x18 and x1/x2/x3 from P2 cells');
}

/* ---- 5. dispatch mode (retcap -> D-A) arbitrary x0/x1/x2 + capture ----- */
{
  const b = boot(true, 0x15088000n);
  const k = b.world.kernel;
  const x0 = 0x4444n, x1 = 0x5555n, x2 = 0x6666n;
  const r = b.win.sys.retcap({ slot: ECHO_SLOT, target: ECHO_TGT },
    { mode: 'dispatch', x0: x0, x1: x1, x2: x2, expect: 0x1122334455667788n ^ x1 });
  ok(r && r.ok === true && r.ret === '0x11223344556622dd',
     '5 dispatch mode captured 64-bit echo return (' + (r && r.ret) + ')');
  ok(k.daCalls === 1 && k.echoCalls === 1, '5 D-A dispatcher ran once');
  const a = k.echoArgs[0];
  ok(a && a.x0 === x0 && a.x1 === x1 && a.x2 === x2,
     '5 D-A delivered controlled x0, preserved x1 and controlled x2');
}

/* ---- 6. direct raw mode with synthetic callee: x0=P, x2=1 -------------- */
{
  const b = boot(true, 0x15088000n);
  const k = b.world.kernel;
  const r = b.win.sys.retcap({ slot: ECHO_SLOT, target: ECHO_TGT },
    { mode: 'raw', x1: 0x777n, expect: 0x1122334455667788n ^ 0x777n });
  ok(r && r.ok === true, '6 raw synthetic callee captured return');
  const a = k.echoArgs[0];
  ok(a && a.x0 === BigInt(r.P) && a.x1 === 0x777n && a.x2 === 1n,
     '6 raw delivered x0=P, x1=0x777, x2=1');
}

/* ---- 7. fail-closed gates / args / state isolation --------------------- */
{
  const b = boot(false, 0x15088000n);
  const k = b.world.kernel;
  const RAM = b.world.RAM;
  /* invoke/dispatch require start=0, refuse before trigger on zero-drop */
  const r0 = b.win.sys.retcap({ slot: ECHO_SLOT, target: ECHO_TGT },
    { mode: 'invoke', x1: 1n });
  ok(r0 && r0.e === 'start0' && k.providerCalls.length === 0 &&
     k.invokeCalls === 0 && k.cacheServed === 0,
     '7 invoke on zero-drop world fails closed at start0 with no trigger');

  const snapT = [];
  const pg = b.win.__pg;
  for (let i = 0; i < 14; i++) snapT.push(RAM.get(pg.Tb + 8n * BigInt(i)));
  const rRaw = b.win.sys.retcap('_getgid', { requireZeroStart: true });
  ok(rRaw && rRaw.e === 'start0' && k.providerCalls.length === 0 &&
     k.gidCalls === 0,
     '7 raw requireZeroStart fails closed when zero cannot be staged');
  let tSame = true;
  for (let i = 0; i < 14; i++)
    if (RAM.get(pg.Tb + 8n * BigInt(i)) !== snapT[i]) tSame = false;
  ok(tSame, '7 page pg.T/pg.Tb provider table untouched by helper');

  /* corrupt retcap slot -> gate:retcap */
  const goodSlot = readQ(RAM, RC.slot + 0x15088000n);
  writeQ(RAM, RC.slot + 0x15088000n, qword(0x1d2c50000n, 0x15088000n));
  const rg = b.win.sys.retcap('_getgid');
  ok(rg && rg.e === 'gate:retcap' && k.retcapCalls === 0 && k.providerCalls.length === 0,
     '7 wrong retcap slot fails closed before any call');
  writeQ(RAM, RC.slot + 0x15088000n, goodSlot);

  /* corrupt retcap code prefix -> gate:retcap-code */
  const goodCode = readQ(RAM, RC.target + 0x15088000n);
  writeQ(RAM, RC.target + 0x15088000n, 0xdeadbeefdeadbeefn);
  const rc = b.win.sys.retcap('_getgid');
  ok(rc && rc.e === 'gate:retcap-code' && k.retcapCalls === 0,
     '7 wrong retcap code prefix fails closed');
  writeQ(RAM, RC.target + 0x15088000n, goodCode);

  /* corrupt pivot code -> gate:pivot-code */
  const goodPv = readQ(RAM, PV.target + 0x15088000n);
  writeQ(RAM, PV.target + 0x15088000n, 0x0n);
  const rp = b.win.sys.retcap('_getgid');
  ok(rp && rp.e === 'gate:pivot-code' && k.retcapCalls === 0,
     '7 wrong pivot code fails closed');
  writeQ(RAM, PV.target + 0x15088000n, goodPv);

  /* wrong callee target -> gate:callee */
  const rcal = b.win.sys.retcap({ slot: GID.slot, target: 0x111111111n });
  ok(rcal && rcal.e === 'gate:callee' && k.gidCalls === 0,
     '7 wrong callee target fails closed');

  /* no target -> callee error; bad mode; x1=0; bad expect */
  ok(b.win.sys.retcap(GID.slot).e === 'callee', '7 bare slot without target rejected');
  ok(b.win.sys.retcap('_getgid', { mode: 'bad' }).e === 'mode', '7 bad mode rejected');
  ok(b.win.sys.retcap('_getgid', { x1: 0 }).e === 'x1zero', '7 x1=0 rejected');
  ok(b.win.sys.retcap('_getgid', { mode: 'raw', x1: -1 }).e === 'x1zero',
     '7 negative x1 rejected');
  ok(k.providerCalls.length === 0 && k.cacheServed === 0,
     '7 no trigger ran after any refusal');
}

/* ---- 8. negative control: pre-advance warms cache, sentinel stays ------ */
{
  const b = boot(true, 0x15088000n);
  const k = b.world.kernel;
  const win = b.win, pg = win.__pg, S = b.S;
  const R = win.__rr, A = win.addrof, X = win.NCX;
  const f = X.f, bits = X.bits, V = X.V, mk = X.mk;
  /* plant exactly as the old Guava capgid stage: preadvance BEFORE adding
     the fake table/pivot, then one next() */
  const C = mk(1024), h = R(A(C) + 8n);
  const T2 = mk(24), Tb = R(A(T2) + 8n);
  C.fill(f(0x61002000210061n));
  const pf = pg.pf, nl = R(pf + 0x18n) || 0n;
  for (let i = 0; i < 14; i++) {
    let q = R(pf + 8n * BigInt(i)); if (!q) q = nl;
    T2[i] = f(q);
  }
  const XS = 'a! '.repeat(200);
  const g = new b.world.w.Intl.Segmenter('en', { granularity: 'sentence' }).segment(XS);
  const t = g[Symbol.iterator]();
  const u = (R(A(t) + 0x10n) || 0n) + 0x88n;
  /* pre-advance the real iterator before the plant (warms RBBI BreakCache) */
  t.next();
  const gRcQ = R(RC.slot + S), gPvQ = R(PV.slot + S), gGidQ = R(GID.slot + S);
  T2[4] = f(gPvQ);
  const P = h + 0x700n;
  C[228] = f(0xdeadbeefdeadbeefn);
  C[226] = f(gGidQ);
  C[224] = 0; C[225] = 0; C[227] = 0;
  let r = 1;
  r &= V(u + 0x18n, 0x1000000000000n);
  r &= V(u + 0x28n, 0x8000000100000000n);
  r &= V(u + 0x30n, h);
  r &= V(u + 0x38n, Tb);
  r &= V(u + 0x70n, 1n);
  r &= V(u + 0x10n, 1n);
  r &= V(u + 0x08n, P);
  r &= V(u + 0x00n, gRcQ);
  r &= V(u + 0x20n, 1n);
  t.next();
  const ret = bits(C[228]);
  ok(r === 1, '8 negative control staged the old Guava plant');
  ok(ret === 0xdeadbeefdeadbeefn && k.cacheServed === 1 && k.gidCalls === 0,
     '8 pre-advance warm cache skips provider: sentinel stays intact');
  ok(k.providerCalls.length === 0,
     '8 negative control made zero provider calls');
}

console.log('---');
console.log(pass + ' passed, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
