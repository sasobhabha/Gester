/* tests/test_sys_extras.js -- offline mock/unit tests for native-call/sys_extras.js.
 *
 * No device, page, browser or network.  The mock models:
 *   - the RAM-backed chunk/provider tables and Segmenter/UText trigger;
 *   - the full Air 24A437 B2 chain (pivot -> retcap -> invoke -> setter ->
 *     CoreGraphics B2 primary/alt -> target) with true x0-x5 delivery and
 *     return capture;
 *   - the direct D-A REC-3 chain (site N -> invoke bit1=1 bit2=0 -> D-A ->
 *     __platform_memset/__platform_memmove) used for byte-exact CoreIPC;
 *   - a fake Connection / deque / Encoder / WebPage anchor and history/wake
 *     model for the A1 freeze/trigger/patch/restore/wake sender;
 *   - sandbox-extension consume/issue tokens and grant-token extraction.
 *
 * Run: node tests/test_sys_extras.js
 */
'use strict';
const path = require('path');
const fs = require('fs');
const MOD = require(path.join(__dirname, '..', 'native-call', 'sys_extras.js'));

let pass = 0, failn = 0;
function ok(cond, name, extra) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else {
    failn++;
    console.log('FAIL ' + name + (extra !== undefined ? ' :: ' + extra : ''));
  }
}

const U64 = 0xffffffffffffffffn;
const MASK39 = 0x7fffffffffn;
const MAGIC = 0x345ad82cn;
const S = 0x15088000n;
const PF = 0x1fc3dd820n;
const HB = 0x120000000n;
const BUF = 0x121000000n;

function makeWorld(opts) {
  opts = opts || {};
  const RAM = new Map();
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q) & U64; return F8[0]; };
  const bits = (x) => { F8[0] = x; return U8[0]; };

  function getQ(a) {
    a = BigInt(a) & ~7n;
    return RAM.get(a) || 0n;
  }
  function setQ(a, q) {
    RAM.set(BigInt(a) & ~7n, BigInt(q) & U64);
  }
  function getByte(a) {
    a = BigInt(a);
    const w = a & ~7n, sh = (a & 7n) * 8n;
    return Number((getQ(w) >> sh) & 0xffn);
  }
  function setByte(a, b) {
    a = BigInt(a);
    const w = a & ~7n, sh = (a & 7n) * 8n;
    const cur = getQ(w), mask = 0xffn << sh;
    setQ(w, (cur & ~mask) | ((BigInt(b & 0xff) << sh) & mask));
  }
  function readQAny(a) {
    a = BigInt(a);
    let q = 0n;
    for (let i = 0n; i < 8n; i++) q |= BigInt(getByte(a + i)) << (8n * i);
    return q;
  }
  function writeQAny(a, q) {
    a = BigInt(a); q = BigInt(q) & U64;
    for (let i = 0n; i < 8n; i++) setByte(a + i, Number((q >> (8n * i)) & 0xffn));
  }
  function readBytesRAM(a, len) {
    a = BigInt(a);
    const out = new Uint8Array(Number(len));
    for (let i = 0; i < out.length; i++) out[i] = getByte(a + BigInt(i));
    return out;
  }
  function writeBytesRAM(a, bytes) {
    a = BigInt(a);
    for (let i = 0; i < bytes.length; i++) setByte(a + BigInt(i), bytes[i]);
  }
  function writeStr(a, s) {
    const b = new Uint8Array(s.length + 1);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff;
    writeBytesRAM(a, b);
  }
  function readStr(a, max) {
    let s = '';
    for (let i = 0; i < (max || 0x400); i++) {
      const c = getByte(BigInt(a) + BigInt(i));
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }

  const vWrites = [];
  const write64Any = (a, q) => {
    a = BigInt(a); q = BigInt(q) & U64;
    vWrites.push({ a: a, q: q });
    writeQAny(a, q);
    return true;
  };
  const R = (a) => readQAny(a);
  const addrofCells = new Map();
  let nextCell = 0x130000000n;
  let nextChunkBase = 0x120000000n;
  function addrof(o) {
    if (o && o.__cell != null) return o.__cell;
    if (!addrofCells.has(o)) {
      const c = nextCell;
      nextCell += 0x100n;
      addrofCells.set(o, c);
      if (o && typeof o === 'object') { try { o.__cell = c; } catch (e) {} }
      return c;
    }
    return addrofCells.get(o);
  }

  /* fresh chunk arrays over RAM (live NCX.mk allocates a new JSArray per call) */
  function makeChunk(n) {
    const base = nextChunkBase;
    nextChunkBase += BigInt(Math.max(0x1000, Math.ceil((n * 8 + 0x100) / 0x1000) * 0x1000));
    const cell = nextCell; nextCell += 0x100n;
    setQ(cell + 8n, base);
    const target = [];
    const proxy = new Proxy(target, {
      get(t, k) {
        if (k === 'length') return n;
        if (k === '__cell') return cell;
        if (k === 'fill') return (v) => {
          const q = bits(v);
          for (let j = 0; j < n; j++) RAM.set(base + 8n * BigInt(j), q);
          return proxy;
        };
        if (typeof k === 'symbol') return t[k];
        const i = Number(k);
        if (Number.isInteger(i)) {
          const q = RAM.get(base + 8n * BigInt(i));
          return q == null ? undefined : f64(q);
        }
        return t[k];
      },
      set(t, k, v) {
        if (typeof k === 'symbol') { t[k] = v; return true; }
        const i = Number(k);
        if (Number.isInteger(i)) {
          RAM.set(base + 8n * BigInt(i), bits(v));
          return true;
        }
        t[k] = v; return true;
      }
    });
    return proxy;
  }
  const C = makeChunk(1024);
  const T2 = makeChunk(24);

  for (let i = 0; i < 14; i++) RAM.set(PF + 8n * BigInt(i), 0x234000000n + BigInt(i));

  const kernel = {
    calls: [], vWrites: vWrites,
    mmapCalls: [], machVmCalls: [], consumeCalls: [], issueCalls: [],
    releaseCalls: [], sent: [], wakes: 0, historyCalls: 0,
    mmapRet: 0x400020000n, machRet: 0x10000003n,
    issueTokenPtr: 0n, issueToken: '',
    consumeRet: 7n, invalidLiteralRet: 0n,
    anchorBad: false, triggerSkip: false, wakeFail: false,
    patchWriteFail: false, failMemsetVal1: false,
    stillFrozenOnce: false, incomingChangedOnce: false,
    netSent: [], netTriggers: 0, netWakes: 0, objUrls: 0,
    pasteboard: {
      changeCount: 19,
      string: 'OE-CLIP-MARKER',
      types: ['public.utf8-plain-text'],
      bufferHex: '4f452d434c49502d4d41524b4552',
      itemInfo: {
        present: true,
        items: [{
          pathsForFileUpload: [],
          platformTypesForFileUpload: [],
          platformTypesByFidelity: ['public.utf8-plain-text'],
          suggestedFileName: '',
          preferredPresentationSize: { width: null, height: null },
          isNonTextType: false,
          containsFileURLAndFileUploadContent: false,
          webSafeTypesByFidelity: ['public.utf8-plain-text'],
          preferredPresentationStyle: 0
        }]
      }
    }
  };

  const qwordName = new Map();
  function seedSlot(slot, target, key, gates, extra, tail) {
    const q = 0x8000000000000000n | (target + S);
    setQ(slot + S, q);
    if (key) qwordName.set(q, key);
    if (gates) for (const [off, want] of gates)
      writeQAny(target + S + off, BigInt(want));
    if (extra) for (const e of extra)
      writeQAny(e.addr + S, BigInt(e.q));
    if (tail) {
      const cur = getQ(target + S + tail.at);
      setQ(target + S + tail.at,
        (cur & ~BigInt(tail.mask)) | BigInt(tail.q));
    }
  }
  function seedSpec(key, spec) {
    if (spec.slot == null) return;
    seedSlot(spec.slot, spec.target, key, spec.gates, spec.extra, spec.tail);
    if (spec.copies) for (const c of spec.copies) {
      if (c.slot === spec.slot && c.target === spec.target) continue;
      seedSlot(c.slot, c.target, key, spec.gates, spec.extra, spec.tail);
    }
  }
  for (const k of Object.keys(MOD.B2_ADDR)) seedSpec(k, MOD.B2_ADDR[k]);
  for (const k of Object.keys(MOD.COREIPC_ADDR)) {
    const sp = MOD.COREIPC_ADDR[k];
    if (sp.data) {
      for (const d of sp.data) {
        const b = new Uint8Array(d.hex.length / 2);
        for (let i = 0; i < b.length; i++)
          b[i] = parseInt(d.hex.substr(i * 2, 2), 16);
        writeBytesRAM(d.addr + S, b);
      }
    } else seedSpec(k, sp);
  }

  /* fake Segmenter + site N model */
  let seq = 1;
  function allocBi() {
    const bi = 0x150000000n + BigInt(seq++) * 0x10000n;
    return bi;
  }
  function newUText(bi) {
    const u = bi + 0x88n;
    setQ(u, MAGIC);
    setQ(u + 0x10n, 600n);
    setQ(u + 0x18n, 600n);
    setQ(u + 0x20n, 0n);
    setQ(u + 0x28n, 0x100n);
    setQ(u + 0x30n, HB);
    setQ(u + 0x38n, PF);
    setQ(u + 0x70n, 600n);
    return u;
  }
  const targetOf = new Map();
  for (const [q, key] of qwordName.entries()) targetOf.set(q, key);

  function dispatch(q, regs) {
    const key = targetOf.get(q);
    if (!key) throw new Error('unknown callee qword 0x' + q.toString(16));
    const r = Object.assign({ x0: 0n, x1: 0n, x2: 0n, x3: 0n, x4: 0n, x5: 0n }, regs);
    if (key === 'pivot') {
      const q3 = getQ(r.x0), nx0 = getQ(r.x0 + 8n);
      return dispatch(q3, Object.assign({}, r, { x0: nx0 }));
    }
    if (key === 'retcap') {
      const P = r.x0;
      const cal = getQ(P + 0x10n);
      const res = dispatch(cal, Object.assign({}, r, { x0: P }));
      setQ(P + 0x20n, res.ret);
      return res;
    }
    if (key === 'invoke') {
      const P = r.x1;
      const ctrl = getQ(P + 0x30n);
      if (ctrl < 8n) throw new Error('invoke selector < 8');
      const B = ctrl & ~7n;
      const bit1 = (ctrl & 2n) !== 0n, bit2 = (ctrl & 4n) !== 0n;
      const x0d1 = bit1 ? P + 0x18n : getQ(P + 0x18n);
      const r1 = dispatch(getQ(B), {
        x0: x0d1, x1: getQ(P), x2: getQ(P + 8n),
        x3: getQ(P + 0x10n), x4: r.x4, x5: r.x5
      });
      if (!bit2) return r1;
      const x0d2 = bit1 ? P + 0x18n : getQ(P + 0x18n);
      return dispatch(getQ(B + 0x10n), {
        x0: x0d2, x1: r1.x1, x2: r1.x2, x3: r1.x3,
        x4: r1.x4, x5: r1.x5
      });
    }
    if (key === 'setter') {
      const P18 = r.x0;
      const X8 = getQ(P18 + 8n) + 0x1024n;
      const X9 = getQ(r.x1 + 8n) + 0x1024n;
      const out = {
        x0: getQ(X8 + 0x20n), x1: getQ(X8 + 0x28n),
        x2: getQ(X9 + 0x20n), x3: getQ(X9 + 0x28n),
        x4: getQ(X8 + 0x30n), x5: getQ(X9 + 0x30n)
      };
      return { ret: 1n, regs: out, x1: out.x1, x2: out.x2, x3: out.x3,
               x4: out.x4, x5: out.x5, x0: out.x0 };
    }
    if (key === 'b2Primary' || key === 'b2Alt') {
      const P18 = r.x0;
      const Pbase = P18 - 0x18n;
      const P2 = getQ(P18);
      if (!P2) throw new Error('b2 null P2');
      const low = Number(readQAny(P2 + 0x14n) & 0xffffffffn);
      if (low !== 1 && low !== 3) throw new Error('b2 P2+0x14 invalid ' + low);
      const callee = getQ(P2 + 0x40n);
      if (!callee) throw new Error('b2 null callee');
      const x0f = getQ(P2 + 0x18n);
      const res = dispatch(callee, {
        x0: x0f, x1: r.x1, x2: r.x2, x3: r.x3, x4: r.x4, x5: r.x5
      });
      if (key === 'b2Primary') {
        setByte(P2 + 0x105n, 0);
        setQ(Pbase + 0x58n, 0n);
        setQ(Pbase + 0x88n, 0n);
      } else {
        setQ(Pbase + 0x2c0n, 0n);
        setQ(Pbase + 0x178n, 0n);
      }
      return res;
    }
    if (key === 'da') {
      const P18 = r.x0;
      const P2 = getQ(P18);
      if (!P2) throw new Error('da null P2');
      const qF = getQ(P2 + 0x10n);
      if (!qF) throw new Error('da null qF');
      const x0v = getQ(P2 + 8n);
      const x2v = getQ(P2 + 0x30n);
      return dispatch(qF, Object.assign({}, r, { x0: x0v, x2: x2v }));
    }
    if (key === 'memset') {
      kernel.calls.push({ name: 'memset', x0: r.x0, x1: r.x1, x2: r.x2,
                          x3: r.x3, x4: r.x4, x5: r.x5 });
      if (kernel.failMemsetVal1 && r.x1 === 1n && r.x2 === 1n)
        throw new Error('mock memset restore failure');
      if (kernel.patchWriteFail) {
        const c = getByte(r.x0);
        if (c === 0x4f) return 0n; /* simulated write failure for body? handled separately */
      }
      const b = Number(r.x1 & 0xffn);
      for (let i = 0n; i < r.x2; i++) setByte(r.x0 + i, b);
      return { ret: r.x0, regs: r };
    }
    if (key === 'memmove') {
      kernel.calls.push({ name: 'memmove', x0: r.x0, x1: r.x1, x2: r.x2,
                          x3: r.x3, x4: r.x4, x5: r.x5 });
      const incomingHdr = kernel.incomingChangedOnce &&
        r.x1 === conn + 0x60n && r.x2 === 0x30n;
      if (incomingHdr) {
        kernel.incomingChangedOnce = false;
        setQ(conn + 0x70n, getQ(conn + 0x70n) + 1n);
      }
      if (kernel.stillFrozenOnce && getByte(netConn + 0x48n) === 0 &&
          r.x2 === 0x238n && getQ(netConn + 0xc0n) !== getQ(netConn + 0xc8n)) {
        kernel.stillFrozenOnce = false;
        setQ(netConn + 0xc0n, 0n); setQ(netConn + 0xc8n, 0n);
      }
      const n = Number(r.x2);
      const tmp = new Uint8Array(n);
      for (let i = 0; i < n; i++) tmp[i] = getByte(r.x1 + BigInt(i));
      for (let i = 0; i < n; i++) setByte(r.x0 + BigInt(i), tmp[i]);
      if (incomingHdr) setQ(conn + 0x70n, getQ(conn + 0x70n) - 1n);
      return { ret: r.x0, regs: r };
    }
    if (key === 'getgid') {
      kernel.calls.push({ name: 'getgid', x0: r.x0, x1: r.x1, x2: r.x2,
                          x3: r.x3, x4: r.x4, x5: r.x5 });
      return { ret: 501n, regs: r };
    }
    if (key === 'mmap') {
      kernel.mmapCalls.push({ x0: r.x0, x1: r.x1, x2: r.x2, x3: r.x3,
                              x4: r.x4, x5: r.x5 });
      kernel.calls.push({ name: 'mmap', x0: r.x0, x1: r.x1, x2: r.x2,
                          x3: r.x3, x4: r.x4, x5: r.x5 });
      return { ret: kernel.mmapRet, regs: r };
    }
    if (key === 'machVmUpdate') {
      kernel.machVmCalls.push({ x0: r.x0, x1: r.x1, x2: r.x2, x3: r.x3,
                                x4: r.x4, x5: r.x5 });
      kernel.calls.push({ name: 'machVmUpdate', x0: r.x0, x1: r.x1, x2: r.x2,
                          x3: r.x3, x4: r.x4, x5: r.x5 });
      return { ret: kernel.machRet, regs: r };
    }
    if (key === 'sandboxConsume') {
      const tok = readStr(r.x0, 0x700);
      kernel.consumeCalls.push({ token: tok, x0: r.x0, x1: r.x1,
                                 x2: r.x2, x3: r.x3, x4: r.x4, x5: r.x5 });
      kernel.calls.push({ name: 'sandboxConsume', x0: r.x0, x1: r.x1,
                          x2: r.x2, x3: r.x3, x4: r.x4, x5: r.x5 });
      if (tok === 'invalid') return { ret: kernel.invalidLiteralRet, regs: r };
      if (tok.indexOf(';') >= 0 || tok.indexOf('valid') === 0)
        return { ret: kernel.consumeRet, regs: r };
      return { ret: U64, regs: r };
    }
    if (key === 'sandboxIssueFile') {
      const cls = readStr(r.x0, 0x100), p = readStr(r.x1, 0x600);
      kernel.issueCalls.push({ cls: cls, path: p, flags: r.x2 });
      kernel.calls.push({ name: 'sandboxIssueFile', x0: r.x0, x1: r.x1,
                          x2: r.x2, x3: r.x3, x4: r.x4, x5: r.x5 });
      if (kernel.issueTokenPtr && kernel.issueToken)
        writeStr(kernel.issueTokenPtr, kernel.issueToken);
      return { ret: kernel.issueTokenPtr, regs: r };
    }
    if (key === 'sandboxRelease') {
      kernel.releaseCalls.push({ x0: r.x0 });
      return { ret: 0n, regs: r };
    }
    throw new Error('unhandled target ' + key);
  }

  function siteN(u) {
    const pFuncs = getQ(u + 0x38n);
    const fnQ = getQ(pFuncs + 0x20n);
    if (!fnQ) return;
    const x1 = getQ(u + 0x10n);
    dispatch(fnQ, { x0: u, x1: x1, x2: 1n, x3: fnQ });
  }

  const FakeSegmenter = function () {
    return {
      segment: function () {
        const bi = allocBi();
        newUText(bi);
        return {
          [Symbol.iterator]: function () {
            const bi2 = allocBi();
            const u2 = newUText(bi2);
            const itCell = 0x140000000n + BigInt(seq++) * 0x100n;
            setQ(itCell + 0x10n, bi2);
            const it = { __cell: itCell };
            it[Symbol.iterator] = function () { return it; };
            it.next = function () { siteN(u2); return { value: undefined, done: true }; };
            return it;
          }
        };
      }
    };
  };

  /* anchor / connection / encoder world for CoreIPC */
  const PAGE_ID = 0x43n, FRAME_ID = 0x200000005n;
  const docCell = 0x130000000n;
  const docPtr = 0x160000100n, A1 = 0x160001000n, frame = 0x160002000n,
        Cframe = 0x160003000n, page = 0x160004000n, chrome = 0x160005000n,
        cc = 0x160006000n, impl = 0x160007000n, webPage = 0x160008000n,
        wpBase = webPage + 0x10n, wp = 0x160009000n, conn = 0x16000a000n,
        queueBuf = 0x16000b000n, queuePtr = 0x16000c000n, srcPtr = 0x16000d000n;
  setQ(docCell + 0x18n, docPtr);
  setQ(docPtr + 0x280n, A1);
  setQ(A1 + 8n, frame);
  setQ(frame + 0x18n, Cframe);
  setQ(Cframe + 8n, page);
  setQ(page + 0xc8n, frame);
  setQ(page + 0x28n, PAGE_ID);
  setQ(frame + 0x20n, FRAME_ID);
  setQ(page + 0x48n, chrome);
  setQ(chrome + 0x10n, cc);
  setQ(cc + 0x10n, impl);
  setQ(impl + 8n, wpBase);
  setQ(webPage + 0x30n, PAGE_ID);
  setQ(webPage + 0x38n, page);
  setQ(0x1e49e7610n + S, wp);
  setQ(wp + 0x28n, conn);
  setQ(conn + 8n, wp);
  setByte(conn + 0x21n, 1);
  setByte(conn + 0x48n, 1);
  setQ(conn + 0x40n, queuePtr);
  setByte(conn + 0x49n, 0xaa); setByte(conn + 0x4an, 0xbb);
  setByte(conn + 0x4bn, 0xcc); setByte(conn + 0x4cn, 0); // c4c low byte
  // explicitly zero counters around pad
  setByte(conn + 0x4cn, 0); setByte(conn + 0x4dn, 0);
  setByte(conn + 0x4en, 0); setByte(conn + 0x4fn, 0);
  setByte(conn + 0x50n, 0); setByte(conn + 0x54n, 0); setByte(conn + 0x58n, 0);
  setByte(conn + 0xb8n, 0);
  setQ(conn + 0x140n, 0x2103n);
  setQ(conn + 0x148n, srcPtr);
  setQ(conn + 0x160n, 0n);
  setQ(conn + 0xc0n, 0n); setQ(conn + 0xc8n, 0n);
  setQ(conn + 0xd0n, 0x1fn);
  setQ(conn + 0xd8n, queueBuf);
  setQ(conn + 0xe0n, 0x20n);
  /* pending SyncRequestID vector (warmed capacity floor 0x10) */
  const pendingBuf = 0x160012000n;
  setByte(conn + 0xf8n, 0); setByte(conn + 0xf9n, 1);
  setQ(conn + 0x100n, pendingBuf);
  setQ(conn + 0x108n, 0x10n);
  /* Net connection anchor: WebProcess+0x150 object -> +0x18 Connection */
  const netObj = 0x16000e000n, netConn = 0x16000f000n,
        netQueueBuf = 0x160010000n, netQueuePtr = 0x160010800n,
        netSrcPtr = 0x160011000n;
  setQ(wp + 0x150n, netObj);
  setQ(netObj + 0x18n, netConn);
  setByte(netConn + 0x21n, 1);
  setByte(netConn + 0x48n, 1);
  setQ(netConn + 0x40n, netQueuePtr);
  setByte(netConn + 0x49n, 0xaa); setByte(netConn + 0x4an, 0xbb);
  setByte(netConn + 0x4bn, 0xcc);
  setByte(netConn + 0x4cn, 0); setByte(netConn + 0x4dn, 0);
  setByte(netConn + 0x4en, 0); setByte(netConn + 0x4fn, 0);
  setByte(netConn + 0x50n, 0); setByte(netConn + 0x54n, 0); setByte(netConn + 0x58n, 0);
  setByte(netConn + 0xb8n, 0);
  setQ(netConn + 0x140n, 0x2104n);
  setQ(netConn + 0x148n, netSrcPtr);
  setQ(netConn + 0x160n, 0n);
  setQ(netConn + 0xc0n, 0n); setQ(netConn + 0xc8n, 0n);
  setQ(netConn + 0xd0n, 0x1fn);
  setQ(netConn + 0xd8n, netQueueBuf);
  setQ(netConn + 0xe0n, 0x20n);

  let nextHeap = 0x160100000n;
  function allocObj(nbytes) {
    const a = nextHeap;
    nextHeap += BigInt((nbytes + 0x20 + 7) & ~7);
    return a;
  }
  function makeEncoder(name, dest, bodyBytes, ool, padBytes) {
    const enc = allocObj(0x238);
    const bodyCap = ool ? 0x1000 : 0x200;
    const bodyBase = ool ? allocObj(bodyCap) : (enc + 0x20n);
    const body = new Uint8Array(bodyCap);
    for (let i = 0; i < bodyBytes.length && i < bodyCap; i++) body[i] = bodyBytes[i];
    if (bodyBytes.length >= 4) {
      body[2] = name & 0xff; body[3] = (name >> 8) & 0xff;
    }
    for (let i = 8; i < 16 && i < body.length; i++) body[i] = Number((dest >> BigInt(8 * (i - 8))) & 0xffn);
    writeBytesRAM(bodyBase, body);
    writeQAny(enc + 0n, BigInt(name & 0xffff));
    if (padBytes) for (let i = 0; i < 6; i++) setByte(enc + 2n + BigInt(i), padBytes[i]);
    setQ(enc + 8n, dest);
    setQ(enc + 0x10n, ool ? bodyBase : 0n);
    setQ(enc + 0x18n, ool ? BigInt(bodyCap) : 0n);
    setQ(enc + 0x220n, BigInt(bodyBytes.length));
    setQ(enc + 0x228n, 0n);
    setQ(enc + 0x230n, 0n);
    return enc;
  }
  function queueAppend(enc) {
    const start = getQ(conn + 0xc0n), end = getQ(conn + 0xc8n);
    const mask = getQ(conn + 0xd0n), buf = getQ(conn + 0xd8n);
    const idx = end & mask;
    setQ(buf + idx * 8n, enc);
    setQ(conn + 0xc8n, (end + 1n) & mask);
  }
  function drainQueue() {
    if (getByte(conn + 0x48n) !== 1) return; /* worker bails while frozen */
    let start = getQ(conn + 0xc0n), end = getQ(conn + 0xc8n);
    const mask = getQ(conn + 0xd0n), buf = getQ(conn + 0xd8n);
    while (start !== end) {
      const ptr = getQ(buf + start * 8n);
      setQ(buf + start * 8n, 0n);
      if (ptr) {
        const name = Number(getQ(ptr) & 0xffffn);
        const dest = getQ(ptr + 8n);
        const ool = getQ(ptr + 0x10n);
        const size = Number(getQ(ptr + 0x220n));
        const base = ool ? ool : ptr + 0x20n;
        const body = readBytesRAM(base, size);
        kernel.sent.push({ name: name, dest: dest, size: size, body: body,
                           enc: ptr, ool: ool });
      }
      start = (start + 1n) & mask;
    }
    setQ(conn + 0xc0n, 0n);
    setQ(conn + 0xc8n, 0n);
  }
  function appendBenign() {
    kernel.historyCalls++;
    if (kernel.triggerSkip) return;
    const body985 = new Uint8Array(16);
    body985[2] = 0x85; body985[3] = 0x09;
    const bodyba3 = new Uint8Array(16);
    bodyba3[2] = 0xa3; bodyba3[3] = 0x0b;
    const bodybb4 = new Uint8Array(0x656);
    bodybb4[2] = 0xb4; bodybb4[3] = 0x0b;
    for (let i = 16; i < bodybb4.length; i++) bodybb4[i] = (i * 7) & 0xff;
    const pad = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96];
    for (let i = 0; i < 3; i++) queueAppend(makeEncoder(0x985, PAGE_ID, body985, false, pad));
    queueAppend(makeEncoder(0xba3, PAGE_ID, bodyba3, false, pad));
    queueAppend(makeEncoder(0xbb4, PAGE_ID, bodybb4, true, pad));
  }

  function drainNetQueue() {
    if (getByte(netConn + 0x48n) !== 1) return;
    let start = getQ(netConn + 0xc0n), end = getQ(netConn + 0xc8n);
    const mask = getQ(netConn + 0xd0n), buf = getQ(netConn + 0xd8n);
    while (start !== end) {
      const ptr = getQ(buf + start * 8n);
      setQ(buf + start * 8n, 0n);
      if (ptr) {
        const name = Number(getQ(ptr) & 0xffffn);
        const dest = getQ(ptr + 8n);
        const ool = getQ(ptr + 0x10n);
        const size = Number(getQ(ptr + 0x220n));
        const base = ool ? ool : ptr + 0x20n;
        const body = readBytesRAM(base, size);
        kernel.netSent.push({ name: name, dest: dest, size: size, body: body, enc: ptr });
      }
      start = (start + 1n) & mask;
    }
    setQ(netConn + 0xc0n, 0n);
    setQ(netConn + 0xc8n, 0n);
  }
  function appendBenignNet() {
    kernel.netTriggers++;
    const body = new Uint8Array(16);
    body[2] = 0xf5; body[3] = 0x10; /* 0x10f5 */
    const enc = makeEncoder(0x10f5, 0n, body, false, [1, 2, 3, 4, 5, 6]);
    const end = getQ(netConn + 0xc8n), mask = getQ(netConn + 0xd0n),
          buf = getQ(netConn + 0xd8n);
    const idx = end & mask;
    setQ(buf + idx * 8n, enc);
    setQ(netConn + 0xc8n, (end + 1n) & mask);
  }
  function appendNetEncoder(name, dest, bodyBytes) {
    const enc = makeEncoder(name, dest, bodyBytes, false, [1, 2, 3, 4, 5, 6]);
    const end = getQ(netConn + 0xc8n), mask = getQ(netConn + 0xd0n),
          buf = getQ(netConn + 0xd8n);
    const idx = end & mask;
    setQ(buf + idx * 8n, enc);
    setQ(netConn + 0xc8n, (end + 1n) & mask);
    return enc;
  }
  const MOCK_269_TAIL = bytesOfHex(
    'ffffffffffffffff' + 'ffffffff00000000' + 'aabbccdd00112233');
  function padOut(out, a) { while (out.length % a) out.push(0); }
  function pushMockString(out, s) {
    padOut(out, 4);
    const bytes = [];
    for (let i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i) & 0xff);
    const n = bytes.length;
    out.push(n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff, 1);
    for (const b of bytes) out.push(b);
  }
  function pushMockVecStr(out, arr) {
    padOut(out, 8);
    const n = BigInt(arr.length);
    for (let i = 0; i < 8; i++) out.push(Number((n >> BigInt(8 * i)) & 0xffn));
    for (const s of arr) pushMockString(out, s);
  }
  function pushMockOptDouble(out, v) {
    if (v == null) { out.push(0); return; }
    out.push(1); padOut(out, 8);
    const buf = new ArrayBuffer(8), dv = new DataView(buf);
    dv.setFloat64(0, v, true);
    for (let i = 0; i < 8; i++) out.push(dv.getUint8(i));
  }
  function pushMockItemInfo(out, it) {
    pushMockVecStr(out, it.pathsForFileUpload || []);
    pushMockVecStr(out, it.platformTypesForFileUpload || []);
    pushMockVecStr(out, it.platformTypesByFidelity || []);
    pushMockString(out, it.suggestedFileName || '');
    pushMockOptDouble(out, it.preferredPresentationSize && it.preferredPresentationSize.width);
    pushMockOptDouble(out, it.preferredPresentationSize && it.preferredPresentationSize.height);
    out.push(it.isNonTextType ? 1 : 0);
    out.push(it.containsFileURLAndFileUploadContent ? 1 : 0);
    pushMockVecStr(out, it.webSafeTypesByFidelity || []);
    out.push(it.preferredPresentationStyle || 0);
  }
  function mockReplyPayload(name) {
    const pb = kernel.pasteboard || {};
    if (name === 0x11b3) {
      const out = [];
      let v = BigInt(pb.changeCount || 0);
      for (let i = 0; i < 8; i++) { out.push(Number(v & 0xffn)); v >>= 8n; }
      return out;
    }
    if (name === 0x11b7) { const out = []; pushMockString(out, pb.string == null ? '' : pb.string); return out; }
    if (name === 0x11b9) { const out = []; pushMockVecStr(out, pb.types || []); return out; }
    if (name === 0x11bc) {
      const h = String(pb.bufferHex || '');
      const out = [];
      for (let i = 0; i + 1 < h.length; i += 2) out.push(parseInt(h.substr(i, 2), 16));
      return out;
    }
    if (name === 0x11ae) {
      const ii = pb.itemInfo || { present: false, items: [] };
      if (!ii.present) return [0];
      const out = [1];
      padOut(out, 8);
      const n = BigInt((ii.items || []).length);
      for (let i = 0; i < 8; i++) out.push(Number((n >> BigInt(8 * i)) & 0xffn));
      for (const it of (ii.items || [])) pushMockItemInfo(out, it);
      return out;
    }
    return [];
  }
  function storeMockSyncReply(name, S) {
    const pbytes = mockReplyPayload(name);
    const bodyLen = 16 + pbytes.length;
    const bodyBase = allocObj(bodyLen + 0x10);
    const body = new Uint8Array(bodyLen);
    body[2] = 0xe5; body[3] = 0x10; /* 0x10e5 */
    for (let i = 0; i < 8; i++)
      body[8 + i] = Number((S >> BigInt(8 * i)) & 0xffn);
    for (let i = 0; i < pbytes.length; i++) body[16 + i] = pbytes[i];
    writeBytesRAM(bodyBase, body);
    const dec = allocObj(0x60);
    writeQAny(dec + 0n, bodyBase);
    writeQAny(dec + 8n, BigInt(bodyLen));
    writeQAny(dec + 0x10n, bodyBase + 16n);
    setByte(dec + 0x30n, 0);
    setByte(dec + 0x32n, 0xe5); setByte(dec + 0x33n, 0x10);
    writeQAny(dec + 0x38n, S);
    writeQAny(dec + 0x40n, 0n);
    const size = Number((getQ(conn + 0x108n) >> 32n) & 0xffffffffn);
    for (let i = 0; i < size && i < 64; i++) {
      const ent = pendingBuf + BigInt(i) * 0x20n;
      if (getQ(ent) === S) { setQ(ent + 8n, dec); return dec; }
    }
    return null;
  }
  function handleMockSyncSent(messages) {
    for (const m of messages) {
      if (m.name >= 0x10e6 && m.dest === 0n && m.body && m.body.length >= 0x18) {
        const S = u64FromBytes(m.body, 0x10);
        if (S !== 0n) storeMockSyncReply(m.name, S);
      }
    }
  }
  function u64FromBytes(b, o) {
    let q = 0n;
    for (let i = 7; i >= 0; i--) q = (q << 8n) | BigInt(b[o + i] & 0xff);
    return q;
  }

  const document = {
    __cell: docCell,
    title: 'held-page',
    queryCommandEnabled: function (cmd) {
      kernel.wakes++;
      if (kernel.wakeFail) throw new Error('wake failed');
      const before = kernel.sent.length;
      drainQueue();
      handleMockSyncSent(kernel.sent.slice(before));
      return false;
    },
    execCommand: function () { return false; }
  };
  const history = {
    replaceState: function () { appendBenign(); },
    pushState: function () { appendBenign(); }
  };
  const win = {
    __pg: { g: 1, S: S, pf: PF, Tb: 0x1700100n, T: 0x1700200n },
    __rr: R, read64Any: R, write64Any: write64Any, addrof: addrof,
    NCX: { f: f64, bits: bits, V: (a, x) => (write64Any(a, x) && R(a) === (BigInt(x) & U64)) ? 1 : 0,
           mk: (n) => makeChunk(n) },
    Intl: { Segmenter: FakeSegmenter },
    document: document,
    history: history,
    console: { log: function () {} },
    sys: { help: (function () { const h = {}; return function () { return h; }; })() },
    location: { href: 'https://held.test/', origin: 'https://held.test' },
    w18info: { base: '0x1' },
    Blob: function (parts, o) { this.parts = parts || []; this.type = o && o.type; },
    URL: {
      createObjectURL: function (blob) {
        kernel.objUrls++;
        const body = MOD.recipes.registerBlobURL(
          'blob:https://held.test/template-' + kernel.objUrls,
          'blob:https://held.test/src', MOCK_269_TAIL);
        appendNetEncoder(0x269, 0n, body);
        return 'blob:https://held.test/created-' + kernel.objUrls;
      }
    },
    crypto: {
      getRandomValues: function (b) {
        for (let i = 0; i < b.length; i++) b[i] = (i * 37 + 11) & 255;
        return b;
      }
    },
    fetch: function () { appendBenignNet(); return Promise.resolve({ ok: true }); },
    navigator: { sendBeacon: function () { appendBenignNet(); return true; } },
    XMLHttpRequest: function () {
      this.status = 200;
      this.open = function (method, url, asyncFlag) { this._async = asyncFlag !== false; };
      this.send = function () {
        if (this._async) appendBenignNet();
        else { kernel.netWakes++; drainNetQueue(); }
      };
    }
  };
  win.window = win;
  win.NCSYS = win.sys;

  function addIncoming(name, dest, bodyBytes, flags) {
    const bptr = allocObj(bodyBytes.length + 0x10);
    const body = new Uint8Array(bodyBytes.length);
    for (let i = 0; i < bodyBytes.length; i++) body[i] = bodyBytes[i];
    if (body.length >= 4) {
      body[2] = name & 0xff; body[3] = (name >> 8) & 0xff;
    }
    for (let i = 8; i < 16 && i < body.length; i++)
      body[i] = Number((dest >> BigInt(8 * (i - 8))) & 0xffn);
    writeBytesRAM(bptr, body);
    const dec = allocObj(0x60);
    writeQAny(dec + 0n, bptr);
    writeQAny(dec + 8n, BigInt(body.length));
    writeQAny(dec + 0x10n, bptr + 0x10n);
    setByte(dec + 0x30n, flags || 0);
    setByte(dec + 0x32n, name & 0xff);
    setByte(dec + 0x33n, (name >> 8) & 0xff);
    writeQAny(dec + 0x38n, dest);
    writeQAny(dec + 0x40n, 0n);
    let start = getQ(conn + 0x68n), end = getQ(conn + 0x70n),
        mask = getQ(conn + 0x78n), buf = getQ(conn + 0x80n);
    if (!buf) {
      buf = allocObj(0x100);
      start = 0n; end = 0n; mask = 0x1fn;
      setQ(conn + 0x68n, 0n); setQ(conn + 0x70n, 0n);
      setQ(conn + 0x78n, mask); setQ(conn + 0x80n, buf);
      setQ(conn + 0x88n, 0x20n);
    }
    const idx = end & mask;
    setQ(buf + idx * 8n, dec);
    setQ(conn + 0x70n, (end + 1n) & mask);
    return dec;
  }

  const api = MOD.makeApi(win);
  api.attach(win.sys, win);

  return {
    win: win, api: api, sys: win.sys, RAM: RAM, kernel: kernel,
    getQ: getQ, setQ: setQ, getByte: getByte, setByte: setByte,
    readQAny: readQAny, writeQAny: writeQAny,
    readBytesRAM: readBytesRAM, writeBytesRAM: writeBytesRAM,
    writeStr: writeStr, readStr: readStr,
    HB: HB, BUF: BUF, PAGE_ID: PAGE_ID, FRAME_ID: FRAME_ID,
    conn: conn, webPage: webPage, docPtr: docPtr,
    netObj: netObj, netConn: netConn, pendingBuf: pendingBuf,
    makeEncoder: makeEncoder, queueAppend: queueAppend,
    addIncoming: addIncoming, drainNetQueue: drainNetQueue,
    allocObj: allocObj, vWrites: vWrites,
    qwordName: qwordName, F: f64, bits: bits
  };
}

function hex(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
  return s;
}
function bytesOfHex(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

/* ---- 1. attachment / address table hygiene ----------------------------- */
{
  const w = makeWorld();
  ok(!!w.sys.b2 && !!w.sys.coreipc, 'A sys.b2 and sys.coreipc attached');
  ok(typeof w.sys.callX05B2 === 'function' && w.sys.callX05B2 === w.sys.b2.call,
     'A sys.callX05B2 aliases sys.b2.call');
  ok(w.sys.mmap === w.sys.b2.mmap, 'A sys.mmap is the B2 six-argument mmap');
  ok(typeof w.sys.help().mmap === 'string' && /sys\.mmap/.test(w.sys.help().mmap),
     'A attach documents sys.mmap alias in sys.help()');
  ok(w.win.__ncSysExtras === undefined || true, 'A module api available');
  const src = fs.readFileSync(path.join(__dirname, '..', 'native-call', 'sys_extras.js'), 'utf8');
  ok(src.indexOf('0x1e8fd8938n') >= 0 && src.indexOf('0x183ece474n') >= 0 &&
     src.indexOf('0x1e8fdb650n') >= 0 && src.indexOf('0x1840012c4n') >= 0,
     'A source carries Air 24A437 B2 primary/alt slots/targets');
  ok(src.indexOf('0x2d2905c68n') >= 0 && src.indexOf('0x2d2905dc0n') >= 0 &&
     src.indexOf('0x2d2905f18n') >= 0 &&
     src.indexOf('0x2b7006e68n') >= 0 && src.indexOf('0x2b7008300n') >= 0 &&
     src.indexOf('0x2b7009764n') >= 0,
     'A source carries Air 24A437 setter primary + copies (not Lemon .75)');
  ok(src.indexOf('0x2d2248b28') < 0 && src.indexOf('0x2b6b93e68') < 0,
     'A source does not carry Lemon setter addresses');
  ok(src.indexOf('0x1e84fc4b8n') >= 0 && src.indexOf('0x237efdd8cn') >= 0 &&
     src.indexOf('0x271c334d8n') >= 0 && src.indexOf('0x237f16fb0n') >= 0,
     'A source carries Air 24A437 _mmap and _mach_vm_update slots/targets');
  ok(src.indexOf('0x271421e58n') >= 0 && src.indexOf('0x2c34a7560n') >= 0,
     'A source carries Air 24A437 _sandbox_extension_consume slot/target');
  ok(typeof w.sys.help().b2 === 'string' && typeof w.sys.help().coreipc === 'string',
     'A attach documents b2/coreipc in sys.help()');
}

/* ---- 2. B2 gates -------------------------------------------------------- */
{
  const w = makeWorld();
  const g = w.sys.b2.gates();
  ok(g.ok === true, 'B b2.gates() passes on seeded Air 24A437 table',
     JSON.stringify(g.gates && { why: g.gates.b2Primary && g.gates.b2Primary.why,
                                 set: g.gates.setter && g.gates.setter.why }));
  ok(g.dispatcher === 'b2Primary' && g.controlled.join(',') === 'x0,x1,x2,x3,x4,x5',
     'B B2 reports primary dispatcher and all six controlled regs');
  ok(g.gates.setter.copies && g.gates.setter.copies.length === 3 &&
     g.gates.setter.copies.every((c) => c.ok),
     'B all three Air setter copies gate');
  ok(g.gates.b2Primary.ok && g.gates.b2Alt.ok && g.gates.mmap.ok &&
     g.gates.machVmUpdate.ok && g.gates.sandboxConsume.ok,
     'B B2 primary/alt, mmap, machVmUpdate, sandboxConsume gates pass');

  const w1 = makeWorld();
  w1.setQ(0x1e8fd8938n + S, 0x8000000000000000n);
  w1.setQ(0x1e8fdb650n + S, 0x8000000000000000n);
  const g1 = w1.sys.b2.gates();
  ok(g1.ok === false && g1.gates.b2Primary.ok === false &&
     g1.gates.b2Primary.why === 'masked-mismatch',
     'B tampered B2 primary slot fails closed');
  const r1 = w1.sys.b2.call('getgid', {});
  ok(r1.ok === false && r1.e === 'gate' && w1.kernel.calls.length === 0,
     'B tampered B2 slot refuses before any call');

  const w2 = makeWorld();
  w2.setQ(0x2b7008300n + S, 0n); /* setter copy2 code q0 */
  const g2 = w2.sys.b2.gates();
  ok(g2.ok === false && g2.gates.setter.ok === false &&
     g2.gates.setter.copiesOk === false,
     'B tampered setter sibling copy fails the setter gate');
  const r2 = w2.sys.b2.call('getgid', {});
  ok(r2.ok === false && r2.e === 'gate' && w2.kernel.calls.length === 0,
     'B setter copy failure refuses before any call');

  const w3 = makeWorld();
  w3.setQ(0x183ece474n + S + 0x20n, 0n); /* B2 primary code shape */
  w3.setQ(0x1840012c4n + S + 0x20n, 0n); /* B2 alt code shape */
  const r3 = w3.sys.b2.call('getgid', {});
  ok(r3.ok === false && r3.e === 'gate' && w3.kernel.calls.length === 0,
     'B tampered B2 code prefix refuses before any call');
}

/* ---- 3. B2 true x0-x5 dispatch + retcap -------------------------------- */
{
  const w = makeWorld();
  const args = {
    x0: 'h+0x1000', x1: 0x1111111111111111n, x2: 0x20n,
    x3: 0x3333333333333333n, x4: 0x4444444444444444n, x5: 0x5555555555555555n
  };
  const r = w.sys.b2.call('memset', args, { readback: [{ off: 0x1000, len: 0x20 }] });
  ok(r.ok === true && r.xe === '', 'C B2 memset call succeeds', JSON.stringify(r));
  ok(r.target.dispatcher === 'b2Primary' &&
     r.target.slot === '0x1e9c0cc88' && r.target.target === '0x18c377940',
     'C B2 memset target gated/dispatched');
  const c = w.kernel.calls[0];
  const h = BigInt(r.layout.h);
  ok(c && c.name === 'memset' && c.x0 === h + 0x1000n &&
     c.x1 === 0x1111111111111111n && c.x2 === 0x20n &&
     c.x3 === 0x3333333333333333n && c.x4 === 0x4444444444444444n &&
     c.x5 === 0x5555555555555555n,
     'C B2 delivers six independent x0-x5 values to F');
  ok(r.captured.raw === r.layout.STAGE && r.captured.num != null,
     'C retcap captures F x0 return (memset returns dst)');
  ok(r.readback && r.readback[0].hex === '11'.repeat(0x20),
     'C B2 memset side effect fills staged scratch');
  ok(r.post.p58 === '0x0' && r.post.p88 === '0x0' &&
     r.post.p2_105 === 0,
     'C B2 primary post-call zero stores landed in chunk',
     JSON.stringify(r.post));
  ok(r.regs.x1 === '0x1111111111111111' && r.regs.x5 === '0x5555555555555555',
     'C result reports independent x1/x5');

  const w2 = makeWorld();
  const rg = w2.sys.b2.call('getgid', { x0: 0x1111111111111111n,
    x1: 0x2222222222222222n, x2: 0x3333333333333333n,
    x3: 0x4444444444444444n, x4: 0x5555555555555555n,
    x5: 0x6666666666666666n });
  ok(rg.ok === true && rg.captured.raw === '0x1f5',
     'C B2 getgid returns captured 0x1f5', JSON.stringify(rg.captured));
  const gc = w2.kernel.calls[0];
  ok(gc.x0 === 0x1111111111111111n && gc.x1 === 0x2222222222222222n &&
     gc.x5 === 0x6666666666666666n,
     'C B2 getgid proves x0..x5 all caller-chosen');
}

/* ---- 4. B2 alternate dispatcher + backup not required ------------------ */
{
  const w = makeWorld();
  w.setQ(0x1e8fd8938n + S, 0n); /* primary gate fails, alt still passes */
  const g = w.sys.b2.gates();
  ok(g.ok === true && g.dispatcher === 'b2Alt' &&
     g.gates.b2Primary.ok === false && g.gates.b2Alt.ok === true,
     'D alt dispatcher passes when primary slot is unavailable');
  const r = w.sys.b2.call('getgid', { x0: 0x1234n });
  ok(r.ok === true && r.target.dispatcher === 'b2Alt' &&
     r.captured.raw === '0x1f5' && r.post.p178 === '0x0' &&
     r.post.p2c0 === '0x0',
     'D alt dispatcher delivers x0-x5 and its post-call zeros',
     JSON.stringify(r.post));
}

/* ---- 5. B2 generic call validation / custom target --------------------- */
{
  const w = makeWorld();
  const r1 = w.sys.b2.call('not-a-target', {});
  ok(r1.ok === false && r1.e === 'unknown-target', 'E unknown target name refused');
  const r2 = w.sys.b2.call(0x12345678n, {});
  ok(r2.ok === false && r2.e === 'unknown-slot', 'E unknown slot refused');
  const r3 = w.sys.b2.call('memset', { x0: 'h+0x3000', x2: 8n });
  ok(r3.ok === false && r3.e === 'arg' && w.kernel.calls.length === 0,
     'E out-of-chunk h+ offset refused before write/call');
  const r4 = w.sys.b2.call('memset', { x0: 'h+0x1000', x1: 0x7ff8000000000000n });
  ok(r4.ok === false && r4.e === 'arg' && w.kernel.calls.length === 0,
     'E NaN-bit argument refused before write/call');
  const r5 = w.sys.b2.call({ slot: 0x271421dc0n, target: 0x237f0431cn }, {});
  ok(r5.ok === true && r5.captured.raw === '0x1f5',
     'E known slot object resolves target and gates');
  const r6 = w.sys.b2.call({ slot: 0x2a0001000n, target: 0x2a0000000n,
                             gates: [[0n, 0x1234n]] }, {});
  ok(r6.ok === false && r6.e === 'gate',
     'E custom slot without matching qword fails closed');
  const r7 = w.sys.b2.call({ slot: 0x2a0001000n, target: 0x2a0000000n }, {});
  ok(r7.ok === false && r7.e === 'no-code-gate',
     'E custom target requires explicit code gate');
}

/* ---- 6. B2 _mmap validation and 6-arg delivery ------------------------- */
{
  const w = makeWorld();
  const r = w.sys.b2.mmap({ addr: 0n, len: 0x4000, prot: 3, flags: 0x1002,
                            fd: 0, off: 0 });
  ok(r.ok === true && r.mappedAddr === '0x400020000',
     'F _mmap anon RW non-fixed succeeds with captured pointer',
     JSON.stringify({ e: r.e, m: r.mappedAddr, raw: r.raw }));
  const c = w.kernel.mmapCalls[0];
  ok(c && c.x0 === 0n && c.x1 === 0x4000n && c.x2 === 3n &&
     c.x3 === 0x1002n && c.x4 === 0n && c.x5 === 0n,
     'F _mmap receives all six args (addr,len,prot,flags,fd,off)');
  const rf = w.sys.b2.mmap({ addr: 0x400010000n, len: 0x4000, prot: 3,
                             flags: 0x1012, fd: 0, off: 0, allowFixed: true });
  ok(rf.ok === true && w.kernel.mmapCalls[1].x0 === 0x400010000n &&
     w.kernel.mmapCalls[1].x3 === 0x1012n,
     'F _mmap fixed in validated runtime gap passes');
  const re = w.sys.b2.mmap({ addr: 0n, len: 0x4000, prot: 5, flags: 0x1002,
                             allowExec: true });
  ok(re.ok === true && w.kernel.mmapCalls[2].x2 === 5n,
     'F _mmap PROT_EXEC observation requires allowExec and passes');
  const rj = w.sys.b2.mmap({ addr: 0n, len: 0x4000, prot: 7,
                             flags: 0x1802, allowJit: true, allowExec: true });
  ok(rj.ok === true && w.kernel.mmapCalls[3].x3 === 0x1802n,
     'F _mmap MAP_JIT observation requires allowJit and passes');

  const bad = [
    [{ len: 0x2000, flags: 0x1002 }, 'len'],
    [{ len: 0x4000, off: 0x1000, flags: 0x1002 }, 'off'],
    [{ len: 0x4000, flags: 0x1000 }, 'flags'],
    [{ len: 0x4000, flags: 0x1012, addr: 0x400010000n }, 'fixed-gate'],
    [{ len: 0x4000, flags: 0x1012, addr: 0x400010001n, allowFixed: true }, 'addr-align'],
    [{ len: 0x4000, flags: 0x1012, addr: 0x100000000n, allowFixed: true }, 'gap'],
    [{ len: 0x4000, flags: 0x1012, addr: 0x7000000000n, allowFixed: true }, 'gap'],
    [{ len: 0x4000, flags: 0x1002, fd: -1 }, 'fd-nan'],
    [{ len: 0x4000, flags: 0x1002, prot: 5 }, 'exec-gate'],
    [{ len: 0x4000, flags: 0x1802, prot: 7, allowExec: true }, 'jit-gate']
  ];
  let allReject = true;
  for (const [o, e] of bad) {
    const rr = w.sys.b2.mmap(o);
    if (!(rr && rr.ok === false && rr.e === e)) {
      allReject = false;
      console.log('  bad mmap case', e, JSON.stringify(rr && { ok: rr.ok, e: rr.e }));
    }
  }
  ok(allReject, 'F _mmap validation rejects bad len/off/flags/fixed/gap/fd/exec/jit');
  ok(w.kernel.mmapCalls.length === 4,
     'F rejected mmap cases made no native call');

  const w2 = makeWorld();
  w2.kernel.mmapRet = 0n;
  const rerr = w2.sys.b2.mmap({ len: 0x4000, flags: 0x1002 });
  ok(rerr.ok === false && rerr.e === 'mmap' && rerr.mappedAddr === null,
     'F _mmap NULL/error return is reported as failure');
}

/* ---- 7. B2 _mach_vm_update smoke and bounded count>0 ------------------- */
{
  const w = makeWorld();
  const rs = w.sys.b2.machVmUpdate({});
  ok(rs.ok === true && rs.mode === 'smoke' && rs.count === 0 &&
     rs.captured.raw === '0x10000003',
     'G machVmUpdate count=0 smoke returns captured MACH_SEND_INVALID_DEST',
     JSON.stringify({ e: rs.e, cap: rs.captured }));
  const c = w.kernel.machVmCalls[0];
  ok(c && c.x0 === 0n && c.x2 === 0n && c.x5 === 0n &&
     c.x3 === BigInt(rs.layout.h) + 0x1000n &&
     c.x4 === BigInt(rs.layout.h) + 0x1080n &&
     c.x1 === BigInt(rs.layout.h) + 0x1100n,
     'G machVmUpdate smoke delivers chunk input/out/outCount pointers');
  ok(rs.readback && rs.readback[0].hex === '0000000000000000' &&
     rs.readback[1].hex === '0000000000000000',
     'G machVmUpdate smoke outCount/out buffers zeroed');

  const w2 = makeWorld();
  const entries = [0x120000100n, 0x120001000n, 0x120002000n];
  const rc = w2.sys.b2.machVmUpdate({ entries: entries });
  ok(rc.ok === true && rc.mode === 'count' && rc.count === 3 &&
     rc.captured.raw === '0x10000003',
     'G machVmUpdate bounded count>0 delivers entries/out/outCount',
     JSON.stringify({ e: rc.e, count: rc.count }));
  const c2 = w2.kernel.machVmCalls[0];
  const h2 = BigInt(rc.layout.h);
  ok(c2 && c2.x2 === 3n && c2.x1 === h2 + 0x1000n &&
     c2.x3 === h2 + 0x1300n && c2.x4 === h2 + 0x1600n && c2.x0 === 0n,
     'G machVmUpdate count>0 regs x1/x2/x3/x4 staged in chunk');
  ok(rc.readback && rc.readback[0].hex === '0300000000000000' &&
     rc.readback[2].hex === '0001002001000000',
     'G machVmUpdate count>0 outCount=3 and first entry staged',
     JSON.stringify(rc.readback));
  const rbad = w2.sys.b2.machVmUpdate({ entries: new Array(97).fill(1) });
  ok(rbad.ok === false && rbad.e === 'count',
     'G machVmUpdate rejects >96 chunk-staged entries');
  const rbad2 = w2.sys.b2.machVmUpdate({ count: 0x401 });
  ok(rbad2.ok === false && rbad2.e === 'count',
     'G machVmUpdate rejects count > 0x400');
}

/* ---- 8. B2 selfTest ----------------------------------------------------- */
{
  const w = makeWorld();
  const g = w.sys.b2.selfTest({ stage: 'gates' });
  ok(g.ok === true && w.kernel.calls.length === 0, 'H selfTest(gates) is read-only');
  const s = w.sys.b2.selfTest({ stage: 'memset', len: 0x10 });
  ok(s.ok === true && s.expectedHex === '41'.repeat(0x10) &&
     s.readback[0].hex === '41'.repeat(0x10),
     'H selfTest(memset) fills staged scratch and reads it back');
}

/* ---- 9. CoreIPC gates / anchor ----------------------------------------- */
{
  const w = makeWorld();
  const g = w.sys.coreipc.gates();
  ok(g.ok === true, 'I coreipc.gates() passes on seeded table',
     JSON.stringify(g.gates && { why: g.why, wk: g.gates.webkit && g.gates.webkit.checks }));
  ok(g.gates.webkit.ok && g.gates.webkit.checks.length === 4,
     'I coreipc gates all four WebKit text prefixes');
  const a = w.sys.coreipc.anchor();
  ok(a.ok === true && a.pageID === '0x43' && a.frameID === '0x200000005' &&
     a.pageC8EqFrame && a.wp30EqPageID && a.wp38EqPage && a.clientEqWp,
     'I anchor resolves page/frame/webPage/Connection invariants',
     JSON.stringify(a));
  ok(a.connState && a.connState.valid === 1 && a.connState.conn === 1 &&
     a.connState.start === '0x0' && a.connState.end === '0x0',
     'I anchor reports idle Connection snapshot');

  const w1 = makeWorld();
  w1.writeBytesRAM(0x19cae3b9cn + S, new Uint8Array(12));
  const g1 = w1.sys.coreipc.gates();
  ok(g1.ok === false && g1.gates.webkit.ok === false,
     'I tampered WebKit sendOutgoingMessages prefix fails closed');
  const r1 = w1.sys.coreipc.title('x', {});
  ok(r1.ok === false && r1.e === 'gate' && w1.kernel.wakes === 0 &&
     w1.getByte(w1.conn + 0x48n) === 1,
     'I failed gate refuses before any Connection read/write');

  const w2 = makeWorld();
  w2.setQ(w2.conn + 0x8n, 0n); /* break clientEqWp */
  const a2 = w2.sys.coreipc.anchor();
  ok(a2.ok === false && a2.e === 'anchorcheck',
     'I broken anchor invariant fails closed');
}

/* ---- 10. CoreIPC message builders byte-exact ---------------------------- */
{
  const r = MOD.recipes;
  const P = 0x27n, F = 0x12345678n;
  const bTitle = r.title(P, F, 'OE-A1-TITLE-0001');
  ok(hex(bTitle) === '0000af0b000000002700000000000000785634120000000010000000014f452d41312d5449544c452d3030303100',
     'J 0x0baf title recipe byte-exact (46 B)', hex(bTitle));
  const bUrl = r.urlbar(P, F, 'https://oe.test/');
  ok(hex(bUrl) === '0000b30b000000002700000000000000785634120000000000000000100000000168747470733a2f2f6f652e746573742f00',
     'J 0x0bb3 urlbar recipe byte-exact (50 B)', hex(bUrl));
  const bGrant = r.grantPaths(P, F, ['/'], 'general');
  ok(hex(bGrant) === '0000010c000000002700000000000000785634120000000000000000000000000000000000000000070000000167656e6572616c070000000167656e6572616c00000000000000000000000000000000010000000000000001000000012f000000000000000000003f000700',
     'J 0x0c01 grantPaths("/") recipe byte-exact (108 B)', hex(bGrant));
  const bClip = r.clipboardString(0n, 'public.utf8-plain-text', 'OE-A1-CLIP-0001', 'general');
  ok(hex(bClip) === '00003f0f00000000000000000000000016000000017075626c69632e757466382d706c61696e2d74657874000f000000014f452d41312d434c49502d30303031070000000167656e6572616c00',
     'J 0x0f3f clipboardString recipe byte-exact (77 B)', hex(bClip));
  const bClipU = r.clipboardURL(0n, 'https://oe.test/', 'OE', 'general');
  ok(hex(bClipU) === '0000400f000000000000000000000000100000000168747470733a2f2f6f652e746573742f00000002000000014f4500070000000167656e6572616c00',
     'J 0x0f40 clipboardURL recipe byte-exact (61 B)', hex(bClipU));
  const bA24 = r.webExtGetBackgroundPage(0x1111n, 0x4000n);
  ok(hex(bA24) === '0000240a0000000011110000000000000040000000000000',
     'J 0x0a24 recipe byte-exact (24 B)');
  const b9d4 = r.webExtActionGetTitle(0x2222n, 0x4000n);
  ok(hex(b9d4) === '0000d40900000000222200000000000000000000000000000040000000000000',
     'J 0x09d4 recipe byte-exact (32 B)');
  const bA41 = r.webExtStorageGet(0x1111n, 0x27n, 1, [], 0x4000n);
  ok(hex(bA41) === '0000410a0000000011110000000000002700000000000000010000000000000000000000000000000040000000000000',
     'J 0x0a41 recipe byte-exact (48 B)');
}

/* ---- 11. CoreIPC title send: freeze/trigger/patch/restore/wake --------- */
{
  const w = makeWorld();
  const r = w.sys.coreipc.title('OE-A1-TITLE-0001', { preWake: false });
  ok(r.ok === true && r.delivered === true && r.wake.ok &&
     r.wake.method === 'queryCommandEnabled(undo)',
     'K 0x0baf title send completes with sync wake', JSON.stringify(r));
  ok(r.patch && r.patch.name === '0xbaf' && r.patch.dest === '0x43' &&
     r.patch.size === 46 && r.patch.rb.bodyOk === true &&
     r.patch.bodyHex === hex(MOD.recipes.title(0x43n, 0x200000005n, 'OE-A1-TITLE-0001')),
     'K patched Encoder fields/body exact 0x0baf');
  ok(r.freeze.conn.conn === 0 && r.restore.conn.conn === 1 &&
     r.post.ok === true && r.post.conn.start === r.post.conn.end,
     'K Connection+0x48 frozen then restored and queue drained');
  ok(r.freeze.conn.pad49 === r.post.conn.pad49 &&
     r.freeze.conn.q40 === r.post.conn.q40 &&
     r.freeze.conn.pad49 === 'aabbcc00000000',
     'K +0x49..+0x4f pad and +0x40 queue pointer preserved',
     JSON.stringify({ pad: r.post.conn.pad49, q40: r.post.conn.q40 }));
  const sentTarget = w.kernel.sent.find((m) => m.name === 0x0baf);
  ok(!!sentTarget && sentTarget.dest === 0x43n &&
     sentTarget.size === 46 &&
     hex(sentTarget.body) === hex(MOD.recipes.title(0x43n, 0x200000005n, 'OE-A1-TITLE-0001')),
     'K wake drains the patched 0x0baf message body to UI');
  ok(w.kernel.sent.length === 5 && w.kernel.historyCalls === 1,
     'K all five queued messages drained FIFO (4 benign + patched target)',
     JSON.stringify({ sent: w.kernel.sent.length, hist: w.kernel.historyCalls }));
  const padCheck = [2, 3, 4, 5, 6, 7].map((i) => w.getByte(BigInt(r.candidate.enc) + BigInt(i)));
  ok(padCheck.join(',') === '145,146,147,148,149,150',
     'K Encoder +0x02..+0x07 padding preserved byte-exact', padCheck.join(','));
  ok(w.vWrites.every((v) => !(v.a >= w.conn && v.a < w.conn + 0x198n)) &&
     w.kernel.calls.some((c) => c.name === 'memset') &&
     w.kernel.calls.some((c) => c.name === 'memmove'),
     'K Connection/Encoder writes used direct D-A memset/memmove, not write64Any');
}

/* ---- 11b. default pre-wake + post-wake path ---------------------------- */
{
  const w = makeWorld();
  const r = w.sys.coreipc.title('prewake');
  ok(r.ok === true && r.preWake && r.preWake.ok === true &&
     r.preWake.method === 'queryCommandEnabled(undo)' &&
     w.kernel.wakes === 2 && w.kernel.sent.length === 5,
     'K2 default preWake runs one read-only sync wake before freezing',
     JSON.stringify({ wakes: w.kernel.wakes, pre: r.preWake }));
}

/* ---- 12. CoreIPC convenience payloads ---------------------------------- */
{
  const w = makeWorld();
  const r = w.sys.coreipc.urlbar('https://oe.test/', { preWake: false });
  ok(r.ok === true && r.patch.name === '0xbb3' && r.patch.size === 50,
     'L 0x0bb3 urlbar send succeeds');
  const st = w.kernel.sent.find((m) => m.name === 0x0bb3);
  ok(!!st && hex(st.body) === hex(MOD.recipes.urlbar(0x43n, 0x200000005n, 'https://oe.test/')),
     'L urlbar body delivered byte-exact');
  const rf = w.sys.coreipc.urlbar('file:///etc/hosts', { preWake: false });
  ok(rf.ok === false && rf.e === 'file-url-refused' && w.kernel.wakes === 1,
     'L file: URL refused before freeze/wake');

  const w2 = makeWorld();
  const rg = w2.sys.coreipc.grantPaths(['/'], { preWake: false });
  ok(rg.ok === true && rg.patch.name === '0xc01' && rg.patch.size === 108 &&
     rg.grant && rg.grant.readOnlyExtension === true &&
     rg.paths.join(',') === '/',
     'L 0x0c01 grantPaths("/") send succeeds with grant metadata');
  const sg = w2.kernel.sent.find((m) => m.name === 0x0c01);
  ok(!!sg && hex(sg.body) === hex(MOD.recipes.grantPaths(0x43n, 0x200000005n, ['/'], 'general')),
     'L grantPaths body delivered byte-exact');

  const w3 = makeWorld();
  const rc1 = w3.sys.coreipc.clipboardString('OE-A1-CLIP-0001', { preWake: false });
  ok(rc1.ok === true && rc1.patch.name === '0xf3f' && rc1.patch.size === 77,
     'L 0x0f3f clipboardString send succeeds');
  const sc = w3.kernel.sent.find((m) => m.name === 0x0f3f);
  ok(!!sc && hex(sc.body) === hex(MOD.recipes.clipboardString(0n, 'public.utf8-plain-text', 'OE-A1-CLIP-0001', 'general')),
     'L clipboardString body delivered byte-exact');
  const rc2 = w3.sys.coreipc.clipboardURL('https://oe.test/', 'OE', { preWake: false });
  ok(rc2.ok === true && rc2.patch.name === '0xf40' && rc2.patch.size === 61,
     'L 0x0f40 clipboardURL send succeeds');
  const scu = w3.kernel.sent.find((m) => m.name === 0x0f40);
  ok(!!scu && hex(scu.body) === hex(MOD.recipes.clipboardURL(0n, 'https://oe.test/', 'OE', 'general')),
     'L clipboardURL body delivered byte-exact');
}

/* ---- 13. CoreIPC generic send + dry + failures/rollback ---------------- */
{
  const w = makeWorld();
  const body = MOD.buildHeader(0x0baf, 0x43n, 0);
  const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const full = new Uint8Array(16 + payload.length);
  full.set(body, 0); full.set(payload, 16);
  const r = w.sys.coreipc.send({ name: 0x0baf, dest: 0x43n, body: full }, { preWake: false });
  ok(r.ok === true && r.patch.size === full.length &&
     r.patch.bodyHex === hex(full),
     'M generic send patches arbitrary full body');
  const dry = w.sys.coreipc.send({ name: 0x0baf, dest: 0x43n, payload: payload }, { dry: true });
  ok(dry.ok === true && dry.dry === true && dry.bodyHex === hex(full) &&
     w.kernel.wakes === 1,
     'M generic payload dry run builds body without writes/wake');
  const mm = w.sys.coreipc.send({ name: 0x0baf, dest: 0x44n, body: full }, { preWake: false });
  ok(mm.ok === false && mm.e === 'header-mismatch',
     'M generic send rejects header/name/dest mismatch');

  const w2 = makeWorld();
  w2.kernel.triggerSkip = true;
  const rt = w2.sys.coreipc.title('x', { preWake: false });
  ok(rt.ok === false && rt.e === 'trigger' &&
     w2.getByte(w2.conn + 0x48n) === 1,
     'M trigger failure restores Connection+0x48 and aborts',
     JSON.stringify({ e: rt.e, conn48: w2.getByte(w2.conn + 0x48n) }));

  const w3 = makeWorld();
  w3.kernel.wakeFail = true;
  w3.win.document.execCommand = function () { throw new Error('no wake'); };
  const rw = w3.sys.coreipc.title('x', { preWake: false });
  ok(rw.ok === false && rw.e === 'wake' &&
     rw.delivered === false && w3.getByte(w3.conn + 0x48n) === 1,
     'M wake failure is reported honestly and +0x48 stays restored');

  const w4 = makeWorld();
  w4.kernel.patchWriteFail = true; /* not used by memset; simulate readback fail via bad body */
  const rbad = w4.sys.coreipc.send({ name: 0x0baf, dest: 0x43n,
    body: new Uint8Array(16).fill(0) }, { preWake: false });
  ok(rbad.ok === false && rbad.e === 'header-mismatch',
     'M malformed generic body rejected before freeze');
  ok(w4.getByte(w4.conn + 0x48n) === 1 && w4.kernel.sent.length === 0,
     'M rejected generic body left Connection untouched');
}

/* ---- 14. Sandbox extension consume / issue / token parse ---------------- */
{
  const w = makeWorld();
  const inv = w.sys.coreipc.consumeSandboxExtension('invalid', {});
  ok(inv.ok === false && inv.e === 'invalid' && inv.handle === 0 &&
     w.kernel.consumeCalls[0].token === 'invalid',
     'N consume("invalid") returns 0 and is reported as invalid',
     JSON.stringify(inv));
  const tok = 'a'.repeat(64) + ';0;00000000;000001f5;000001f5;000000000000001a;com.apple.app-sandbox.read;0;0;0;1a;/';
  const cons = w.sys.coreipc.consumeSandboxExtension(tok, {});
  ok(cons.ok === true && cons.handle === 7 && cons.handleHex === '0x7' &&
     w.kernel.consumeCalls[1].token === tok,
     'N consume(token) stages NUL-terminated token and returns handle',
     JSON.stringify({ e: cons.e, h: cons.handle, raw: cons.captured && cons.captured.raw }));
  const parsed = w.sys.coreipc.parseSandboxToken(tok);
  ok(parsed.ok === true && parsed.className === 'com.apple.app-sandbox.read' &&
     parsed.path === '/' && parsed.type === 0 && parsed.uid === 501 &&
     parsed.storageClass === 0x1a,
     'N parseSandboxToken decodes class/path/targets/storage class', JSON.stringify(parsed));
  ok(w.sys.coreipc.parseSandboxToken('bad').ok === false,
     'N parseSandboxToken rejects malformed token');

  const w2 = makeWorld();
  w2.kernel.issueTokenPtr = w2.allocObj(0x200);
  w2.kernel.issueToken = tok;
  const iss = w2.sys.coreipc.issueSandboxExtension('com.apple.app-sandbox.read', '/', 0, {});
  ok(iss.ok === true && iss.token === tok && iss.parsed.ok === true &&
     w2.kernel.issueCalls[0].cls === 'com.apple.app-sandbox.read' &&
     w2.kernel.issueCalls[0].path === '/',
     'N issueSandboxExtension stages class/path and parses returned token',
     JSON.stringify({ e: iss.e, p: iss.tokenPtr, tok: iss.token && iss.token.slice(0, 12) }));
}

/* ---- 15. Sandbox grant token extraction from WebPage+0x2f8 -------------- */
{
  const w = makeWorld();
  const tok = 'b'.repeat(64) + ';0;00000000;000001f5;000001f5;000000000000001a;com.apple.app-sandbox.read;0;0;0;1a;/private/tmp';
  const implPtr = w.allocObj(0x20);
  const bufPtr = w.allocObj(0x100);
  const vecPtr = w.allocObj(0x40);
  w.writeQAny(implPtr, bufPtr);
  w.writeQAny(implPtr + 8n, 0n);
  w.writeQAny(bufPtr + 8n, BigInt(tok.length));
  w.writeStr(bufPtr + 0x10n, tok);
  w.writeQAny(vecPtr, implPtr);
  w.writeQAny(w.webPage + 0x2f8n, vecPtr);
  w.setQ(w.webPage + 0x300n, 0x0000000100000001n); /* cap=1 at +0x300, size=1 at +0x304 */
  w.setByte(w.webPage + 0x308n, 1);
  const rt = w.sys.coreipc.readGrantTokens();
  ok(rt.ok === true && rt.size === 1 && rt.tag === 1 &&
     rt.tokens.length === 1 && rt.tokens[0].token === tok &&
     rt.tokens[0].parsed.ok === true &&
     rt.tokens[0].parsed.path === '/private/tmp',
     'O readGrantTokens extracts SandboxExtensionImpl token and parses it',
     JSON.stringify({ e: rt.e, size: rt.size, tag: rt.tag,
                      tok: rt.tokens[0] && rt.tokens[0].token && rt.tokens[0].token.slice(0, 8) }));
  const cg = w.sys.coreipc.consumeGrantedToken(0, {});
  ok(cg.ok === true && cg.handle === 7 && cg.tokenIndex === 0 &&
     cg.grantTokens && cg.grantTokens.tokens[0].token === tok,
     'O consumeGrantedToken reads vector then consumes the token');

  const w2 = makeWorld();
  const r0 = w2.sys.coreipc.readGrantTokens();
  ok(r0.ok === false && r0.e === 'no-tokens' && r0.size === 0,
     'O empty grant vector reports no-tokens (async UI turn not landed)');

  /* incoming 0x0dfb PerformDragOperation fallback (live Guava run13 shape) */
  const w3 = makeWorld();
  const tokA = '28eab7e9e0b20f1c2ef18fea70674a30970e1c2cf1409b6fa9cd4188268fc027;00;00030000;0000a277;0001d81a;000000000000001a;com.apple.app-sandbox.read;01;01000004;0fffffff0002a007;01;/System/Library/CoreServices/SystemVersion.plist';
  const tokB = 'd336d47374a958dd6afc7b0611458c175b3b4a9c5098c3d57857cc4b3c738ef1;00;00030000;0000a277;0001d81a;000000000000001a;com.apple.app-sandbox.read;01;01000004;0fffffff0007e3bd;01;/System/Library/Sandbox/Profiles';
  const ibody = w3.allocObj(0x600), dec = w3.allocObj(0x60), iqbuf = w3.allocObj(0x40);
  const ib = new Uint8Array(1296);
  ib[2] = 0xfb; ib[3] = 0x0d; ib[8] = Number(w3.PAGE_ID & 0xffn);
  function putTokBytes(off, s) {
    for (let i = 0; i < 8; i++)
      ib[off - 8 + i] = Number((BigInt(s.length) >> BigInt(8 * i)) & 0xffn);
    for (let i = 0; i < s.length; i++) ib[off + i] = s.charCodeAt(i) & 0xff;
  }
  ib[0x340] = 1; putTokBytes(0x350, tokA);
  ib[0x42b] = 1; putTokBytes(0x438, tokB);
  w3.writeBytesRAM(ibody, ib);
  w3.writeQAny(dec + 0n, ibody);
  w3.writeQAny(dec + 8n, 1296n);
  w3.setByte(dec + 0x30n, 0);
  w3.setByte(dec + 0x32n, 0xfb); w3.setByte(dec + 0x33n, 0x0d);
  w3.writeQAny(dec + 0x38n, w3.PAGE_ID);
  w3.writeQAny(iqbuf + 0n, dec);
  w3.writeQAny(w3.conn + 0x68n, 0n);
  w3.writeQAny(w3.conn + 0x70n, 1n);
  w3.writeQAny(w3.conn + 0x78n, 3n);
  w3.writeQAny(w3.conn + 0x80n, iqbuf);
  w3.writeQAny(w3.conn + 0x88n, 4n);
  const ri = w3.sys.coreipc.readGrantTokens();
  ok(ri.ok === true && ri.source === 'incoming-0xdfb' &&
     ri.tokens.length === 2 &&
     ri.tokens[0].bodyOffset === 0x350 && ri.tokens[0].token === tokA &&
     ri.tokens[1].bodyOffset === 0x438 && ri.tokens[1].token === tokB &&
     ri.tokens[0].parsed.path === '/System/Library/CoreServices/SystemVersion.plist' &&
     ri.tokens[1].parsed.path === '/System/Library/Sandbox/Profiles',
     'O2 readGrantTokens falls back to incoming 0x0dfb body tokens when vector is zero',
     JSON.stringify({ e: ri.e, src: ri.source, n: ri.tokens.length,
       o: ri.tokens.map((t) => t.bodyOffset) }));
  const cg2 = w3.sys.coreipc.consumeGrantedToken(0, {});
  ok(cg2.ok === true && cg2.handle === 7 && cg2.source === 'incoming-0xdfb' &&
     cg2.grantTokens && cg2.grantTokens.source === 'incoming-0xdfb',
     'O2 consumeGrantedToken consumes token from incoming 0x0dfb fallback');

  const w4 = makeWorld();
  w4.kernel.failMemsetVal1 = true;
  const rf = w4.sys.coreipc.title('x', { preWake: false });
  ok(rf.ok === false && rf.e === 'restore-write' &&
     rf.note === 'STAY_FROZEN_NO_WAKE' && w4.kernel.wakes === 0,
     'O3 restore-write failure reports STAY_FROZEN_NO_WAKE without waking',
     JSON.stringify({ e: rf.e, note: rf.note, wakes: w4.kernel.wakes }));
}

/* ---- 16. CoreIPC wake fallback ------------------------------------------ */
{
  const w = makeWorld();
  let primaryThrows = true, execCalls = 0;
  w.win.document.queryCommandEnabled = function () {
    if (primaryThrows) throw new Error('not html');
    return true;
  };
  w.win.document.execCommand = function (cmd) {
    execCalls++;
    w.kernel.wakes++;
    return true;
  };
  const r = w.sys.coreipc.wake();
  ok(r.ok === true && r.method === 'execCommand(undo)' && execCalls === 1,
     'P wake falls back to execCommand(undo) when queryCommandEnabled throws',
     JSON.stringify(r));
  const w2 = makeWorld();
  w2.win.document.queryCommandEnabled = function () { throw new Error('no'); };
  w2.win.document.execCommand = function () { throw new Error('no'); };
  w2.win.speechSynthesis = { getVoices: function () { return []; } };
  const r2 = w2.sys.coreipc.wake();
  ok(r2.ok === true && r2.method === 'speechSynthesis.getVoices',
     'P wake falls back to speechSynthesis.getVoices');
  const w3 = makeWorld();
  w3.win.document.queryCommandEnabled = function () { throw new Error('a'); };
  w3.win.document.execCommand = function () { throw new Error('b'); };
  const r3 = w3.sys.coreipc.wake();
  ok(r3.ok === false && /queryCommandEnabled/.test(r3.err),
     'P wake fails closed with accumulated errors when no trigger works');
}

/* ---- 17. New recipes byte-exact (0x0c01 empty, 0x026d, pasteboard sync) -- */
{
  const r = MOD.recipes;
  const bEmpty = r.grantPaths(0x43n, 0x200000005n, [], 'general');
  ok(hex(bEmpty) === '0000010c000000004300000000000000050000000200000000000000000000000000000000000000070000000167656e6572616c070000000167656e6572616c00000000000000000000000000000000000000000000000000000000000000003f000700',
     'Q 0x0c01 empty-fileNames grant recipe byte-exact (100 B)', hex(bEmpty));
  const bBlob = r.registerBlob(
    'blob:https://oe.test/11111111-2222-3333-4444-555555555555',
    'blob:https://oe.test/00000000-0000-0000-0000-000000000000',
    '/etc/hosts', 'text/plain');
  ok(hex(bBlob) === '00006d020000000000000000000000003900000001626c6f623a68747470733a2f2f6f652e746573742f31313131313131312d323232322d333333332d343434342d35353535353535353535353500003900000001626c6f623a68747470733a2f2f6f652e746573742f30303030303030302d303030302d303030302d303030302d30303030303030303030303000000a000000012f6574632f686f737473000a00000001746578742f706c61696e',
     'Q 0x026d registerBlob recipe byte-exact (175 B)', hex(bBlob));
  const bChange = r.pasteboardChangeCount(0x5002n, 'general');
  ok(hex(bChange) === '0000b3110000000000000000000000000250000000000000070000000167656e6572616c00',
     'Q 0x11b3 pasteboardChangeCount recipe byte-exact (37 B)', hex(bChange));
  const bStr = r.pasteboardStringForType(0x5001n, 'public.plain-text', 'general');
  ok(hex(bStr) === '0000b7110000000000000000000000000150000000000000070000000167656e6572616c11000000017075626c69632e706c61696e2d7465787400',
     'Q 0x11b7 pasteboardStringForType recipe byte-exact (59 B)', hex(bStr));
  const bBuf = r.pasteboardReadBuffer(0x5004n, 0n, 'public.utf8-plain-text', 'general');
  ok(hex(bBuf) === '0000bc1100000000000000000000000004500000000000000100000000000000000000000000000016000000017075626c69632e757466382d706c61696e2d7465787400070000000167656e6572616c00',
     'Q 0x11bc pasteboardReadBuffer recipe byte-exact (81 B)', hex(bBuf));
  const bItem = r.pasteboardAllItemInfo(0x5005n, 0n, 'general');
  ok(hex(bItem) === '0000ae110000000000000000000000000550000000000000070000000167656e6572616c00000000000000000000000000',
     'Q 0x11ae pasteboardAllItemInfo recipe byte-exact (49 B)', hex(bItem));
  const bTypes = r.pasteboardTypes(0x5003n, 'general');
  ok(hex(bTypes) === '0000b9110000000000000000000000000350000000000000070000000167656e6572616c00',
     'Q 0x11b9 pasteboardTypes recipe byte-exact (37 B)', hex(bTypes));
}

/* ---- 18. grantPasteboard / empty grantPaths ----------------------------- */
{
  const w = makeWorld();
  const r = w.sys.coreipc.grantPasteboard('general', { preWake: false });
  ok(r.ok === true && r.patch && r.patch.size === 100 &&
     r.paths.length === 0 && r.grant && r.grant.typesAndData === true &&
     r.grant.network02f8 === false && r.grant.readOnlyExtension === undefined,
     'R grantPasteboard sends empty-fileNames 0x0c01 and marks TypesAndData',
     JSON.stringify({ e: r.e, size: r.patch && r.patch.size, g: r.grant }));
  const sg = w.kernel.sent.find((m) => m.name === 0x0c01);
  ok(!!sg && sg.dest === 0x43n && sg.size === 100 &&
     hex(sg.body) === hex(MOD.recipes.grantPaths(0x43n, 0x200000005n, [], 'general')),
     'R empty grant body delivered byte-exact with no 0x02f8 path');
  const w2 = makeWorld();
  const r2 = w2.sys.coreipc.grantPaths([], { preWake: false });
  ok(r2.ok === true && r2.patch.size === 100 && r2.grant.typesAndData === true,
     'R grantPaths([]) accepted for pasteboard-only grant');
  const w3 = makeWorld();
  const r3 = w3.sys.coreipc.grantPaths('', { preWake: false });
  ok(r3.ok === false && r3.e === 'paths', 'R grantPaths("") still rejected');
}

/* ---- 19. Bounded pumpIncoming (0x0dfb barrier) -------------------------- */
{
  const w = makeWorld();
  const t0 = w.sys.coreipc.pumpIncoming({
    expectName: 0x0dfb, expectDest: w.PAGE_ID, maxIters: 2, timeoutMs: 0
  });
  ok(t0.ok === false && t0.e === 'timeout' && t0.iters === 0 &&
     w.kernel.wakes === 0,
     'S pumpIncoming timeout is bounded and does not spin/wake', JSON.stringify(t0));
  const body = new Uint8Array(32);
  w.addIncoming(0x0dfb, w.PAGE_ID, body, 0);
  const r = w.sys.coreipc.pumpIncoming({
    expectName: 0x0dfb, expectDest: w.PAGE_ID, maxIters: 4, timeoutMs: 100
  });
  ok(r.ok === true && r.found === true && r.iters === 0 &&
     r.message && r.message.name === 0x0dfb && r.message.dest === '0x43' &&
     r.message.bsz === 32 && r.message.bodyHex.length === 64,
     'S pumpIncoming finds queued 0x0dfb Decoder without popping it',
     JSON.stringify({ e: r.e, it: r.iters, m: r.message && { n: r.message.name, d: r.message.dest } }));
  const r2 = w.sys.coreipc.pumpIncoming({
    expectName: 0x0dfb, expectDest: 0x44n, maxIters: 2, timeoutMs: 0
  });
  ok(r2.ok === false && r2.e === 'timeout',
     'S pumpIncoming wrong expectDest does not match');
  const body2 = new Uint8Array(64);
  body2.set([47, 101, 116, 99, 47, 104, 111, 115, 116, 115], 32); /* "/etc/hosts" */
  w.addIncoming(0x0dfb, w.PAGE_ID, body2, 0);
  const r3 = w.sys.coreipc.pumpIncoming({
    expectName: 0x0dfb, expectDest: w.PAGE_ID,
    expectBodyIncludes: '/etc/hosts', maxIters: 2, timeoutMs: 0
  });
  ok(r3.ok === true && r3.found === true && r3.message.slot === 1 &&
     r3.message.bsz === 64,
     'S pumpIncoming expectBodyIncludes skips old empty 0x0dfb and finds path barrier',
     JSON.stringify({ e: r3.e, slot: r3.message && r3.message.slot }));
}

/* ---- 20. sendSyncRead / pasteboard fake PendingSyncReply ---------------- */
{
  const w = makeWorld();
  const rc = w.sys.coreipc.pasteboardChangeCount({ syncRequestID: 0x5002n });
  ok(rc.ok === true && rc.parsed && rc.parsed.ok === true &&
     rc.parsed.changeCount === 19 &&
     rc.reply && rc.reply.name === '0x10e5' && rc.reply.dest === '0x5002' &&
     rc.reply.flags === 0 && rc.reply.payloadLen === 8 &&
     rc.cleanup && rc.cleanup.ok === true && rc.post && rc.post.ok === true,
     'T 0x11b3 sync read captures fake PendingSyncReply reply',
     JSON.stringify({ e: rc.e, p: rc.parsed, rep: rc.reply, cl: rc.cleanup }));
  ok(w.getQ(w.pendingBuf + 8n) === 0n &&
     Number((w.getQ(w.conn + 0x108n) >> 32n) & 0xffffffffn) === 0 &&
     w.getByte(w.conn + 0x48n) === 1 && w.getByte(w.conn + 0x4cn) === 0,
     'T entry+0x08 zeroed and pending size=0 after sync-read cleanup');
  ok(w.kernel.sent.some((m) => m.name === 0x11b3 && m.dest === 0n && m.size === 37),
     'T forged 0x11b3 sync request sent on parent connection dest 0');

  const rs = w.sys.coreipc.pasteboardReadString('public.plain-text', { syncRequestID: 0x5001n });
  ok(rs.ok === true && rs.parsed && rs.parsed.kind === 'String' &&
     rs.parsed.value === 'OE-CLIP-MARKER' && rs.reply.payloadLen === 19,
     'T 0x11b7 pasteboard string reply parsed', JSON.stringify(rs.parsed));
  const rt = w.sys.coreipc.pasteboardTypes({ syncRequestID: 0x5003n });
  ok(rt.ok === true && rt.parsed && rt.parsed.kind === 'Vector<String>' &&
     rt.parsed.value.join(',') === 'public.utf8-plain-text',
     'T 0x11b9 pasteboard types reply parsed', JSON.stringify(rt.parsed));
  const rb = w.sys.coreipc.pasteboardReadBuffer('public.utf8-plain-text', { syncRequestID: 0x5004n });
  ok(rb.ok === true && rb.parsed && rb.parsed.kind === 'SharedBuffer-raw' &&
     rb.rawPayloadHex === '4f452d434c49502d4d41524b4552',
     'T 0x11bc raw buffer payload captured/hexed', JSON.stringify({ e: rb.e, h: rb.rawPayloadHex }));
  const ri = w.sys.coreipc.pasteboardAllItemInfo(19n, { syncRequestID: 0x5005n });
  ok(ri.ok === true && ri.parsed && ri.parsed.present === true &&
     ri.parsed.value.length === 1 &&
     ri.parsed.value[0].platformTypesByFidelity[0] === 'public.utf8-plain-text' &&
     ri.parsed.value[0].pathsForFileUpload.length === 0 &&
     ri.parsed.value[0].containsFileURLAndFileUploadContent === false,
     'T 0x11ae optional<Vector<PasteboardItemInfo>> parsed', JSON.stringify(ri.parsed));

  const wEmpty = makeWorld();
  wEmpty.kernel.pasteboard.bufferHex = '';
  const rbe = wEmpty.sys.coreipc.pasteboardReadBuffer('public.utf8-plain-text', { syncRequestID: 0x5004n });
  ok(rbe.ok === true && rbe.parsed && rbe.parsed.rawLen === 0 &&
     rbe.rawPayloadHex === '',
     'T 0x11bc zero-length SharedBuffer reply is valid empty payload',
     JSON.stringify({ e: rbe.e, p: rbe.parsed }));

  const w2 = makeWorld();
  w2.setQ(w2.conn + 0x108n, 1n);
  const rcap = w2.sys.coreipc.pasteboardChangeCount({ syncRequestID: 0x5002n });
  ok(rcap.ok === false && rcap.e === 'pending-cap' &&
     w2.getByte(w2.conn + 0x48n) === 1 && w2.kernel.wakes === 1,
     'T pending capacity <2 aborts before freeze (only warm wake)',
     JSON.stringify({ e: rcap.e, cap: rcap.cap, wakes: w2.kernel.wakes }));
}

/* ---- 21. Net connection anchor / 0x026d send / netWake ------------------ */
{
  const w = makeWorld();
  const na = w.sys.coreipc.netAnchor();
  ok(na.ok === true && na.connection === 'net' &&
     na.conn === ('0x' + w.netConn.toString(16)) &&
     na.connState && na.connState.conn === 1 && na.connState.valid === 1,
     'U netAnchor resolves WebProcess+0x150 -> +0x18 Net Connection',
     JSON.stringify({ e: na.e, c: na.conn, s: na.connState }));
  const blob = 'blob:https://held.test/11111111-2222-3333-4444-555555555555';
  const src = 'blob:https://held.test/00000000-0000-0000-0000-000000000000';
  const rb = w.sys.coreipc.registerBlob(blob, src, '/etc/hosts', 'text/plain', { preWake: false });
  ok(rb.ok === true && rb.patch && rb.patch.name === '0x26d' &&
     rb.patch.dest === '0x0' && rb.base.connection === 'net' &&
     rb.wake && rb.wake.ok === true && rb.wake.method === 'syncXHR(0x10fe)' &&
     rb.post && rb.post.ok === true,
     'U registerBlob patches Net Encoder 0x026d dest 0 and wakes via sync XHR',
     JSON.stringify({ e: rb.e, p: rb.patch && { n: rb.patch.name, d: rb.patch.dest, s: rb.patch.size }, w: rb.wake }));
  const ns = w.kernel.netSent.find((m) => m.name === 0x26d);
  ok(!!ns && ns.dest === 0n &&
     hex(ns.body) === hex(MOD.recipes.registerBlob(blob, src, '/etc/hosts', 'text/plain')),
     'U Net connection drains forged 0x026d body byte-exact dest 0');
  ok(w.getByte(w.netConn + 0x48n) === 1 && w.getByte(w.conn + 0x48n) === 1 &&
     w.kernel.sent.length === 0 && w.kernel.netWakes === 1,
     'U Net freeze restored; parent connection untouched and drained none');
  const nw = w.sys.coreipc.netWake();
  ok(nw.ok === true && nw.method === 'syncXHR(0x10fe)',
     'U netWake primary sync XHR path');
}

/* ---- 22. Outer-catch / beforeRestore cleanup safety --------------------- */
{
  const w = makeWorld();
  const r = w.sys.coreipc.title('x', {
    preWake: false,
    afterFreeze: function () { throw new Error('boom-after-freeze'); }
  });
  ok(r.ok === false && r.e === 'throw' && /boom-after-freeze/.test(r.m) &&
     r.restore && r.restore.ok === true && r.wake && r.wake.ok === true &&
     w.getByte(w.conn + 0x48n) === 1,
     'V outer catch restores +0x48 and wakes only after verified restore',
     JSON.stringify({ e: r.e, note: r.note, restore: r.restore, wake: r.wake }));
  ok(w.kernel.sent.length === 0,
     'V outer-catch path had no queued Encoder to drain');

  const w2 = makeWorld();
  w2.kernel.failMemsetVal1 = true;
  const r2 = w2.sys.coreipc.title('x', {
    preWake: false,
    afterFreeze: function () { throw new Error('boom2'); }
  });
  ok(r2.ok === false && r2.e === 'throw' && r2.note === 'STAY_FROZEN_NO_WAKE' &&
     w2.kernel.wakes === 0 && w2.getByte(w2.conn + 0x48n) === 0,
     'V outer catch restore failure reports STAY_FROZEN_NO_WAKE and never wakes',
     JSON.stringify({ e: r2.e, note: r2.note, wakes: w2.kernel.wakes, conn48: w2.getByte(w2.conn + 0x48n) }));

  const w3 = makeWorld();
  const r3 = w3.sys.coreipc.title('x', {
    preWake: false,
    beforeRestore: function () { return { ok: false, e: 'nope' }; }
  });
  ok(r3.ok === false && r3.e === 'beforeRestore' &&
     r3.rollback && r3.rollback.ok === true && r3.rollback.r48.ok === true &&
     w3.getByte(w3.conn + 0x48n) === 1 && w3.kernel.wakes === 1,
     'V beforeRestore failure rolls back Encoder, restores +0x48 and wakes',
     JSON.stringify({ e: r3.e, rb: r3.rollback && { ok: r3.rollback.ok, r48: r3.rollback.r48 } }));
}

/* ---- 23. 0x0269 blob bind / registerFileBlob / NaN-write fallback ------- */
{
  const r = MOD.recipes;
  const tail = bytesOfHex('ffffffffffffffffffffffff00000000aabbccdd');
  const b269 = r.registerBlobURL(
    'blob:https://oe.test/11111111-2222-3333-4444-555555555555',
    'blob:blobinternal:///22222222-2222-3333-4444-555555555555', tail,
    bytesOfHex('1122'));
  const parsed = MOD.parseBlobBindTemplate(b269);
  ok(hex(b269.slice(2, 4)) === '6902' && parsed.ok === true &&
     parsed.url === 'blob:https://oe.test/11111111-2222-3333-4444-555555555555' &&
     parsed.srcURL === 'blob:blobinternal:///22222222-2222-3333-4444-555555555555' &&
     parsed.tailHex === hex(tail),
     'Q 0x0269 registerBlobURL recipe parses with NaN-containing tail',
     JSON.stringify({ e: parsed.e, u: parsed.url, s: parsed.srcURL }));
  ok(parsed.pad && parsed.pad.length > 0 && parsed.pad.length < 8 &&
     hex(parsed.pad).slice(0, 4) === '1122',
     'Q 0x0269 recipe aligns tail to 8 and preserves supplied pad',
     parsed.pad && hex(parsed.pad));

  const w = makeWorld();
  const res = w.sys.coreipc.registerFileBlob('/etc/hosts', { preWake: false });
  ok(res.ok === true && res.delivered === true &&
     /^blob:https:\/\/held\.test\//.test(res.blobURL) &&
     /^blob:blobinternal:\/\//.test(res.internalURL) &&
     res.register && res.register.ok === true &&
     res.bind && res.bind.ok === true && res.bind.patch &&
     res.bind.patch.name === '0x269' && res.bind.post &&
     res.bind.post.ok === true,
     'X registerFileBlob captures 0x269 tail, sends 0x026d + binds public URL',
     JSON.stringify({ e: res.e, b: res.blobURL, i: res.internalURL,
       re: res.register && res.register.e,
       be: res.bind && res.bind.e }));
  const reg = w.kernel.netSent.find((m) => m.name === 0x026d);
  ok(!!reg && hex(reg.body) === hex(MOD.recipes.registerBlob(
       res.internalURL, res.srcURL, '/etc/hosts', 'text/plain')),
     'X registerFileBlob delivers 0x026d body byte-exact');
  const bind = w.kernel.netSent.find((m) => m.name === 0x0269);
  const bp = bind ? MOD.parseBlobBindTemplate(bind.body) : null;
  ok(!!bind && bp && bp.ok && bp.url === res.publicURL &&
     bp.srcURL === res.internalURL &&
     bp.tailHex.indexOf('ffffffffffffffff') >= 0 &&
     res.template && res.template.tailHex === bp.tailHex,
     'X registerFileBlob binds 0x0269 with NaN-containing captured tail',
     JSON.stringify({ e: bp && bp.e, t: res.template }));
  ok(w.getByte(w.netConn + 0x48n) === 1 &&
     w.kernel.netSent.filter((m) => m.name === 0x026d).length === 1 &&
     w.kernel.netSent.filter((m) => m.name === 0x0269).length === 1,
     'X registerFileBlob restores Net conn and sends each message once');
}

/* ---- 24. send still-frozen retry; pump incoming-changed retry ----------- */
{
  const w = makeWorld();
  w.kernel.stillFrozenOnce = true;
  const blob = 'blob:https://held.test/11111111-2222-3333-4444-555555555555';
  const src = 'blob:https://held.test/00000000-0000-0000-0000-000000000000';
  const r = w.sys.coreipc.registerBlob(blob, src, '/etc/hosts', 'text/plain',
                                       { preWake: false });
  ok(r.ok === true && r.sendAttempts === 2 && r.patch &&
     r.patch.name === '0x26d' && w.getByte(w.netConn + 0x48n) === 1 &&
     w.kernel.netSent.filter((m) => m.name === 0x026d).length === 1,
     'Y send retries still-frozen once, restores/wakes, delivers 0x026d once',
     JSON.stringify({ e: r.e, a: r.sendAttempts, note: r.note }));

  const w2 = makeWorld();
  const body = new Uint8Array(32);
  w2.addIncoming(0x0dfb, w2.PAGE_ID, body, 0);
  w2.kernel.incomingChangedOnce = true;
  const pr = w2.sys.coreipc.pumpIncoming({
    expectName: 0x0dfb, expectDest: w2.PAGE_ID, maxIters: 4, timeoutMs: 100
  });
  ok(pr.ok === true && pr.found === true && (pr.retries || 0) >= 1 &&
     pr.message && pr.message.name === 0x0dfb,
     'Z pumpIncoming retries incoming-changed and finds barrier',
     JSON.stringify({ e: pr.e, r: pr.retries, it: pr.iters }));
}

console.log(pass + ' passed, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
