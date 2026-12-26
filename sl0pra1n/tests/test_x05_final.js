/* test_x05_final: offline mock/unit tests for native-call/x05_final.js.

   No device, no page, no live call.  The mock models the RAM-backed chunk,
   the 24A437 slots/code qwords, the fresh Segmenter/UText, and the actual
   two-call dataflow (site N -> invoke -> setter -> dispatcher -> target)
   including the signed callee qword in x1, plus the optional retcap capture.

   Run: node tests/test_x05_final.js
*/
'use strict';
const path = require('path');
const fs = require('fs');
const MOD = require(path.join(__dirname, '..', 'native-call', 'x05_final.js'));
const { ADDR, LAYOUT, MASK, makeApi } = MOD;

let pass = 0, failn = 0;
function ok(cond, name, extra) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else {
    failn++;
    console.log('FAIL ' + name + (extra !== undefined ? ' :: ' + extra : ''));
  }
}

/* ---- mock world --------------------------------------------------------- */
const S = 0x15088000n;      /* representative Air slide (16 KiB aligned) */
const PF = 0x1fc3dd820n;
const MAGIC = 0x345ad82cn;
const HB = 0x120000000n;    /* C butterfly */
const BUF = 0x121000000n;   /* T2 butterfly */

function makeMock() {
  const RAM = new Map();
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bits = (x) => { F8[0] = x; return U8[0]; };
  const calls = [];
  const writes = [];
  const qwordToName = new Map();

  const C = new Proxy([], {
    get(t, k) {
      if (k === 'length') return 1024;
      if (typeof k === 'symbol') return t[k];
      const i = Number(k);
      if (Number.isInteger(i)) {
        const q = RAM.get(HB + 8n * BigInt(i));
        return q == null ? undefined : f64(q);
      }
      if (k === 'fill') return (v) => {
        const q = bits(v);
        for (let j = 0; j < 1024; j++) RAM.set(HB + 8n * BigInt(j), q);
        return C;
      };
      return t[k];
    },
    set(t, k, v) {
      if (typeof k === 'symbol') { t[k] = v; return true; }
      const i = Number(k);
      if (Number.isInteger(i)) { RAM.set(HB + 8n * BigInt(i), bits(v)); return true; }
      t[k] = v; return true;
    }
  });
  const T2 = new Proxy([], {
    get(t, k) {
      if (k === 'length') return 24;
      if (typeof k === 'symbol') return t[k];
      const i = Number(k);
      if (Number.isInteger(i)) {
        const q = RAM.get(BUF + 8n * BigInt(i));
        return q == null ? undefined : f64(q);
      }
      return t[k];
    },
    set(t, k, v) {
      if (typeof k === 'symbol') { t[k] = v; return true; }
      const i = Number(k);
      if (Number.isInteger(i)) { RAM.set(BUF + 8n * BigInt(i), bits(v)); return true; }
      t[k] = v; return true;
    }
  });

  const R = (a) => {
    a = BigInt(a);
    return RAM.has(a) ? RAM.get(a) : null;
  };
  const setByte = (a, b) => {
    const w = a & ~7n, sh = 8n * (a & 7n);
    const cur = RAM.get(w) || 0n;
    RAM.set(w, (cur & ~(0xffn << sh)) | ((BigInt(b & 0xff) << sh) & 0xffffffffffffffffn));
  };
  const getByte = (a) => Number((R(a & ~7n) >> (8n * (a & 7n))) & 0xffn);
  const write64 = (a, q) => {
    a = BigInt(a); q = BigInt(q);
    writes.push([a, q]);
    RAM.set(a, q);
    return true;
  };
  const NCX = {
    f: f64, bits: bits, mk: (n) => (n === 24 ? T2 : C),
    V: (a, x) => (write64(a, x) && R(a) === BigInt(x)) ? 1 : 0,
    gq: (x) => x == null ? 'n' : '0x' + BigInt(x).toString(16),
    g16: () => '0', g32: () => '0', dec: (x) => String(x),
    st2: () => '0', asc: () => '', iso: () => 'n'
  };

  let cellN = 0;
  const cells = new Map();
  const addrof = (o) => {
    if (o === C) return 0x110000000n;
    if (o === T2) return 0x111000000n;
    if (o && o.__cell != null) return o.__cell;
    if (o && typeof o === 'object') {
      const c = 0x130000000n + BigInt(cellN++) * 0x100n;
      o.__cell = c; cells.set(c, o); return c;
    }
    return 0x130000000n + BigInt(cellN++) * 0x100n;
  };

  function FakeSegmenter() {
    return {
      segment: () => ({
        [Symbol.iterator]: () => {
          const bi = 0x150000000n + BigInt(cellN++) * 0x10000n;
          const u = bi + 0x88n;
          RAM.set(u, BigInt(MAGIC));
          RAM.set(u + 0x38n, PF);
          RAM.set(u + 0x18n, 0x1000000000000n);
          RAM.set(u + 0x28n, 0x8000000100000000n);
          RAM.set(u + 0x30n, HB);
          RAM.set(u + 0x70n, 1n);
          RAM.set(u + 0x20n, 0n);
          const itCell = 0x140000000n + BigInt(cellN++) * 0x100n;
          RAM.set(itCell + 0x10n, bi);
          const it = { __cell: itCell };
          it.next = () => { siteN(u); return { done: true }; };
          return it;
        }
      })
    };
  }

  /* Seed every 24A437 gate slot + code qword, using a synthetic signed
     qword whose low 39 bits are target+S (matching the live gate rule). */
  const slotQ = {};
  const slotName = {};
  function seedSpec(key, spec) {
    const mkQ = (target) => {
      const q = 0x8000000000000000n | (target + S);
      qwordToName.set(q, key);
      return q;
    };
    const q = mkQ(spec.target);
    const slot = spec.slot;
    RAM.set(slot + S, q);
    slotQ[key] = q;
    slotName[slot.toString()] = key;
    for (const [off, want] of spec.gates)
      RAM.set(spec.target + S + off, BigInt(want));
    if (spec.extra) for (const e of spec.extra)
      RAM.set(e.addr + S, BigInt(e.q));
    if (spec.tail)
      RAM.set(spec.target + S + spec.tail.at, BigInt(spec.tail.q));
    if (spec.copies) for (const c of spec.copies) {
      const cq = mkQ(c.target);
      RAM.set(c.slot + S, cq);
      slotQ[key + ':' + c.slot.toString(16)] = cq;
      for (const [off, want] of spec.gates)
        RAM.set(c.target + S + off, BigInt(want));
    }
  }
  Object.keys(ADDR).forEach((k) => seedSpec(k, ADDR[k]));

  function callTarget(q, x0, x1, x2, x3, x4, x5) {
    const name = qwordToName.get(q) || 'unknown';
    const rec = { name, q, x0, x1, x2, x3, x4, x5 };
    calls.push(rec);
    if (name === 'memset') {
      const c = Number(x1 & 0xffn);
      for (let i = 0n; i < x2; i++) setByte(x0 + i, c);
      return x0;
    }
    if (name === 'memmove') {
      const bytes = [];
      for (let i = 0n; i < x2; i++) bytes.push(getByte(x1 + i));
      for (let i = 0n; i < x2; i++) setByte(x0 + i, bytes[Number(i)]);
      return x0;
    }
    if (name === 'mach_vm_update') {
      if (R(x4) == null) throw new Error('mvupdate x4 unreadable');
      return 0x10000003n;
    }
    if (name === 'getgid') return 501n;
    if (name === 'mmap') return 0xffffffffffffffffn;
    return 0n;
  }

  function invoke(x1P) {
    const P = x1P;
    const ctrl = R(P + 0x30n);
    const B = ctrl & ~7n;
    const bit1 = (ctrl & 2n) !== 0n, bit2 = (ctrl & 4n) !== 0n;
    const setterQ = R(B);
    const dispQ = R(B + 0x10n);
    const x0d1 = bit1 ? P + 0x18n : R(P + 0x18n);
    const x1d1 = R(P), x2d1 = R(P + 8n), x3d1 = R(P + 0x10n);
    let ret = 0n;
    /* dispatch 1: setter */
    if (setterQ === slotQ.setter) {
      const x0s = x0d1;
      const X8 = R(x0s + 8n) + 0x1024n;
      const X9 = R(x1d1 + 8n) + 0x1024n;
      ret = (R(X8 + 0x20n) === R(X9 + 0x20n) &&
             R(X8 + 0x28n) === R(X9 + 0x28n) &&
             R(X8 + 0x30n) === R(X9 + 0x30n) &&
             R(X8 + 0x38n) === R(X9 + 0x38n)) ? 1n : 0n;
      var sX1 = R(X8 + 0x28n), sX2 = R(X9 + 0x20n),
          sX3 = R(X9 + 0x28n), sX4 = R(X8 + 0x30n),
          sX5 = R(X9 + 0x30n);
    } else {
      throw new Error('expected setter at dispatch 1');
    }
    if (bit2) {
      const x0d2 = bit1 ? P + 0x18n : R(P + 0x18n);
      if (dispQ === slotQ.dispatcher) {
        const cQ = R(x0d2 + 0x20n);
        const x0t = R(x0d2 + 0x28n);
        ret = callTarget(cQ, x0t, cQ, sX2, sX3, sX4, sX5);
      } else {
        throw new Error('expected dispatcher at dispatch 2');
      }
    }
    if (!bit1) throw new Error('bit1=0 free tail in mock');
    return ret;
  }

  function siteN(u) {
    const provider = R(BUF + 0x20n);
    if (provider === slotQ.invoke) {
      const P = R(u + 0x10n);
      const w0 = invoke(P);
      if (w0 !== 0n) {
        const off = R(u + 0x28n) & 0xffffffffn;
        RAM.set(u + 0x28n, (R(u + 0x28n) & 0xffffffff00000000n) | (off + 1n));
      }
      return;
    }
    if (provider === slotQ.pivot) {
      const retcapQ = R(u);
      if (retcapQ !== slotQ.retcap) throw new Error('pivot callee != retcap');
      const P3 = R(u + 8n);
      const invQ = R(P3 + 0x10n);
      const P = R(u + 0x10n);
      if (invQ !== slotQ.invoke) throw new Error('retcap callee != invoke');
      const w0 = invoke(P);
      RAM.set(P3 + 0x20n, w0 == null ? 0n : w0);
      return;
    }
    throw new Error('unexpected site N provider');
  }

  for (let i = 0; i < 14; i++) RAM.set(PF + 8n * BigInt(i), 0x234000000n + BigInt(i));
  RAM.set(0x110000008n, HB);    /* addrof(C)+8 -> h */
  RAM.set(0x111000008n, BUF);   /* addrof(T2)+8 -> Tb */

  const win = {
    __pg: { g: 1, S, pf: PF },
    __rr: R,
    write64Any: write64,
    addrof,
    NCX,
    Intl: { Segmenter: FakeSegmenter }
  };
  const api = makeApi(win);
  return { win, API: api, RAM, calls, writes, C, T2, slotQ, qwordToName,
           f64, bits, R, HB, BUF };
}

/* ---- A. address table / gate recipe ------------------------------------ */
{
  const m = makeMock();
  const g = m.API.gates();
  ok(g.ok === true, 'A gates() passes on the seeded 24A437 table');
  ok(g.build === '24A437' && g.S === '0x15088000', 'A build/slide reported');
  ok(g.gates.invoke.slot === '0x1ebecba28' &&
     g.gates.invoke.target === '0x1abde7cd8' &&
     g.gates.invoke.qword === '0x' +
       (0x8000000000000000n | (0x1abde7cd8n + S)).toString(16),
     'A invoke gate slot/target/qword masked target+S');
  ok(g.gates.setter.slot === '0x2d2905c68' &&
     g.gates.setter.target === '0x2b7006e68' &&
     g.gates.setter.copies && g.gates.setter.copies.length === 3 &&
     g.gates.setter.copies.every((c) => c.ok),
     'A setter primary + 3 copies all gate (0x2d2905c68/5dc0/5f18)');
  ok(g.gates.setter.copies[1].slot === '0x2d2905dc0' &&
     g.gates.setter.copies[1].target === '0x2b7008300' &&
     g.gates.setter.copies[2].slot === '0x2d2905f18' &&
     g.gates.setter.copies[2].target === '0x2b7009764',
     'A setter sibling slots/targets match 24A437 byte-confirm');
  ok(g.gates.dispatcher.slot === '0x1ea8d4158' &&
     g.gates.dispatcher.target === '0x196ff905c' &&
     g.gates.dispatcher.ok === true,
     'A dispatcher gate slot 0x1ea8d4158 -> target 0x196ff905c');
  ok(g.gates.memset.ok && g.gates.memmove.ok &&
     g.gates.mach_vm_update.ok && g.gates.mmap.ok &&
     g.gates.getgid.ok && g.gates.pivot.ok && g.gates.retcap.ok,
     'A all aux built-in gates pass');
  ok(g.controlled.join(',') === 'x0,x2,x3,x4,x5' &&
     /signed callee qword/.test(g.limitation),
     'A gate report states controlled registers and x1 limitation');
}

/* ---- B. layout / register math via mock two-call composition ----------- */
{
  const m = makeMock();
  const r = m.API('memset', { x0: 'h+0x1c00', x2: 0x20 },
                  { readback: [{ addr: 'h+0x1c00', len: 0x20 }] });
  ok(r.ok === true && r.xe === '', 'B memset call succeeds', JSON.stringify(r));
  ok(m.calls.length === 1 && m.calls[0].name === 'memset',
     'B exactly one target call reached');
  const c = m.calls[0];
  ok(c.x0 === BigInt(r.layout.h) + 0x1c00n && c.x2 === 0x20n,
     'B target x0=[P+0x40], x2=[X9+0x20]');
  ok(c.x1 === m.slotQ.memset && c.x1 === BigInt(r.target.qword) &&
     (c.x1 & MASK) === 0x18c377940n + S,
     'B target x1 is the signed callee qword (not caller-controlled)');
  ok(c.x3 === 0n && c.x4 === 0n && c.x5 === 0n,
     'B target x3/x4/x5 equal supplied chunk cells');
  ok(BigInt(r.layout.B) === BigInt(r.layout.h) + 0x780n &&
     BigInt(r.layout.P) + 0x40n !== BigInt(r.layout.B),
     'B corrected layout: B=0x780 does not collide with [P+0x40]');
  ok(BigInt(r.layout.X8) >= BigInt(r.layout.h) + 0x1024n &&
     BigInt(r.layout.X9) >= BigInt(r.layout.h) + 0x1024n,
     'B X8/X9 >= h+0x1024 so X8-0x1024 stays in chunk');
  const wantHex = '40'.repeat(0x20);
  ok(r.readback && r.readback[0] && r.readback[0].hex === wantHex,
     'B memset side effect filled scratch with low8(callee qword)=0x40',
     JSON.stringify(r.readback));
  ok(r.controlled.join(',') === 'x0,x2,x3,x4,x5' &&
     r.regs.x1Controlled === false,
     'B result reports controlled regs and x1=false');
  ok(m.API('memset', { x0: 'h+0x1c00', x2: 4 },
           { capture: true, readback: [{ addr: 'h+0x1c00', len: 4 }] })
       .captured === r.layout.SCRATCH,
     'B capture mode (pivot->retcap->invoke) captures memset return = dst');
}

/* ---- C. _mach_vm_update port 0 / count 0 path -------------------------- */
{
  const m = makeMock();
  const r = m.API('mach_vm_update',
                  { x0: 0n, x2: 0n, x3: 'h+0x1b00',
                    x4: 'h+0x1a00', x5: 0n },
                  { readback: [{ addr: 'h+0x1a00', len: 8 },
                               { addr: 'h+0x1b00', len: 8 }] });
  ok(r.ok === true && r.xe === '',
     'C mach_vm_update count=0 call returns cleanly', JSON.stringify(r));
  const c = m.calls[0];
  ok(c && c.name === 'mach_vm_update' && c.x0 === 0n && c.x2 === 0n &&
     c.x3 === BigInt(r.layout.h) + 0x1b00n &&
     c.x4 === BigInt(r.layout.h) + 0x1a00n && c.x5 === 0n,
     'C target regs x0=0,x2=0,x3=RBUF,x4=CNT,x5=0');
  ok(c.x1 === m.slotQ.mach_vm_update,
     'C target x1 remains signed callee qword (count=0 avoids memcpy)');
  ok(r.readback[0].hex === '0000000000000000' &&
     r.readback[1].hex === '0000000000000000',
     'C count cell and RBUF stay zero (MACH_SEND_INVALID_DEST, no reply)');
  const rc = m.API('mach_vm_update',
                   { x0: 0n, x2: 0n, x3: 'h+0x1b00',
                     x4: 'h+0x1a00', x5: 0n }, { capture: true });
  ok(rc.ok === true && rc.captured === '0x10000003',
     'C capture mode observes MACH_SEND_INVALID_DEST 0x10000003',
     JSON.stringify(rc.captured));
}

/* ---- D. selfTest stages ------------------------------------------------ */
{
  const m = makeMock();
  const s0 = m.API.selfTest({ stage: 'gates' });
  ok(s0.ok === true && m.calls.length === 0,
     'D selfTest(gates) is read-only and passes');
  const s1 = m.API.selfTest({ stage: 'memset', len: 0x20 });
  ok(s1.ok === true && s1.fillByte === 0x40 &&
     s1.expectedHex === '40'.repeat(0x20) && m.calls.length === 1,
     'D selfTest(memset) verifies expected 0x40 fill readback');
  const s2 = m.API.selfTest({ stage: 'mach' });
  ok(s2.ok === true && s2.capture === false && m.calls.length === 2,
     'D selfTest(mach) is clean, no capture');
  const s3 = m.API.selfTest({ stage: 'mach', capture: true });
  ok(s3.ok === true && s3.returnOk === true && s3.captured === '0x10000003',
     'D selfTest(mach, capture) observes 0x10000003');
}

/* ---- E. fail-closed gates / argument validation ------------------------ */
{
  const m = makeMock();
  const r0 = m.API('memset', { x0: 'h+0x1c00', x2: 8 }, { capture: true });
  ok(r0.ok === true, 'E baseline call ok');
  const n0 = m.calls.length;

  const m1 = makeMock();
  m1.RAM.set(0x1ebecba28n + S, 0x8000000000000000n);   /* tamper invoke */
  const g1 = m1.API.gates();
  ok(g1.ok === false && g1.gates.invoke.ok === false,
     'E tampered invoke slot fails gates()');
  const r1 = m1.API('memset', { x0: 'h+0x1c00', x2: 8 });
  ok(r1.ok === false && r1.e === 'gate' && m1.calls.length === 0,
     'E tampered invoke slot refuses before any call',
     JSON.stringify(r1));

  const m2 = makeMock();
  m2.RAM.set(0x2d2905dc0n + S, 0x8000000000000000n);   /* sibling copy */
  const g2 = m2.API.gates();
  ok(g2.ok === false && g2.gates.setter.ok === false &&
     g2.gates.setter.copiesOk === false,
     'E tampered setter sibling fails the whole setter gate');
  const r2 = m2.API('memset', { x0: 'h+0x1c00', x2: 8 });
  ok(r2.ok === false && r2.e === 'gate' && m2.calls.length === 0,
     'E tampered setter copy refuses before any call');

  const m3 = makeMock();
  m3.RAM.set(0x18c377940n + S, 0x1111111111111111n);   /* target code q0 */
  const r3 = m3.API('memset', { x0: 'h+0x1c00', x2: 8 });
  ok(r3.ok === false && r3.e === 'gate' && m3.calls.length === 0 &&
     r3.target && r3.target.why && /^shape@0x0$/.test(r3.target.why),
     'E tampered target instruction q0 fails shape gate before call',
     JSON.stringify(r3.target && r3.target.why));

  const m4 = makeMock();
  const r4 = m4.API('memset', { x0: 'h+0x1c00', x2: 8, x1: 1n });
  ok(r4.ok === false && r4.e === 'x1' && m4.calls.length === 0,
     'E x1 argument is refused (signed callee qword limitation)');

  const m5 = makeMock();
  const r5 = m5.API('memset', { x0: 'h+0x1c00', x2: 0x7ff8000000000000n });
  ok(r5.ok === false && r5.e === 'arg-nan' && m5.calls.length === 0,
     'E NaN-bit argument is refused before write/call');

  const m6 = makeMock();
  const r6 = m6.API(0x12345678n, { x0: 0n });
  ok(r6.ok === false && r6.e === 'unknown-slot' && m6.calls.length === 0,
     'E unknown slot is refused without explicit target+gates');

  const m7 = makeMock();
  const qBad = 0x8000000000000000n | (0x18c377940n + S); /* right target, no slot */
  const r7 = m7.API({ qword: qBad }, { x0: 'h+0x1c00', x2: 8 });
  ok(r7.ok === true && r7.target.target === '0x18c377940' &&
     r7.target.slot === null,
     'E captured signed qword for a known target resolves via code gates',
     JSON.stringify(r7.target));

  const m8 = makeMock();
  const r8 = m8.API({ qword: 0x8000000012345000n }, { x0: 0n });
  ok(r8.ok === false && m8.calls.length === 0,
     'E arbitrary qword without code gate is refused');

  const m9 = makeMock();
  const r9 = m9.API('memset', { x0: 'h+0x3000', x2: 8 });
  ok(r9.ok === false && r9.e === 'arg' && m9.calls.length === 0,
     'E out-of-chunk h+ offset argument is refused');

  const rCtrl = m.API('memset', { x0: 'h+0x1c00', x2: 4 });
  ok(rCtrl.ok === true && m.calls.length === n0 + 1,
     'E control call count unchanged by refusals, +1 by explicit control');
}

/* ---- F. module/source hygiene ----------------------------------------- */
{
  const src = fs.readFileSync(path.join(__dirname, '..', 'native-call',
                                        'x05_final.js'), 'utf8');
  ok(src.indexOf('2d2905c68') >= 0 && src.indexOf('1ea8d4158') >= 0 &&
     src.indexOf('196ff905c') >= 0 && src.indexOf('2b7006e68') >= 0,
     'F source carries the 24A437 setter/dispatcher addresses');
  ok(src.indexOf('0x2d2905dc0') >= 0 && src.indexOf('0x2d2905f18') >= 0 &&
     src.indexOf('0x2b7008300') >= 0 && src.indexOf('0x2b7009764') >= 0,
     'F source carries the two setter sibling slots/targets');
  const mf = makeMock();
  ok(typeof mf.API.attach === 'function' && mf.API.attach({}) === true &&
     typeof mf.API.callX05 === 'function' &&
     typeof mf.API.selfTest === 'function',
     'F attach() binds callX05; __ncX05 callable API is present');
}

console.log(pass + ' passed, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
