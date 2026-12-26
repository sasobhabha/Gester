/* nc113 offline test: the Fix A' final image, from the corrected 16-byte
   burst-run write model (development-only residue analysis; not shipped).

   Model (all CONFIRMED there; byte<3 tail = the harness 083c0 row, the
   variant the gckill p10 bookings in nc105a/107a/112a measured):
     - one plant = ONE 16-byte write at T..T+15 (record + ZERO8 completes a
       pending burst command whose ringbuffer destination was overwritten
       with T): run[0] = chosen byte, run[1..15] = decoder tail;
     - run shape, byte v>=3:  v 02 00 02 00 01 v*7 00 02 00
     - run shape, byte 0 (harness):  00 00 02 00 00 01 41*8 00 02
       (device positions 7-8 vary 41/41 <-> 01/00 -- chosen bytes and the
       checked bytes below do not depend on the variant);
     - awaited plants execute ascending T; a stream's own first byte wins at
       its T and its tail is overwritten by the next stream (last-write-wins);
     - per-stream decode independence: adding streams cannot change any
       existing plant's bytes.

   Asserted here, for the full n=62 PW plan with a fake
   D, both TYP variants (0x3000 and the ?pi=1 0x7000):

     Fix A' (12 zero plants at P+0x10..P+0x1B):
       [P+0x08..P+0x1B]  === 00                    (the whole hole)
       [P+0x1C..P+0x1F]  === RC 0x1000 (00 10 00 00)
       [P+0x20..P+0x21]  === TYP (00 30 / 00 70)
       [P+0x60..P+0x67]  === F          (m_data)
       F-group bytes     (RC, m_length 0x18, m_data8 = RD, 8-bit flag 4)
       [D+0x48..D+0x4F]  === P          (the non-awaited last-8 group)
       qword[P+0x10]     === 0x0                    -> p10:"0x0"  (bit48 CLEAR)
       qword[P+0x18]     === 0x0000100000000000     -> p18 (bit48 CLEAR)
       [P+0x22..P+0x30]  === the ORIGINAL plan's bytes (run of the P+0x21 plant)
       EVERY byte >= P+0x1C (P window, F group, D+0x48 group) bit-identical
       to the original nc90a..nc112a plan.

     Negative controls:
       nc97a Fix A (8 plants at P+0x10..P+0x17): [P+0x10] === 0x0 BUT
         [P+0x18..P+0x1B] === its own last run's bytes 00 02 00 00
         (the 4-byte residue Fix A moved but did not remove);
       original plan: qword[P+0x10] === 0x4141410100000200 (harness variant,
         bit48 SET -- the booked nc105a/107a/112a gckill p10 value) and
         [P+0x18..P+0x1B] === 41 41 41 41.

   Page contracts: the page plants the 12
   zeros (n=62, 20 leading zero bytes in the /pw beacon), NP=PW.length-8
   still selects the D+0x48 group as the non-awaited last 8, the /vs beacon
   books p10/p18 through read64Any, and the gckill p10 booking is kept.

   Run: node tests/test_nc113_residue.js
*/
'use strict';

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

/* ---------- run model ---------- */

function run16(byte) {
  if (byte < 3) {
    /* harness 083c0 row: run[0] = chosen byte, then the fixed tail.  The
       device tail positions 7-8 vary (41/41 harness vs 01/00 nc90a) -- the
       assertions below only touch chosen bytes and the P+0x21-plant run,
       which the variant does not reach; the differential checks use one
       variant on both sides, so the uncertainty cancels. */
    return [byte, 0, 2, 0, 0, 1, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0, 2];
  }
  return [byte, 2, 0, 2, 0, 1, byte, byte, byte, byte, byte, byte, byte, 0, 2, 0];
}

function byteOf(v, k) { return Number((v >> BigInt(8 * k)) & 0xffn); }

/* ---------- plan builders (page lines 1604-1613, three eras) ---------- */

/* nc90a..nc112a plan (n=50): no P+0x10 plants. */
function planOriginal(A, D, TYP) {
  const P = A + 0x90n, F = A + 0x100n, RC = 0x1000;
  const PW = [];
  for (let k = 0; k < 8; k++) PW.push({ T: () => P + 0x08n + BigInt(k), byte: 0x00 });      // inline Weak = 0
  for (let k = 0; k < 4; k++) PW.push({ T: () => P + 0x1cn + BigInt(k), byte: byteOf(BigInt(RC), k) }); // refcount
  for (let k = 0; k < 2; k++) PW.push({ T: () => P + 0x20n + BigInt(k), byte: byteOf(BigInt(TYP), k) });// typeBitFields
  for (let k = 0; k < 8; k++) PW.push({ T: () => P + 0x60n + BigInt(k), byte: byteOf(F, k) }); // m_data -> F
  for (let k = 0; k < 4; k++) PW.push({ T: () => F + 0x00n + BigInt(k), byte: byteOf(BigInt(RC), k) });
  for (let k = 0; k < 4; k++) PW.push({ T: () => F + 0x04n + BigInt(k), byte: (k === 0 ? 0x18 : 0) }); // m_length = 24
  for (let k = 0; k < 8; k++) PW.push({ T: () => F + 0x08n + BigInt(k), byte: byteOf(D, k) }); // m_data8 = RD
  for (let k = 0; k < 4; k++) PW.push({ T: () => F + 0x10n + BigInt(k), byte: (k === 0 ? 4 : 0) }); // 8-bit buffer flag
  for (let k = 0; k < 8; k++) PW.push({ T: () => D + 0x48n + BigInt(k), byte: byteOf(P, k) }); // D->m_next = P
  return PW;
}

/* nc97a Fix A (n=58): 8 zero plants at P+0x10..P+0x17. */
function plan97(A, D, TYP) {
  const PW = planOriginal(A, D, TYP);
  const P = A + 0x90n;
  PW.splice(8, 0, ...Array.from({ length: 8 }, (_, k) =>
    ({ T: () => P + 0x10n + BigInt(k), byte: 0x00 })));
  return PW;
}

/* nc113 Fix A' (n=62): 12 zero plants at P+0x10..P+0x1B (the whole hole). */
function plan113(A, D, TYP) {
  const PW = planOriginal(A, D, TYP);
  const P = A + 0x90n;
  PW.splice(8, 0, ...Array.from({ length: 12 }, (_, k) =>
    ({ T: () => P + 0x10n + BigInt(k), byte: 0x00 })));
  return PW;
}

/* ---------- simulator: ascending T, awaited plants then the batch ---------- */

function simulate(PW, D) {
  const mem = new Map();                       // sparse byte image
  const put = (a, b) => mem.set(a, b);
  const fire = (p) => {
    const T = p.T(D);
    const run = run16(p.byte);
    for (let j = 0; j < 16; j++) put(T + BigInt(j), run[j]);
  };
  const NP = PW.length - 8;                    // page line 1834
  for (let i = 0; i < NP; i++) fire(PW[i]);    // awaited, ascending T
  for (let i = NP; i < PW.length; i++) fire(PW[i]); // the batch: last 8, one turn
  return mem;
}

const qword = (mem, a) => {
  let v = 0n;
  for (let k = 7; k >= 0; k--) v = (v << 8n) | BigInt(mem.has(a + BigInt(k)) ? mem.get(a + BigInt(k)) : -1);
  return v;                                     // -1 byte => negative: never asserted true
};
const byteAt = (mem, a) => mem.has(a) ? mem.get(a) : -1;

/* ---------- geometry (synthetic; nc93a-real D, in-window A) ---------- */

const A = 0x113000b40n, D = 0x113d644f0n;
const P = A + 0x90n, F = A + 0x100n;

for (const TYP of [0x3000, 0x7000]) {
  const tag = 'typ' + TYP.toString(16);
  const img113 = simulate(plan113(A, D, TYP), D);
  const imgOrig = simulate(planOriginal(A, D, TYP), D);
  const img97 = simulate(plan97(A, D, TYP), D);
  const RC = 0x1000;

  /* --- Fix A' absolute image --- */
  let hole = true;
  for (let k = 0x08; k <= 0x1b; k++) if (byteAt(img113, P + BigInt(k)) !== 0x00) hole = false;
  ok(hole, tag + ': [P+0x08..P+0x1B] all zero (the whole 20-byte inline+hole stretch)');

  ok([0, 1, 2, 3].every(k => byteAt(img113, P + 0x1cn + BigInt(k)) === byteOf(BigInt(RC), k)),
    tag + ': [P+0x1C..P+0x1F] === refcount bytes 00 10 00 00');
  ok([0, 1].every(k => byteAt(img113, P + 0x20n + BigInt(k)) === byteOf(BigInt(TYP), k)),
    tag + ': [P+0x20..P+0x21] === TYP bytes');
  ok(qword(img113, P + 0x60n) === F, tag + ': [P+0x60..P+0x67] === F (m_data)');
  ok([0, 1, 2, 3].every(k => byteAt(img113, F + 0x00n + BigInt(k)) === byteOf(BigInt(RC), k)),
    tag + ': [F+0x00..F+0x03] === refcount bytes');
  ok(byteAt(img113, F + 0x04n) === 0x18 &&
     byteAt(img113, F + 0x05n) === 0 && byteAt(img113, F + 0x06n) === 0 && byteAt(img113, F + 0x07n) === 0,
    tag + ': [F+0x04..F+0x07] === m_length 24');
  ok(qword(img113, F + 0x08n) === D, tag + ': [F+0x08..F+0x0F] === RD (m_data8)');
  ok(byteAt(img113, F + 0x10n) === 0x04 &&
     byteAt(img113, F + 0x11n) === 0 && byteAt(img113, F + 0x12n) === 0 && byteAt(img113, F + 0x13n) === 0,
    tag + ': [F+0x10..F+0x13] === 8-bit buffer flag');
  ok(qword(img113, D + 0x48n) === P, tag + ': [D+0x48..D+0x4F] === P (D->m_next)');

  ok(qword(img113, P + 0x10n) === 0x0n, tag + ': qword[P+0x10] === 0x0 (p10; EventTargetData NULL)');
  ok((qword(img113, P + 0x10n) >> 48n) % 2n === 0n, tag + ': qword[P+0x10] bit48 CLEAR (GC visit early-returns)');
  ok(qword(img113, P + 0x18n) === 0x0000100000000000n, tag + ': qword[P+0x18] === 0x0000100000000000 (p18; bit48 CLEAR)');

  /* --- Fix A' vs the original plan: only the hole may differ --- */
  let tailIdentical = true, firstDiff = null;
  for (let off = 0x1c; off < 0x200; off++) {
    if (byteAt(img113, P + BigInt(off)) !== byteAt(imgOrig, P + BigInt(off))) {
      tailIdentical = false; if (firstDiff === null) firstDiff = 'P+0x' + off.toString(16);
    }
  }
  for (let off = 0; off < 0x40; off++) {        // the whole F group
    if (byteAt(img113, F + BigInt(off)) !== byteAt(imgOrig, F + BigInt(off))) {
      tailIdentical = false; if (firstDiff === null) firstDiff = 'F+0x' + off.toString(16);
    }
  }
  for (let off = 0x48; off < 0x58; off++) {     // the D->m_next group (+ its run tails)
    if (byteAt(img113, D + BigInt(off)) !== byteAt(imgOrig, D + BigInt(off))) {
      tailIdentical = false; if (firstDiff === null) firstDiff = 'D+0x' + off.toString(16);
    }
  }
  ok(tailIdentical, tag + ': every byte >=P+0x1C (P/F/D windows) bit-identical to the original plan' +
    (firstDiff ? ' [first diff ' + firstDiff + ']' : ''));

  let run2121 = true;
  for (let off = 0x22; off <= 0x30; off++) {
    if (byteAt(img113, P + BigInt(off)) !== byteAt(imgOrig, P + BigInt(off))) run2121 = false;
  }
  ok(run2121, tag + ': [P+0x22..P+0x30] === the original plan\'s image (run of the P+0x21 plant)');

  /* --- negative controls --- */
  ok(qword(img97, P + 0x10n) === 0x0n, tag + ': NEGATIVE nc97a: qword[P+0x10] === 0x0 (Fix A zeroed the qword)');
  const r97 = [0, 1, 2, 3].map(k => byteAt(img97, P + 0x18n + BigInt(k)));
  ok(r97[0] === 0x00 && r97[1] === 0x02 && r97[2] === 0x00 && r97[3] === 0x00,
    tag + ': NEGATIVE nc97a: [P+0x18..P+0x1B] residue 00 02 00 00 (the 4 bytes Fix A left behind)');
  ok(qword(imgOrig, P + 0x10n) === 0x4141410100000200n,
    tag + ': NEGATIVE original: qword[P+0x10] === 0x4141410100000200 (booked nc105a/107a/112a; bit48 SET)');
  ok((qword(imgOrig, P + 0x10n) >> 48n) % 2n === 1n, tag + ': NEGATIVE original: bit48 SET (GC gun armed)');
  const rOrig = [0, 1, 2, 3].map(k => byteAt(imgOrig, P + 0x18n + BigInt(k)));
  ok(rOrig[0] === 0x41 && rOrig[1] === 0x41 && rOrig[2] === 0x41 && rOrig[3] === 0x41,
    tag + ': NEGATIVE original: [P+0x18..P+0x1B] = P+0x0F-run[9..12] (41-family residue)');
}

/* ---------- plan shape: n=62, 20 leading zeros, D+0x48 group last 8 ---------- */

{
  const PW = plan113(A, D, 0x3000);
  ok(PW.length === 62, 'plan: n === 62 (50 + 12 hole plants)');
  ok(PW.slice(0, 20).every(p => p.byte === 0x00), 'plan: /pw bytes prefix = 20 zeros (8 inline + 12 nc113)');
  const NP = PW.length - 8;
  ok(PW[NP].T(D) === D + 0x48n && PW[NP + 7].T(D) === D + 0x4fn,
    'plan: NP=PW.length-8 still selects the D+0x48 group as the non-awaited last 8');
  const Ts = PW.map(p => p.T(D));
  ok(Ts.every((t, i) => i === 0 || t > Ts[i - 1]), 'plan: strictly ascending T order');
}

/* ---------- page contracts ---------- */

{
  const fs = require('fs');
  const path = require('path');
  const page = fs.readFileSync(path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html'), 'utf8');
  ok(/for\(let k=0;k<12;k\+\+\) PW\.push\(\{T:\(\)=>P\+0x10n\+BigInt\(k\), byte:0x00\}\);/.test(page),
    'page: the nc113 12-plant loop is present (P+0x10..P+0x1B, byte 0x00)');
  ok(!/REVERTED/.test(page), 'page: the nc98 revert comment is gone');
  ok(/const NP=WIDE \? \(PW\.length-2\) : \(PW\.length-8\);/.test(page),
    'page: NP selects the last 8 on the legacy path (wide uses last 2)');
  /* nc115 (SUBQ-ADVICE2 P0): the __goWrite plant-count gate must equal the
     plan length -- nc113's +12 streams left it at !==50, so every roll
     returned silently after /D//final (no plants/trig/vs/gckill/rows), the
     same way the stale gate swallowed nc97a's Fix A (gate !==50, /pw n=58). */
  {
    const mg = page.match(/if\(PW\.length!==\(WIDE\?PWN:(\d+)\)\)\{ QB\(1\); GCFLUSH\(\); return; \}/);
    ok(mg && Number(mg[1]) === plan113(A, D, 0x3000).length,
      'page: the legacy PW.length gate matches the plan (' +
      (mg ? mg[1] : 'no gate') + ' vs 62; wide uses PWN)');
  }
  ok(/PW\[54\.\.61\]\) are the D\+0x48/.test(page),
    'page: the batch comment names the last-8 group PW[54..61]');
  ok(/beacon\(RUNID\+'\/pw', JSON\.stringify\(\{n:PW\.length/.test(page),
    'page: /pw beacon books n:PW.length (62 on device)');
  ok(/p10:\(function\(\)\{ try\{ var v=read64Any\(window\.__SH\.P\+0x10n\)/.test(page) &&
     /p18:\(function\(\)\{ try\{ var v=read64Any\(window\.__SH\.P\+0x18n\)/.test(page),
    'page: /vs beacon books p10 and p18 through read64Any');
  ok(/PLTAG\+'\/vs', JSON\.stringify\(\{w:'postinst'/.test(page), 'page: /vs stays on the postinst path');
  ok(/gk\.p10=gkh\(read64Any\(window\.__SH\.P\+0x10n\)\)/.test(page),
    'page: the gckill p10 booking is kept (0 pops, proven nc105a/107a/112a)');
  ok(!/rd\('p10'/.test(page) && !/rd\("p10"/.test(page),
    'page: NO a-phase 9-pop pool rd of P+0x10 (residue task 3: skip)');
}

console.log('\n' + pass + ' passed, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
