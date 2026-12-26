/* nc96 offline test: the LIM fix -- anchor-aware far tier in off().

   nc93's P1 LIM gate (LIM=(D+0x10000-XA)>>3) made the whole far-heap
   cluster unreachable from page code.  On the far-cluster geometry that
   has held since nc91a (cells 70-91 MiB above XA on Air, ~66 MiB on
   Guava) that broke install deterministically at prims stage 2:

     rr(Vcell+8) -> fast path wr(a) -> winRead = page read64 -> off(-1)
                 -> retarget loop tgt(base) -> writeField(base)
                 -> (no P2 pre-install) winWriteRaw(Vcell+8, base)
                 -> winWrite = page write64 -> off(-1) -> false
                 -> wslot = null != XA -> fail("window.v")

   3/3 Air (nc93a/nc94a/nc95a) + 2/2 Guava (gqnc93a).  Beaconed geometry:

     nc93a  XA=0x113267bd0 D=0x113d644f0 arrCell=0x118958b90 lim=1448228
            cellEl=0x1188c0d00 Barr=0x11880a288 evCell=0x1134c4b88
     nc94a  XA=0x10f24bbd0 D=0x10fd7c4f0 arrCell=0x11393c5a0 lim=1474852
            cellEl=0x113844d00 Barr=0x11378e148 evCell=0x10f484b88
     nc95a  XA=0x10f247bd0 D=0x10fd984f0 arrCell=0x1138c1580 lim=1491236
            cellEl=0x113844d00 Barr=0x1137921c8 evCell=0x10f48cb88
     gqnc93a XA=0x1127bb3b0 arrCell=0x1169bab40 lim=428638
            (arrCell+8 at slot ~8,652,531; D derived from the lim beacon)

   The fix admits +-0x4000 around each far anchor (arrCell/cellEl/Barr/
   Bprop -- ABSOLUTE addresses, BASE-independent) above LIM, and keeps
   LIM for the D neighborhood.  Everything outside stays refused: the
   nc91a/nc92a fault addresses (0x117cc89c8 / 0x118dbc8c8, JIT
   reservation), the nc92a forged butterfly 0x11480a250, the Guava
   forged-walk zone (slots 16.9M-21.1M = 130-165 MiB above XA) and the
   window top.  The legitimate targets this admits and exercises below:

     - stage-2 window check: off(Vcell+8) valid -> rr(Vcell+8)===XA
     - tgt()/writeField() pre-P2 retargets (ALL prims stages): the field
       write lands at Vcell+8 through page write64
     - stage-4 P2 plant: ww(Wcell+8) -- Wcell = P2's JSCell, allocated
       immediately BEFORE ARR (page setup: "its JSCell sits below
       arrCell") -> inside the arrCell interval
     - E5 known checks (Barr/Barr+-8/arrCell/D+8/cellEl+8), F5
       (cellEl+0x10), hop test (write64(arrCell+8)), E7 carrier slots
       (Bprop-0x20-8k), scan spans (cellMax+0x1a00, Barr-0x400+0x2800),
       fakeobj retarget+restore (p.cell+8), install pre-reads
       (HC/H2C/HB/H2B), post-install r42w check (read64(arrCell+8)).

   cellEl on gqnc93a and Bprop everywhere were never beaconed; the test
   uses in-cluster synthetic values for them (clearly marked) -- the
   contract under test is off()'s interval logic, not the heap layout.

   Run: node tests/test_nc96_limfix.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

const PAGE = process.argv[2] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');
const pageSrc = fs.readFileSync(PAGE, 'utf8');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}
const idx = (s) => { const i = pageSrc.indexOf(s); return i < 0 ? null : i; };
const f64 = (b) => { const F = new Float64Array(1), U = new BigUint64Array(F.buffer); U[0] = b; return F[0]; };
const bitsOf = (v) => { const F = new Float64Array(1), U = new BigUint64Array(F.buffer); F[0] = v; return U[0]; };

/* ---- 1. structure: LIM retained, far tier added, h5/h7 unchanged ---- */
const limDef = idx('const LIM=Number((D+0x10000n-XA)>>3n);');
ok(limDef !== null, '1 LIM is still defined from D+0x10000n-XA');
const fariDef = idx('const FARI=[[arrCell-0x40000n,arrCell+0x40000n],');
ok(fariDef !== null && fariDef > limDef, '1 the FARI far-anchor intervals (0x40000 pads) follow LIM inside E5');
for (const anch of ['[cellEl-0x40000n,cellEl+0x40000n]', '[Barr-0x40000n,Barr+0x40000n]', '[Bprop-0x40000n,Bprop+0x40000n]']) {
  ok(fariDef !== null && pageSrc.slice(fariDef, fariDef + 300).indexOf(anch) >= 0,
     '1 FARI covers ' + anch);
}
const offSrc = pageSrc.match(/const off=a=>\{ const d=a-BASE;[\s\S]*?return -1; \};/);
ok(offSrc !== null, '1 the real off() source was extracted');
ok(offSrc !== null && offSrc[0].indexOf('if(i<=LIM) return i;') >= 0,
   '1 off() keeps the LIM fast tier');
ok(offSrc !== null && offSrc[0].indexOf('FARI') >= 0,
   '1 off() consults FARI above LIM');
const h5 = idx("beacon(RUNID+'/h5'");
ok(h5 > limDef && pageSrc.slice(h5, h5 + 220).indexOf('lim:LIM') >= 0,
   '1 /h5 still books lim:LIM (unchanged shape)');

/* ---- 1b. nc96b: the P1 comment is CLOSED (nc96a roll killed the renderer
   with `ReferenceError: Can't find variable: LIM` -- the edit dropped the
   comment terminator, so the comment ran to the nc93/P5 comment's
   terminator and swallowed const LIM, both E5 plants, /e5bad, QB(25),
   /h5 and BND/BASE; the plants never ran -> len=4 -> /e5bad, then off()
   hit the LIM ReferenceError at the first known-check read -> /e5x).
   The contract: the comment's terminator sits BEFORE const LIM, and
   everything the nc96a comment swallowed is back inside the executed
   E5 try. */
const p1Start = idx('/* nc93/P1 (GLM-PREINSTALL');
const p1End = pageSrc.indexOf('*/', p1Start);
ok(p1End !== null && pageSrc.slice(p1End, p1End + 2) === '*/' &&
   pageSrc.slice(p1Start, p1End).indexOf('const LIM') < 0,
   '1b the P1 comment closes before const LIM (nc96a bug fixed)');
ok(p1End !== null && pageSrc.slice(p1Start, p1End).indexOf('plant8(XA') < 0,
   '1b the P1 comment no longer swallows the E5 plants');
ok(idx("off()). */") !== null, '1b the P1 comment terminator is present');

/* ---- 1c. nc97/nc98: the EventTargetData residue story.  nc97 planted
   the fake node's P+0x10..P+0x17 NULL (GLM-TAILGC Fix A) but nc97a's
   renderer died PRE-CHAIN (before cont/trig, ~30 s after /D) in
   Style::Scope::invalidateMatchedDeclarationsCache <-
   HashTable::deallocateTable at 0x3ff921fb54442d14 (pi/2-family forged
   pointer, pid 1409): the +8 plants add 192 B of burst-run decoder
   output and move the residue wrap point.  nc98 REVERTED the plants
   (the stretch is byte-identical to nc90a..nc96a again) and kept the
   diagnostic: the /gckill beacon books p10=[P+0x10] through read64Any
   (0 pool pops) -- expected 0x0001410100000200 (bit48 set) per static
   D, measured on-device in the same roll that re-tests the LIM fix. */
const pw08 = idx('for(let k=0;k<8;k++) PW.push({T:()=>P+0x08n+BigInt(k), byte:0x00});');
const pw1c = idx('for(let k=0;k<4;k++) PW.push({T:()=>P+0x1cn+BigInt(k), byte:byteOf(BigInt(RC),k)});');
ok(idx('for(let k=0;k<8;k++) PW.push({T:()=>P+0x10n+BigInt(k), byte:0x00});') === null,
   '1c the nc97 P+0x10 zero plants are REVERTED (nc98)');
ok(pw08 !== null && pw1c !== null && pw08 < pw1c,
   '1c the P+0x08 -> P+0x1c stretch is as nc90a..nc96a ran it');
ok(idx('gk.p10=gkh(read64Any(window.__SH.P+0x10n))') !== null,
   '1c the /gckill beacon books p10 (read64Any, 0 pool pops)');

/* ---- 1d. nc100b: the hop block is GONE.  nc100a (H1 in place) proved with
   the /h5 anchors that the hop is a ONE-WAY DOOR in every geometry: it
   retargets ARR's butterfly to alt=Barr+8 whose IndexingHeader [Barr] is the
   double 1.1 (publicLength 0x9999999A), so the nc90 gate fail-closes every
   subsequent fast put INCLUDING the restore (/hopstuck bf="barr8" fired,
   /h7 len=2576980378 = 0x9999999A); the window sat stranded (coherently --
   BASE=alt, no SIGSEGV) and install's stage-2 rr(Vcell+8) read alt != XA ->
   failed:window.v.  Nothing downstream consumes the move (install needs
   bf=XA), so the block is removed: the window stays coherent on XA for the
   whole E5/E7/install stretch (the nc93-95 flow + the FARI far reads). */
const hopGone = idx('let hopOk=null;') === null;
ok(hopGone, '1d the hop block is removed');
ok(idx("write64(arrCell+0x08n,alt)") === null, '1d no hop write to Barr+8 remains');
ok(idx("beacon(RUNID+'/hopstuck'") === null, '1d no /hopstuck (unreachable)');
ok(idx("hop:'removed'") !== null, '1d /h7 books hop:removed');
ok(idx("lok,hop:'removed',") !== null, '1d /e5 books the removal marker');

/* ---- 1e. nc101: prims rr() fast path extended to EVERY in-window target.
   nc101a (the first roll with H0 anchors) moved the cluster to 1.69 GiB
   above XA (arrCell 0x17a8afa80) -- the nc66 512 MiB fast-path bound sent
   rr(Vcell+8) to the retarget loop, whose tgt() verification is incoherent
   for a != XA and whose failure path strands V (nc90-gate-refused
   writeField(prev)) -- window dead, window.v fail (pl/arr e=[arrCell+8,
   0x4141..., ...]).  wr() is safe for every in-window index while the XA-8
   header is fresh (vectorLength 0x20000000 = the whole 4 GiB window). */
const prims = fs.readFileSync(path.join(__dirname, '..', 'prims-portable-15.js'), 'utf8');
ok(prims.indexOf('if (a - XA < 0x20000000n) {') === -1,
   '1e the 512 MiB fast-path bound is gone from rr()');
ok(prims.indexOf('try { wi = wr(a); } catch (e) { wi = null; }') !== null,
   '1e rr() tries the window read (wr) for every in-window target');
const rrIdx = prims.indexOf('function rr(a)');
ok(rrIdx > 0 && prims.slice(rrIdx, rrIdx + 400).indexOf('if (inside(a)) {') > 0,
   '1e the fast path stays inside the inside(a) gate');
ok(prims.indexOf('if (!P2OK()) return v;') > rrIdx,
   '1e the retarget loop is gated on P2OK (fail-closed pre-P2, nc102b)');
ok(prims.indexOf('S.tag + "/wcell"') > 0,
   '1e a w.cell failure books the carrier geometry (/wcell, 0 pops)');

/* ---- 2. the harness: real off() + the page read64/write64 over a mock
   window, then the prims stage-2/tgt sequences against beaconed geometry ---- */
/* (f64/bitsOf are declared at the top of the file) */

/* geometries: beaconed values; synthetic ones marked SYN in the name */
const GEOMS = [
  { tag: 'nc93a',  XA: 0x113267bd0n, D: 0x113d644f0n, arrCell: 0x118958b90n, cellEl: 0x1188c0d00n,
    Barr: 0x11880a288n, evCell: 0x1134c4b88n, lim: 1448228 },
  { tag: 'nc94a',  XA: 0x10f24bbd0n, D: 0x10fd7c4f0n, arrCell: 0x11393c5a0n, cellEl: 0x113844d00n,
    Barr: 0x11378e148n, evCell: 0x10f484b88n, lim: 1474852 },
  { tag: 'nc95a',  XA: 0x10f247bd0n, D: 0x10fd984f0n, arrCell: 0x1138c1580n, cellEl: 0x113844d00n,
    Barr: 0x1137921c8n, evCell: 0x10f48cb88n, lim: 1491236 },
  { tag: 'gqnc93a', XA: 0x1127bb3b0n, D: 0x1127bb3b0n + (428638n << 3n) - 0x10000n,
    arrCell: 0x1169bab40n, cellEl: 0x1169b8b40n /* SYN arrCell-0x2000 */,
    Barr: 0x1169b7b40n /* SYN arrCell-0x3000 */, evCell: null, lim: 428638 },
  { tag: 'nc101a', XA: 0x111253bd0n, D: 0x111dbc4f0n, arrCell: 0x17a8afa80n, cellEl: 0x17a840d00n,
    Barr: 0x17a78a048n, evCell: 0x1114a8b88n, lim: 1503524 },
];

function mkPage(geo) {
  const BND = 0x20000000n * 8n;
  const LIM = Number((geo.D + 0x10000n - geo.XA) >> 3n);
  ok(LIM === geo.lim, '2 ' + geo.tag + ': derived LIM matches the /h5 beacon (' + LIM + ')');
  const Bprop = geo.cellEl - 0x2000n;              /* SYN: never beaconed */
  const FARI = [
    [geo.arrCell - 0x40000n, geo.arrCell + 0x40000n],
    [geo.cellEl - 0x40000n, geo.cellEl + 0x40000n],
    [geo.Barr - 0x40000n, geo.Barr + 0x40000n],
    [Bprop - 0x40000n, Bprop + 0x40000n],
  ];
  const off = new Function('BASE', 'BND', 'LIM', 'FARI',
    'return (' + offSrc[0].slice('const off='.length).replace(/;\s*$/, '') + ');')(geo.XA, BND, LIM, FARI);
  /* the mock window: ARR stands on the forged XA header, butterfly = XA */
  const win = new Map();
  const ARR = { length: 0x20000000 };              /* fresh wide header */
  const RGET = (a, k) => (k === 'length' ? ARR.length
    : (typeof win.has === 'function' && win.has(k)) ? win.get(k) : undefined);
  const RSET = (a, k, v) => { win.set(k, v); return v; };
  const slot = (i) => String(i);
  /* the page's read64/write64 bodies (E5), with off() extracted above */
  const read64 = (a) => { const i = off(a); if (i < 0) return null;
    const v = RGET(ARR, slot(i)); return (typeof v === 'number') ? bitsOf(v) : null; };
  let w64drops = 0;
  const write64 = (a, q) => { const i = off(a); if (i < 0) return false;
    if (RGET(ARR, 'length') !== 0x20000000) { w64drops++; return false; }
    RSET(ARR, slot(i), f64(q)); return true; };
  /* the device state at E5 exit: the E5 plant put XA in the V-cell field
     (plant8(arrCell+8, XA)) and the window header is fresh wide */
  win.set(String(off(geo.arrCell + 0x08n)), f64(geo.XA));
  return { off, read64, write64, Bprop, LIM, win, geo, w64drops };
}

for (const geo of GEOMS) {
  const P = mkPage(geo);
  const t = geo.tag;
  /* LIM tier: the D neighborhood + evCell stay valid */
  ok(P.off(geo.D + 0x08n) > 0 && P.off(geo.D + 0x08n) <= geo.lim, t + ': off(D+8) valid (known check)');
  if (geo.evCell !== null) ok(P.off(geo.evCell) > 0, t + ': off(evCell) valid (near tier)');

  /* FAR tier: every install-critical target is now admitted */
  ok(P.off(geo.arrCell) > 0, t + ': off(arrCell) valid (known check q0)');
  ok(P.off(geo.arrCell + 0x08n) > 0, t + ': off(Vcell+8) VALID -- the stage-2 window check target');
  ok(P.off(geo.arrCell + 0x08n) > geo.lim, t + ': off(Vcell+8) is served by the far tier (above LIM)');
  ok(P.off(geo.cellEl + 0x08n) > 0, t + ': off(cellEl+8) valid (known check Bprop)');
  ok(P.off(geo.cellEl + 0x10n) > 0, t + ': off(F5) valid (read-only stability proof)');
  ok(P.off(geo.Barr) > 0 && P.off(geo.Barr - 0x08n) > 0 && P.off(geo.Barr + 0x08n) > 0,
     t + ': off(Barr/Barr+-8) valid (known checks + HB pre-reads)');
  ok(P.off(P.Bprop - 0x20n) > 0 && P.off(P.Bprop - 0x20n - 88n) > 0,
     t + ': carrier slots (Bprop-0x20-8k) valid');
  ok(P.off(geo.arrCell + 0x1a00n) > 0, t + ': scan span top (cellMax+0x1a00) valid');
  ok(P.off(geo.Barr - 0x400n) > 0 && P.off(geo.Barr + 0x2400n) > 0,
     t + ': scanRange(Barr-0x400,+0x2800) span valid');
  ok(P.off(geo.arrCell - 0x4000n) > 0, t + ': the P2/carrier cluster below arrCell valid (Wcell)');

  /* still refused: the crash geometry and far garbage */
  ok(P.off(0x117cc89c8n) === -1, t + ': nc91a fault address 0x117cc89c8 refused');
  ok(P.off(0x118dbc8c8n) === -1, t + ': nc92a fault address 0x118dbc8c8 refused');
  ok(P.off(0x11480a250n) === -1, t + ': nc92a forged butterfly 0x11480a250 refused');
  ok(P.off(geo.XA + BigInt(16850000) * 8n) === -1, t + ': Guava walk zone slot 16.85M refused');
  ok(P.off(geo.XA + BigInt(21070000) * 8n) === -1, t + ': Guava walk zone slot 21.07M refused');
  ok(P.off(geo.arrCell + 0x40008n) === -1, t + ': beyond the arrCell margin (0x40000 pad) refused');
  ok(P.off(geo.XA + 0x8000000n + 8n) === -1, t + ': 128MiB+ garbage refused');
  ok(P.off(geo.XA + 0x100000000n - 8n) === -1, t + ': the window top refused');
  ok(P.off(geo.arrCell + 4n) === -1, t + ': misaligned refused');
  ok(P.off(geo.XA - 8n) === -1, t + ': below BASE refused');

  /* the prims stage-2 sequence, end to end:
     rr(Vcell+8) fast path wr(a) -> winRead -> page read64 must return XA
     (the fresh header still holds the field), and the pre-P2 retarget
     primitive tgt() must be able to WRITE the field through page
     write64 -> winWriteRaw(Vcell+8) and read it back. */
  const wslotFast = P.read64(geo.arrCell + 0x08n);
  ok(wslotFast === geo.XA, t + ': stage-2 fast path rr(Vcell+8) reads XA (window.v passes)');
  ok(P.write64(geo.arrCell + 0x08n, 0x1127bb3b0n) === true, t + ': tgt field write lands (no w64drop)');
  ok(P.read64(geo.arrCell + 0x08n) === 0x1127bb3b0n, t + ': field write readback matches (writeField verify)');
  ok(P.w64drops === 0, t + ': no /w64drop latch trips on the far tier');
  P.write64(geo.arrCell + 0x08n, geo.XA);
  /* stage-4: ww(Wcell+8) with Wcell just below arrCell (P2V before ARR) */
  const Wcell = geo.arrCell - 0x100n;
  ok(P.write64(Wcell + 0x08n, geo.arrCell + 0x08n) === true, t + ': stage-4 ww(Wcell+8) lands');
  P.write64(Wcell + 0x08n, 0x1137e148n);
  /* the hop test: with BASE moved to Barr+8, off() must still admit the
     SAME absolute far anchors (the intervals are BASE-independent) and
     the near targets around the new anchor. */
  const offHop = new Function('BASE', 'BND', 'LIM', 'FARI',
    'return (' + offSrc[0].slice('const off='.length).replace(/;\s*$/, '') + ');')(
      geo.Barr + 0x08n, 0x20000000n * 8n, P.LIM, [
        [geo.arrCell - 0x40000n, geo.arrCell + 0x40000n],
        [geo.cellEl - 0x40000n, geo.cellEl + 0x40000n],
        [geo.Barr - 0x40000n, geo.Barr + 0x40000n],
        [P.Bprop - 0x40000n, P.Bprop + 0x40000n],
      ]);
  ok(offHop(geo.Barr + 0x10n) > 0, t + ': hop: the new anchor neighborhood valid');
  ok(offHop(geo.arrCell + 0x08n) > 0, t + ': hop: write64(arrCell+8, XA) admitted (BASE-independent)');
  ok(offHop(geo.XA + BigInt(21070000) * 8n) === -1, t + ': hop: the walk zone still refused');
}

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
