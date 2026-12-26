/* nc93 offline test: the pre-install exposure reduction (GLM-PREINSTALL §3).

   nc91a and nc92a died the same way ~0.5 s after /D, inside the E5/E7
   stretch while V is armed and no park discipline exists yet: an engine
   get_by_val at window index ~9.1M through a *foreign* butterfly whose
   [bf-4] guard word held 1.1-double-family data (x9=0x3ff19999 in both
   register dumps), i.e. a victim JSObject carrying window-data butterfly
   + header.  The page's own far-index writers (F5 test-pattern loop,
   fakeobj retarget, scan cursors) are the plausible index sources.

   The nc93 patch (code-only, no flow change):
     P1  off() refuses i>LIM (LIM = (D+0x10000-XA)>>3) -- the whole A2
         fault geometry (>D+64KiB) becomes unreachable from page code.
     P2  F5 loop is read-only (8 reads; no test-pattern writes).
     P3  fakeobj: one attempt, field re-verified immediately before the
         retarget, record built only AFTER the restore write.
     P4  scanRange: bytes bound + start sanity window.
     P5  the E5 plants are verified free (RGET(ARR,'length')) and booked
         (/e5bad), and /h5//h7 carry lim.

   The page is asserted structurally (it is a 4700-line HTML file; the
   exact statements and their position in the flow are the contract),
   and the LIM gate is exercised functionally with the real off() source
   extracted from the page against both crash geometries.

   Run: node tests/test_nc93_preinstall.js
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

/* ---- 1. P1: the LIM gate in off() ---- */
const limDef = idx('const LIM=Number((D+0x10000n-XA)>>3n);');
ok(limDef !== null, '1 LIM is defined from D+0x10000n-XA');
const limGate = idx('const i=Number(d>>3n); if(i<=LIM) return i;');
ok(limGate !== null, '1 off() keeps the LIM tier (i>LIM falls through to refusal/far check)');
const xaDef = idx('const XA=A+0x150n;');
ok(xaDef !== null && limDef > xaDef, '1 LIM sits inside the E5 closure (after XA)');

/* ---- 2. P5: plants verified + lim booked in /h5 and /h7 ---- */
const plant2 = idx('await plant8(arrCell+0x08n,XA);');
const e5bad = idx("beacon(RUNID+'/e5bad'");
ok(plant2 !== null && e5bad !== null && e5bad > plant2, '2 /e5bad follows the second plant');
const h5 = idx("beacon(RUNID+'/h5'");
const h7 = idx("beacon(RUNID+'/h7'");
ok(h5 > limDef && pageSrc.slice(h5, h5 + 220).indexOf('lim:LIM') >= 0, '2 /h5 books lim:LIM');
ok(h7 > h5 && pageSrc.slice(h7, h7 + 220).indexOf('lim:LIM') >= 0, '2 /h7 books lim:LIM');

/* ---- 3. P2: the F5 loop is read-only ---- */
ok(idx('write64(F5') === null, '3 no write64 into F5 remains');
ok(idx('0x40934a0000000000n') === null, '3 the zapped-looking test pattern is gone');
ok(idx('for(let r=0;r<8;r++){ if(read64(F5)!==o5) lok=false; }') !== null,
   '3 the read-stability proof (8 reads) remains');

/* ---- 4. P3: fakeobj single attempt, verified field, no alloc in the window ---- */
ok(idx('if(e7.att.length>=1) break;') !== null, '4 the fakeobj loop caps at ONE attempt');
const reverify = idx("if(read64(p.cell+0x08n)!==p.bf) continue;");
const retarget = idx('if(!write64(p.cell+0x08n,good.a)) continue;');
const restore = idx('write64(p.cell+0x08n,p.bf);');
const push = idx('e7.att.push({n,f:String(f),ok,rk');
ok(reverify !== null && retarget > reverify, '4 the field is re-verified before the retarget');
ok(restore > retarget && push > restore, '4 the record is built after the restore write');
ok(idx("try{ f=window[gname][0]; }catch(e){ fe=e; }") !== null,
   '4 no String() allocation inside the retarget window');

/* ---- 5. P4: scanRange bounds ---- */
ok(idx('if(bytes>0x40000n || start<XA-0x1000n || start>XA+0x8000000n){ e7.err=\'scan-range\'; return false; }') !== null,
   '5 scanRange refuses huge byte ranges and starts outside [XA-0x1000, XA+128MiB)');
ok(idx('for(let i=0;i<n;i++,a+=8n){') !== null, '5 the scan loop advances a (one BigInt alloc/iter)');

/* ---- 6. nc92 items retained on top ---- */
ok(idx("beacon(RUNID+'/w64drop'") !== null, '6 the /w64drop one-shot beacon is retained');
ok(idx("GCW('e7a')") !== null, '6 the e7a GC-quiet marker is retained');

/* ---- 7. P1 functional: the real off() against both crash geometries ----
   Extract the page's off()/LIM text and exercise it with the beaconed
   XA/D of nc91a and nc92a.  nc96 NOTE: off() grew the anchor-aware far
   tier (FARI -- see tests/test_nc96_limfix.js), so the CONTRACT of the
   refusal changed: the nc91a/nc92a *index sources* (cellEl+0x10 /
   fakeobj-cell+8 class targets) are legitimate-anchor-class addresses
   and are now ADMITTED when they fall inside a far interval; the A2
   hazard they posed is closed by nc93's P2/P3 (read-only F5, single
   verified fakeobj attempt), not by address refusal.  What MUST stay
   refused is the actual FAULT geometry: the nc91a/nc92a fault addresses
   (JIT reservation) and the forged butterflies. */
const offM = pageSrc.match(/const off=a=>\{ const d=a-BASE;[\s\S]*?return -1; \};/);
ok(offM !== null, '7 the real off() source was extracted');
if (offM) {
  const mkOff = (D, XA, FARI) => {
    const BND = 0x20000000n * 8n;
    const LIM = Number((D + 0x10000n - XA) >> 3n);
    // eslint-disable-next-line no-new-func
    const off = new Function('BASE', 'BND', 'LIM', 'FARI',
      'return (' + offM[0].slice('const off='.length).replace(/;\s*$/, '') + ');')(XA, BND, LIM, FARI);
    return { off, LIM };
  };
  // nc91a: A=0x10f253a80, D=0x10fdcc4f0; fault index 9,073,887 for target
  // 0x11378e2c8 (= hypothesized cellEl 0x11378e2b8 + 0x10, the F5 class);
  // the FAULT landed at 0x117cc89c8 through the foreign butterfly.
  {
    const XA = 0x10f253bd0n, D = 0x10fdcc4f0n;
    const cellEl = 0x11378e2b8n;                    /* F5 hypothesis (unbeaconed) */
    const FARI = [[cellEl - 0x4000n, cellEl + 0x4000n]];
    const { off, LIM } = mkOff(D, XA, FARI);
    ok(off(D + 0x08n) > 0, '7 nc91a geometry: the D+8 known-check still passes');
    ok(off(0x11378e2c8n) > 0, '7 nc91a geometry: the F5-class index source (0x11378e2c8) is an anchor-class target (nc96 far tier)');
    ok(off(0x117cc89c8n) === -1, '7 nc91a geometry: the FAULT address 0x117cc89c8 (JIT reservation) is refused');
    ok(off(XA + 0x100000000n - 8n) === -1, '7 nc91a geometry: the window top is refused');
    ok(LIM < 9073887, '7 nc91a geometry: LIM (' + LIM + ') < the nc91a fault index 9,073,887');
  }
  // nc92a: A=0x110257a80, D=0x110d944f0; forged butterfly 0x11480a250,
  // index source 0x11480a248 (its -8), fault at 0x118dbc8c8.
  {
    const XA = 0x110257bd0n, D = 0x110d944f0n;
    const cellEl = 0x11480a238n;                    /* F5 hypothesis (unbeaconed) */
    const { off, LIM } = mkOff(D, XA, [[cellEl - 0x4000n, cellEl + 0x4000n]]);
    ok(off(0x11480a248n) > 0, '7 nc92a geometry: the F5-class index source (0x11480a248) is an anchor-class target (nc96 far tier)');
    ok(off(0x11480a250n) > 0, '7 nc92a geometry: the forged butterfly (cellEl+0x18) coincides with the anchor interval -- admitted BY DESIGN (closed by P2/P3, not by refusal)');
    ok(off(0x118dbc8c8n) === -1, '7 nc92a geometry: the FAULT address 0x118dbc8c8 (JIT reservation) is refused');
    ok(off(D + 0x08n) > 0, '7 nc92a geometry: the D+8 known-check still passes');
    /* with no far interval covering it, the forged butterfly is refused */
    const { off: offBare } = mkOff(D, XA, []);
    ok(offBare(0x11480a250n) === -1, '7 nc92a geometry: with no anchor interval, the forged butterfly address is refused');
  }
}

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
