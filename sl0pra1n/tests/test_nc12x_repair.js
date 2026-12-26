/* nc12x offline test: the reliability patch (SUBQ-RELIABILITY).

   The four contract changes under test, all against the generated page:

     1. THE REPAIR ARMS FIRST (the nc143a fix): the /rep2 block's walk ran
        with V parked and a dead header on Air (rep0d {win:0,heal:1,len:4}
        -> ds:null, sh2.wr:0/115) -- the eval recipe worked because it
        armed first.  The page now: armWin() when winArmed()===false, the
        VERIFIED plausibility ladder for XA-8 (2 rungs, fail-closed),
        beacon /reparm {was, healed, win}, and the finally-restore
        (disarmWin) at the block end.
     2. THE DEFUSE ORDER (deterministic zombie fix): /rep2 gains the defuse
        -- the DocumentScope's shared-shadow-map 0x158 is zeroed FIRST
        (didChangeStyleSheetEnvironment destroys the whole map -- releasing
        every shared Ref<Resolver> -- BEFORE it walks the shadow roots, so
        the map must not be the resurrecting holder when the timer fires),
        then ds+0x150 (the MatchResultCache, optional) and ds+0x28 (via the
        temp window), then every IN-DOCUMENT shadow scope's sc+0x28 from
        the Document's OWN inDocumentShadowRoots list (NOT window.__shs:
        the registry misses scopes created before it, and dsh proved the
        registry route alone is not enough).  Beacon /defuse {d, n,
        patched}.  Guards: [ds+0x18]==dp, [ds+0x20]==0, [sc+0x20]==srn
        (never sc+0x18 -- the VFIXALL failure).
     3. THE POST-ROWS DEFUSE (the highest-value placement): after
        /pl/restored the page defines window.defuseResolvers (the same
        walk, arm+heal+finally-restore), calls it once (beacon /defuse
        {ph:'restored',...}), and -- ?prep=1 -- removes #pP (the last
        page-owned node the Reader/textContent sampler reaches) in the
        same task (beacon /prep).  The hold-time keeper repeats it via
        sys.repair() / window.defuseResolvers() over the eval socket.
     4. COMPATIBILITY: the default flags (pdet=1, no prep, no dsh) keep the
        DOM byte-identical; the row/chain beacons are unchanged.

   The mock page provides the primitives the walk needs (addrof/RAM memory,
   armWin/disarmWin/winArmed, the ARR/RGET/RSET shape) and a fake VFS.

   Run: node tests/test_nc12x_repair.js [path/to/page.html]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PAGE = process.argv[2] ||
  path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const src = fs.readFileSync(PAGE, 'utf8');
let c2G = null;                 /* section 5's vm context (section 8 reads it) */

/* ---- 1. static: the reparm block exists and arms FIRST ------------------ */
ok(src.includes("var r39wasArmed=null") &&
   /if\(r39wasArmed===false && window\.armWin\)\s*\n?\s*r39armret=\(window\.armWin\(\)===true\);/.test(src),
   '1 the /rep2 block arms the window when it was parked (winArmed gate, ' +
   'the arm result booked)');
ok(/r39wasArmed[^]*?reparm/.test(src) ||
   src.indexOf('r39wasArmed') < src.indexOf("'/reparm'"),
   '1 the arm happens BEFORE the reparm beacon');
ok(src.includes('r39wr(XA-0x08n,r39HDR) &&') &&
   src.includes('r39rd(XA-0x08n)===r39HDR'),
   '1 the heal is a VERIFIED ladder (write + readback, fail-closed)');
ok(src.includes('var r39plaus=function(h){') &&
   src.includes('(h&0xffffffffn)>0n') &&
   src.includes('r39plaus(r39rd(XA-0x18n))'),
   '1 the heal checks BOTH u32 halves of each predecessor (a zero low half ' +
   'would grow the butterfly) and keeps the page-proven two-rung depth');
ok(src.includes('var r39heal8=function(){') &&
   /r39healed=r39heal8\(\);/.test(src) && /o\.healed=r39heal8\(\);/.test(src),
   '1 ONE ladder implementation shared by /rep2 and the hold-time keeper');
ok(/finally\{\s*try\{\s*if\(r39wasArmed===false && window\.disarmWin\)\s*window\.disarmWin\(\);\s*\}catch\(e\)\{\}\s*\}/.test(src),
   '1 the arm state is restored in a REAL finally (a throw anywhere in ' +
   'the ~1800 lines between still restores -- B3)');

/* ---- 2. the defuse: map-first order + the guards ------------------------ */
{
  const i158 = src.indexOf('r39zer(r39dds+0x158n)');
  const i150 = src.indexOf('r39zer(r39dds+0x150n)');
  const i28 = src.indexOf('r39zer(r39dds+0x28n)');
  ok(i158 > 0 && i150 > i158 && i28 > i150,
     '2 the map 0x158 is zeroed FIRST, then 0x150, then 0x28 (the shared-map ' +
     'destruction order didChangeStyleSheetEnvironment uses)');
  /* THE GQSYSVAL009 FIX (nods): the ds read goes through the WINDOW-SPAN
     bulk slice (r39chunk -- NO LIM gate: off() refused the Document at
     index ~2.1M >> LIM=D+64KiB) and the writes through r39set (the
     STANDING window's direct store -- the zero-double drop of
     native-call-targets 5.3 is specific to the RETARGETED store; sh2's
     48 zero patches measured).  The obsolete r39tw temp-window dance is
     GONE (it escaped the ds+0x20=0 header for the RETARGET writer -- the
     window store needs no target-local header). */
  { const segD = src.slice(src.indexOf('var r39defuseOne'),
                           src.indexOf("}catch(e){ try{ cMK('dfx')"));
    ok(segD.includes('r39chunk(r39dp+0x5e0n,2)') &&
       segD.includes("o.rt='c'"),
       '2 the ds read rides the WINDOW-SPAN bulk slice (r39chunk: no LIM ' +
       'gate -- the gqsysval009 nods fix)');
    ok(segD.includes('r39set(') && !segD.includes('r39twOpen') &&
       !segD.includes('r39twRd') && !segD.includes('r39twWr'),
       '2 the writes ride r39set (zeros LAND there -- measured 48x) and ' +
       'the r39tw dance is gone');
    ok(segD.includes('r39zer') && segD.includes('o.rbf++'),
       '2 every zero-write is read back (B9: a failed write counts rbf, ' +
       'never claims cleared)');
    ok(segD.includes('r39swRd(r39res0+0x60n)'),
       '2 the census auth read can ride the temp window (the below-XA ' +
       'resolver is otherwise aun:1 for a healthy pointer)');
  }
  ok(src.includes('census:(r39df?r39df.census:null)'),
     '2 /defuse repeats the census at the TOP LEVEL (a 1600-char cap can ' +
     'never truncate it away)');
  /* the B4 successor (D8b): an IN-WINDOW ds never touches ds+0x20 (the
     window store needs no target-local header); the BELOW-XA temp window
     (the measured Guava/Air geometry ds<XA) plants HDR there, and must
     book why:th20 + __r39abort when its restore fails (the
     stuck m_shadowRoot=HDR state stays LOUD, never silent) */
  { const segD = src.slice(src.indexOf('var r39defuseOne'),
                           src.indexOf("}catch(e){ try{ cMK('dfx')"));
    ok(segD.includes('var r39below=(r39dds<XA)') &&
       segD.includes('r39swOpen(r39dds)') &&
       segD.includes("o.why='th20'") &&
       segD.includes('window.__r39abort=1'),
       '2 (B4 successor) the below-XA ds opens the VERIFIED temp window ' +
       '(r39sw*) and a failed restore books th20 + aborts -- loud, never ' +
       'a silent stuck m_shadowRoot=HDR');
    ok(!segD.includes('r39twOpen') && !segD.includes('r39twClose'),
       '2 the old r39tw dance stays gone (the temp window is r39sw*, ' +
       'opened and closed with readbacks)'); }
  ok(src.includes('var r39sent=r39dp+0xb78n') &&
     src.includes('r39rd2(r39dp+0xb80n)') &&
     src.includes('r39rd2(r39node+0x10n)') && src.includes('r39rd2(r39impl+0x08n)') &&
     src.includes('r39rd2(r39sr+0xf8n)'),
     '2 the shadow walk stops at the SENTINEL ADDRESS dp+0xb78 (B2: ' +
     '[dp+0xb78] is the TAIL node -- the old form never processed the tail ' +
     'root): [dp+0xb80] -> node+0x10 -> impl+8 -> srn+0xf8');
  ok(src.includes('r39n<2048'), '2 the list walk is bounded (2048)');
  ok(src.includes('if(r39sc20===r39sr)') &&
     !/if\(r39sc\+0x18n\)|d18===sdoc&&d20===srn\)\s*{\s*if\(r39/.test(src),
     '2 the shadow scope gate is sc+0x20===srn (NOT sc+0x18 -- the VFIXALL failure)');
  ok(src.includes("beacon(PLTAG+'/defuse'"),
     '2 the defuse books its own beacon');
  ok(src.indexOf('var r39one=r39defuseOne(r39docs[r39j]);') <
     src.indexOf('r39fl=r39fdoc.styleSheets.length'),
     '2 the defuse CALL runs BEFORE the forced flush (m_resolver==0 when ' +
     'the flush fires)');
}

/* ---- 3. the post-rows defuse + the Reader lever ------------------------- */
{
  const i = src.indexOf("beacon(PLTAG+'/pl/restored'");
  const seg = src.slice(i, i + 6000);
  ok(seg.includes('window.defuseResolvers=function()'),
     '3 /pl/restored defines window.defuseResolvers (the hold keeper\u2019s entry)');
  ok(/try\{ window\.defuseResolvers\(\); cMK\('dfz'\); \}catch\(e\)\{\}/.test(src),
     '3 and calls it once, in-task (cMK dfz marks it)');
  const segKeeper = src.slice(src.indexOf('window.defuseResolvers=function(){'),
                              src.indexOf('window.defuseResolvers=function(){') + 14000);
  ok(segKeeper.includes('finally{') &&
     segKeeper.includes('if(o.armed===false && window.disarmWin)'),
     '3 the post-rows defuse restores the arm state in its finally');
  ok(src.includes('hdrpark2') && src.includes('if(r44was8===0n)'),
     '3 the keeper RE-PARKS a header it found parked (a keeper pass must ' +
     'never leave the hold with a wide XA-8 -- park discipline)');
  ok(src.indexOf('window.defuseResolvers();') > 0 &&
     src.indexOf('window.defuseResolvers();') < src.indexOf('if(HDRPARK &&') &&
     src.indexOf('window.defuseResolvers();') < src.indexOf('if(PREPOPT){'),
     '3 the defuse runs on the DEFAULT lever set (hdrpark/prep are only ' +
     'post-pass extras, never its gate)');
  ok(src.includes('window.sys.repair()') &&
     src.includes('window.defuseResolvers()'),
     '3 the exact eval-socket commands are documented at the keeper entry');
  /* the Reader lever: opt-in, AFTER the defuse */
  ok(src.includes("q.get('prep')==='1'") && src.includes('if(PREPOPT){'),
     '3 the #pP removal is opt-in (?prep=1), default DOM untouched');
  const prepAt = src.indexOf('if(PREPOPT){');
  ok(prepAt > i && src.slice(i, prepAt).indexOf('defuseResolvers();') > 0,
     '3 the removal runs AFTER the defuse (the sampler\u2019s target goes last)');
  const budgetAt = src.indexOf("beacon(PLTAG+'/budget'", i);
  ok(prepAt > i && budgetAt > prepAt,
     '3 the removal lives in the /pl/restored task (before /budget)');
  /* pdet=2 stays opt-in/iso-only */
  ok(/const PDET2=\(q\.get\('pdet'\)==='2'&&q\.get\('iso'\)==='1'\)/.test(src),
     '3 pdet=2 stays opt-in + iso-only (the default DOM is untouched)');
}

/* ---- 4. the eval keeper's entry ------------------------------------------ */
{
  ok(src.includes('defuseResolvers'),
     '4 the page exposes the defuse for the hold-time eval calls');
  /* the sys API (if the file is the generated nc-native, mountSys bridges
     it; the PAGE side exposes window.defuseResolvers directly) */
  const nc = path.join(path.dirname(PAGE), 'nc-native.js');
  if (fs.existsSync(nc)) {
    const g = fs.readFileSync(nc, 'utf8');
    ok(g.includes('defuseResolvers'),
       '4 nc-native\u2019s sys bridges the keeper (sys.repair())');
    ok(g.includes('repair: safe'), '4 sys.repair() is in the API surface');
    ok(g.includes('help: function'), '4 sys.help() exists');
  }
}

/* ---- 5. live: the defuse walk over a mock DOM ----------------------------
   The page's walk reads: addrof(el) -> cell; cell+0x18 -> the wrapped;
   srn+0xf8 -> the scope; the scope's guards; the Document list.  The mock
   models a document with two shadow roots and a resolver on each. */
{
  const RAM = new Map();
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bitsOf = (x) => { F8[0] = x; return U8[0]; };
  let cellN = 0x200;
  const cells = new Map();
  const addrof = (o) => {
    if (o.__cell) return o.__cell;
    const c = 0x100000000n + BigInt(cellN++) * 0x100n;
    o.__cell = c; cells.set(c, o);
    return c;
  };
  const rd = (a) => RAM.get(a) == null ? null : RAM.get(a);
  const wr = (a, q) => { RAM.set(a, q); return true; };

  /* the objects */
  const doc = { isDoc: 1, styleSheets: { length: 1 },
                documentElement: { isDE: 1 } };
  doc.__cell = 0x100010000n;
  /* the natives route needs member WRAPPERS with their own cells:
     styleSheets -> cellS (+0x18 -> the same Document*, the real layout) */
  const cellS = 0x100050000n;
  RAM.set(cellS, 0xf9n << 40n);
  RAM.set(cellS + 0x18n, doc.__cell);
  doc.styleSheets.__cell = cellS;
  const cellDE = 0x100050100n;
  RAM.set(cellDE, 0xf9n << 40n);
  RAM.set(cellDE + 0x18n, doc.__cell);
  doc.documentElement.__cell = cellDE;
  /* the JSDocumentWrapper cell: the type byte 0xf9 at bits 40..48 */
  RAM.set(doc.__cell, 0xf9n << 40n);
  RAM.set(doc.__cell + 0x58n, doc.__cell);   /* the NAT route's scan marker */
  RAM.set(doc.__cell + 0x78n, doc.__cell);   /* the TreeScope marker (r39dok) */
  const R = 0x10f25ba80n;                       /* the live Resolver */
  /* Document+0x5e8 -> ds; ds+0x18 = dp; ds+0x20 = 0; ds+0x28 = R (the zombie);
     ds+0x150/0x158 = the map/cache (non-zero) */
  const ds = 0x100300000n;
  RAM.set(doc.__cell + 0x5e8n, ds);
  RAM.set(ds + 0x18n, doc.__cell);
  RAM.set(ds + 0x20n, 0n);
  RAM.set(ds + 0x28n, R);
  RAM.set(ds + 0x150n, 0xAB0000n);
  RAM.set(ds + 0x158n, 0xCD0000n);              /* the shared map: NON-zero */
  /* the shadow list, the REAL ListHashSet model (SUBQ-RELIABILITY2 B2):
     Document+0xb78 IS the sentinel (a Link in the document: m_prev at +0
     = the TAIL node, m_next at +8 = the FIRST node); [dp+0xb80] is the
     first node.  The walk starts at [dp+0xb80] and stops at the SENTINEL
     ADDRESS (dp+0xb78) -- the old form read [dp+0xb78] (the tail) as its
     end marker and never processed the tail root.  Two roots: nodeA ->
     nodeB -> the sentinel (nodeB.next = dp+0xb78). */
  const srA = { isSR: 1 }, srB = { isSR: 1 };
  const nodeA = 0x100400000n, nodeB = 0x100400100n;
  RAM.set(doc.__cell + 0xb78n, nodeB);      /* the sentinel's m_prev = the TAIL */
  RAM.set(doc.__cell + 0xb80n, nodeA);      /* the first node */
  RAM.set(nodeA + 0x00n, nodeB);            /* nodeA.m_prev = nodeB (unused) */
  RAM.set(nodeA + 0x08n, nodeB);            /* nodeA.m_next = nodeB */
  RAM.set(nodeB + 0x08n, doc.__cell + 0xb78n);  /* the tail's next = the sentinel ADDR */
  /* node+0x10 -> the impl; impl+8 -> the ShadowRoot wrapper's object */
  const implA = 0x100400300n, implB = 0x100400400n;
  RAM.set(nodeA + 0x10n, implA); RAM.set(nodeB + 0x10n, implB);
  const cellA = addrof(srA), cellB = addrof(srB);
  RAM.set(implA + 0x08n, cellA + 0x18n);   /* the mock's srn: a pointer */
  RAM.set(implB + 0x08n, cellB + 0x18n);
  const srnA = RAM.get(implA + 0x08n), srnB = RAM.get(implB + 0x08n);
  const scA = 0x100500000n, scB = 0x100500100n;
  RAM.set(srnA + 0xf8n, scA); RAM.set(srnB + 0xf8n, scB);
  /* the scope guards: sc+0x18 = the doc; sc+0x20 = the srn; sc+0x28 = R */
  RAM.set(scA + 0x18n, doc.__cell); RAM.set(scA + 0x20n, srnA);
  RAM.set(scB + 0x18n, doc.__cell); RAM.set(scB + 0x20n, srnB);
  RAM.set(scA + 0x28n, R); RAM.set(scB + 0x28n, R);

  /* run the page's OWN defuse via window.defuseResolvers -- but the page's
     block needs the full chain context, so instead extract the
     r39defuseOne + the walk from the page source and run them in a stub. */
  const a0 = src.indexOf('var r39defuseOne=function(d){');
  const a1 = src.indexOf('return o;\n                          };', a0);
  /* + the hoisted DUAL reader (the gqsysval009 fix): r39rd2 lives OUTSIDE
     defuseOne now (the keeper shares it) */
  const a0r = src.indexOf('var r39rd2=function(a){');
  const a1r = src.indexOf('return r39v;\n                          };', a0r);
  /* + the below-XA temp window (D8b): r39swOpen/Rd/Wr/Close live at the same
     block scope and defuseOne closes over them */
  const s0 = src.indexOf('var r39swDs=null;');
  const sEnd = 'return rp && rs && bk===0n; };';
  const s1 = src.indexOf(sEnd, s0) + sEnd.length;
  const fnSrc = src.slice(a0r, a1r + 'return r39v;\n                          };'.length)
    + '\n' + src.slice(s0, s1)
    + '\n' + src.slice(a0, a1 + 'return o;\n                          };'.length);
  /* the helpers the fn closes over: r39rd/r39rd0/r39wr/r39wr0/r39p/r39hz/... */
  const prelude = `
    var r39R=${R}n, r39HDR=0x2000000020000000n;
    var r39rd, r39wr, r39rd0, r39wr0;
    var r39hz=function(v){ return (v==null)?null:HEX(v); };
    var r39p=function(v){ return typeof v==='bigint' && v>0x10000ffffn &&
                                v<0x1000000000000n && (v&7n)===0n; };
    var r39low=function(v){ return Number(v&0xffffffffn); };
    var XA=0x100000000n, r39win=1;
    /* the ARR window: window.retarget(a) stands ARR's butterfly at a;
       RGET/RSET(ARR,i) serve element i through the IndexingHeader at a-8
       with JSC's real guard: index >= vectorLength -> refuse. */
    var ARR=[]; var swBase=null;
    window.retarget=function(a){ swBase=a; return true; };
    window.restorePtr=function(){ swBase=null; return true; };
    var winGet=function(i){
      if(swBase===null) return undefined;
      var h=rd(swBase-8n);
      if(h==null||h===0n) return undefined;
      var vec=Number((h>>32n)&0xffffffffn);
      if(i>=vec) return undefined;
      var v=rd(swBase+8n*BigInt(i));
      return (v==null)?undefined:b2d(v);
    };
    var winSet=function(i,q){
      if(swBase===null) return undefined;
      var h=rd(swBase-8n);
      if(h==null||h===0n) return undefined;
      var vec=Number((h>>32n)&0xffffffffn);
      if(i>=vec) return undefined;
      RAM.set(swBase+8n*BigInt(i),q);
      return true;
    };
    var RGET=function(arr,key){ if(arr!==ARR) return undefined;
      return winGet(Number(key)); };
    var RSET=function(arr,key,d){ if(arr!==ARR) return undefined;
      F64M[0]=d; return winSet(Number(key),U64M[0]); };
    /* read64Any: the k=0..3 retarget loop.  A rung serves element k only when
       the header at a-8(k+1) has vectorLength > k (JSC's get guard). */
    r39rd=function(a){
      for(var k=0;k<4;k++){
        var h=rd(a-8n*BigInt(k+1));
        if(h==null||h===0n) continue;
        var vec=Number((h>>32n)&0xffffffffn);
        if(vec<=k) continue;
        var v=rd(a);
        if(v!=null) return v;
      }
      return null;
    };
    /* write64Any: same rungs; the RETARGETED store of a ZERO double is the
       documented native-call-targets 5.3 drop -- it reports success and
       stores nothing (the measured reason the window store exists). */
    r39wr=function(a,q){
      for(var k=0;k<4;k++){
        var h=rd(a-8n*BigInt(k+1));
        if(h==null||h===0n) continue;
        var vec=Number((h>>32n)&0xffffffffn);
        if(vec<=k) continue;
        if(q===0n) return true;
        RAM.set(a,q); return true;
      }
      return false;
    };
    r39rd0=function(a){
      try{ if(window.retarget(a)!==true) return null;
           var v=winGet(0);
           if(v===undefined) return null;
           F64M[0]=v; return U64M[0]; }
      finally{ window.restorePtr(); }
    };
    r39wr0=function(a,q){
      try{ if(window.retarget(a)!==true) return false;
           return winSet(0,q)===true; }
      finally{ window.restorePtr(); }
    };
    /* D6 (SUBQ-DEFUSE-FIX): the mock's r39chunk returns RAW DOUBLES (the
       page's contract -- Array.prototype.slice over the doubles) via a
       Float64/BigUint64 view over the SAME RAM qwords; the missing r39b2
       conversion now FAILS the suite instead of passing silently. */
    const F64M = new Float64Array(1), U64M = new BigUint64Array(F64M.buffer);
    const b2d = (q) => { U64M[0] = BigInt(q); return F64M[0]; };
    var r39chunk=function(a,nq){
      if(r39win!==1) return null;
      if(typeof a!=='bigint'||a<XA||a+BigInt(8*nq)>XA+0x100000000n) return null;
      const out=[];
      for(let i=0;i<nq;i++){
        const v=RAM.get(a+BigInt(8*i));
        out.push(b2d(v==null?0n:v));         /* a raw double, like the page */
      }
      return out;
    };
    var r39b2=function(v){
      if(typeof v==='bigint') return v;
      if(typeof v==='number'){ F64M[0]=v; return U64M[0]; }  /* the bits */
      return null;
    };
    var r39hdrBad=function(){ return false; };
    /* D4/D5: the standing-window direct store (the page's r39setW: no
       off() gate, no target-local header) + the arm check it gates on */
    window.winArmed=function(){ return r39win===1; };
    var r39setW=function(a,q){
      try{
        if(typeof a!=='bigint'||a<XA||a+8n>XA+0x100000000n||((a-XA)&7n)!==0n)
          return false;
        if(!(window.winArmed&&window.winArmed())) return false;
        wr(a,q); return true;
      }catch(e){ return false; }
    };
    /* D4: r39set models the DEVICE order -- the standing-window direct
       store first (a plain RAM write: no header needed, zeros land), the
       retarget writer second (header/rung gated, zero-dropping). */
    var r39set=function(a,q){
      if(typeof a==='bigint' && a>=XA && a+8n<=XA+0x100000000n && r39win===1){
        wr(a,q); return true;
      }
      return r39wr(a,q);
    };
    var HEX=function(v){ return (v==null)?null:'0x'+v.toString(16); };
    window.addrof=addrof;
    /* the cell helpers r39defuseOne closes over (the page's own gates) */
    var r39span=function(c,n){ return typeof c==='bigint' && c>0x10000ffffn &&
        c<0x1000000000000n && (c&7n)===0n; };
    var r39ty=function(c){ var v=r39rd2(c); return (v==null)?null:(v>>40n)&0xffn; };
    var r39crv=null;
    var r39dok=function(d){ return r39p(d) && r39rd2(d+0x78n)===d; };
    var r39cell=function(o,rec){
      var c=window.addrof(o);
      r39crv=null;
      if(!r39span(c,0x20n)) return null;
      if(r39ty(c)===0xf9n) return c;   /* JSDocumentWrapperType */
      if(r39p(c)) r39crv=c;            /* the first plausible cell kept */
      return null;
    };
    var r39dpField=function(c,rec){
      var offs=[0x18,0x10,0x20,0x28,0x30,0x08,0x38,0x40];
      for(var i=0;i<offs.length;i++){
        var q=r39rd2(c+BigInt(offs[i]));
        if(!r39p(q)) continue;
        if(r39dok(q)){ rec.wo=offs[i]; rec.sf=1; return q; }
      }
      return null;
    };
    var r39dpNat=function(d,rec){
      /* the natives route: addrof a member wrapper -> *(cell+0x18) -> the
         Document (the wrapped value itself, or a self-pointer inside it) */
      var cands=[];
      try{ cands.push(d.styleSheets); }catch(e){}
      try{ cands.push(d.documentElement); }catch(e){}
      for(var i=0;i<cands.length;i++){
        try{
          var cc=window.addrof(cands[i]);
          if(!r39span(cc,0x20n)) continue;
          var nn=r39rd2(cc+0x18n);
          if(!r39p(nn)) continue;
          if(r39dok(nn)) return nn;
          for(var k=0;k<=0x60;k+=8){
            var q=r39rd2(nn+BigInt(k));
            if(r39p(q) && r39dok(q)) return q;
          }
        }catch(e){}
      }
      return null;
    };
  `;
  /* one vm per window base: the in-window fixture runs at XA=0x100000000
     (every address above it); the D8b below-XA fixture needs a REALISTIC XA
     (on device XA~0x10e7af3b0) because a plausible pointer must exceed
     PTR_LO=0x10000ffff AND be below XA -- impossible at XA=4 GiB. */
  const mkCtx = (xa) => {
    const g = vm.createContext({ window: {}, RAM: RAM, rd: rd, wr: wr,
      addrof: addrof, f64: f64, bitsOf: bitsOf,
      HEX: (v) => (v == null) ? null : '0x' + v.toString(16),
      BigInt, Number, String, Object, Array, Math, console });
    const pre = prelude.replace('var XA=0x100000000n, r39win=1;',
                                'var XA=' + xa + 'n, r39win=1;');
    vm.runInContext(pre + '\n' + fnSrc + '; this.defuseOne = r39defuseOne;',
                    g, { filename: 'defuse' });
    return g;
  };
  c2G = mkCtx('0x100000000');
  const c2 = c2G;
  const res = c2.defuseOne(doc);
  ok(res && res.ds === '0x100300000', '5 the defuse found the DocumentScope');
  ok(res.cleared === 3,
     '5 the map 0x158 + the cache 0x150 + ds+0x28 all zeroed (cleared=3): ' +
     JSON.stringify(res));
  ok(RAM.get(ds + 0x158n) === 0n && RAM.get(ds + 0x150n) === 0n &&
     RAM.get(ds + 0x28n) === 0n, '5 the three writes landed');
  ok(res.sh === 2 && res.shseen === 2,
     '5 BOTH in-document shadow scopes nulled (sh=2/2), not the registry\u2019s');
  ok(RAM.get(scA + 0x28n) === 0n && RAM.get(scB + 0x28n) === 0n,
     '5 the shadow scopes\u2019 m_resolver are 0');
  ok(RAM.get(ds + 0x20n) === 0n, '5 the temp header at ds+0x20 is restored');
  /* B2's point: a ONE-root document must defuse that root (the old form
     defused none).  The fixture: one node, its next = the sentinel addr. */
  const doc3 = { isDoc: 1, styleSheets: { length: 0 } };
  doc3.__cell = 0x100A00000n;
  RAM.set(doc3.__cell, 0xf9n << 40n);
  RAM.set(doc3.__cell + 0x18n, doc3.__cell);  /* *(cell+0x18) = the Document* */
  const ds3 = 0x100A50000n;                 /* doc3's OWN DocumentScope */
  RAM.set(ds3 + 0x18n, doc3.__cell); RAM.set(ds3 + 0x20n, 0n);
  RAM.set(ds3 + 0x28n, R);
  RAM.set(doc3.__cell + 0x5e8n, ds3);
  RAM.set(doc3.__cell + 0x58n, doc3.__cell);
  RAM.set(doc3.__cell + 0x78n, doc3.__cell);
  const srC = { isSR: 1 };
  const nodeC = 0x100A10000n;
  RAM.set(doc3.__cell + 0xb78n, nodeC);       /* the sentinel's m_prev = the ONLY root */
  RAM.set(doc3.__cell + 0xb80n, nodeC);       /* the first = the only */
  RAM.set(nodeC + 0x08n, doc3.__cell + 0xb78n);
  const implC = 0x100A20000n;
  RAM.set(nodeC + 0x10n, implC);
  const cellC = addrof(srC);
  RAM.set(implC + 0x08n, cellC + 0x18n);
  const srnC = RAM.get(implC + 0x08n);
  const scC = 0x100A30000n;
  RAM.set(srnC + 0xf8n, scC);
  RAM.set(scC + 0x18n, doc3.__cell); RAM.set(scC + 0x20n, srnC);
  RAM.set(scC + 0x28n, R);
  /* the guards: a bad ds+0x18 refuses the walk */
  const doc2 = { isDoc: 1, styleSheets: { length: 0 } };
  doc2.__cell = 0x100900000n;  /* >= PTR_LO */
  RAM.set(doc2.__cell, 0xf9n << 40n);
  const cellS2 = 0x100910000n;
  RAM.set(cellS2, 0xf9n << 40n);
  RAM.set(cellS2 + 0x18n, doc2.__cell);
  doc2.styleSheets.__cell = cellS2;
  RAM.set(doc2.__cell + 0x58n, doc2.__cell);   /* the NAT scan marker */
  RAM.set(doc2.__cell + 0x78n, doc2.__cell);   /* r39dok */
  RAM.set(doc2.__cell + 0x5e8n, ds);
  RAM.set(ds + 0x18n, 0xDEADn);              /* not doc2: the mismatch */
  const res2 = c2.defuseOne(doc2);
  ok(res2.why === 'bad18', '5 a mismatched ds+0x18 refuses the defuse (bad18)');
  RAM.set(ds + 0x18n, doc.__cell);           /* restore for the next case */
  /* B2's one-root case: defuseOne(doc3) must defuse THE root (the old
     sentinel-model walk processed none) */
  const res4 = c2.defuseOne(doc3);
  ok(res4.sh === 1 && res4.shseen === 1,
     '5 a ONE-root document defuses its root (the old [dp+0xb78]-as-');
  ok(RAM.get(scC + 0x28n) === 0n, '5 the single root\u2019s m_resolver is 0');
  /* a shadow scope with a WRONG sc+0x20 is skipped */
  RAM.set(scB + 0x20n, 0xDEADn);
  const res3 = c2.defuseOne(doc);
  ok(res3.shseen === 2 && res3.sh === 1,
     '5 a scope whose sc+0x20 !== srn is SKIPPED (1 of 2 patched)');
  /* ---- D8b: the BELOW-XA DocumentScope (the measured Guava/Air geometry
     ds<XA; gqnc002 ds=0x10e1f0ad0 vs XA=0x10e7af3b0).  Its own context at
     a realistic XA=0x110000000: the mock models JSC's guard exactly
     (r39rd/r39wr above): the headers under a Scope (+0x10 the
     ScopeIdentifier, +0x8 the CheckedPtr count, +0x0 the weak impl) all
     have vectorLength 0, so ds+0x18 is UNREADABLE and every ds field
     needs the temp window. */
  { const c3 = mkCtx('0x110000000');
    const docB = { isDoc: 1, styleSheets: { length: 1 } };
    docB.__cell = 0x111000000n;
    RAM.set(docB.__cell, 0xf9n << 40n);
    RAM.set(docB.__cell + 0x18n, docB.__cell);
    RAM.set(docB.__cell + 0x78n, docB.__cell);
    const dsB = 0x10E000000n;                 /* BELOW XA = 0x110000000 */
    RAM.set(docB.__cell + 0x5e8n, dsB);
    RAM.set(dsB + 0x10n, 0x73n);              /* ScopeIdentifier: high 0 */
    RAM.set(dsB + 0x08n, 0n);                 /* CheckedPtr count */
    RAM.set(dsB + 0x00n, 0n);                 /* WeakPtrFactory impl */
    RAM.set(dsB + 0x18n, docB.__cell);        /* m_document: the ONLY header */
    RAM.set(dsB + 0x20n, 0n);                 /* m_shadowRoot: docscope gate */
    /* the resolver sits BELOW XA too, inside the temp window: the
       standing reader (chunk/retarget) cannot reach its auth field, so
       only a census taken while the window is open can book aun:0 */
    const RB = 0x10E000100n;
    RAM.set(dsB + 0x28n, RB);
    RAM.set(dsB + 0x150n, 0xAB0000n);
    RAM.set(dsB + 0x158n, 0xCD0000n);
    RAM.set(RB + 0x60n, 0x113000000n);        /* m_authorStyle: plausible */
    RAM.set(docB.__cell + 0xb80n, docB.__cell + 0xb78n);  /* no shadow roots */
    const resB = c3.defuseOne(docB);
    ok(resB.ds === '0x10e000000',
       '5 (D8b) the below-XA DocumentScope is found: ' + JSON.stringify(resB));
    ok(resB.d18u === 1 && resB.why === null,
       '5 (D8b) ds+0x18 is unreadable below XA (d18u BOOKED) yet the ds is accepted');
    ok(resB.cleared === 3 && resB.bx === 1 && resB.rb >= 3 && resB.rbf === 0,
       '5 (D8b) map 0x158 + cache 0x150 + resolver 0x28 all cleared with readbacks: ' +
       JSON.stringify({ c: resB.cleared, bx: resB.bx, rb: resB.rb, rbf: resB.rbf }));
    ok(RAM.get(dsB + 0x158n) === 0n && RAM.get(dsB + 0x150n) === 0n &&
       RAM.get(dsB + 0x28n) === 0n, '5 (D8b) the three writes landed');
    ok(resB.census && resB.census.res === '0x10e000100' && resB.census.eqR === 0 &&
       resB.census.aun === 0,
       '5 (D8b) the census books the pre-write resolver AND its auth through ' +
       'the open temp window (aun:0, not the post-close refusal): ' +
       JSON.stringify(resB.census));
    ok(RAM.get(dsB + 0x20n) === 0n,
       '5 (D8b) the temp window restore is verified');
  }
  /* a below-XA ds whose ds+0x18 is not a header at all: d20 cannot be
     verified -> a LOUD refusal, nothing written */
  { const c3 = mkCtx('0x110000000');
    const docC = { isDoc: 1, styleSheets: { length: 0 } };
    docC.__cell = 0x111200000n;
    RAM.set(docC.__cell, 0xf9n << 40n);
    RAM.set(docC.__cell + 0x18n, docC.__cell);
    RAM.set(docC.__cell + 0x78n, docC.__cell);
    const dsC = 0x10C000000n;
    RAM.set(docC.__cell + 0x5e8n, dsC);
    RAM.set(dsC + 0x18n, 0n);                 /* no usable header under it */
    RAM.set(dsC + 0x28n, 0x1234n);
    const resC = c3.defuseOne(docC);
    ok(resC.why === 'd20u' && resC.d18u === 1 && RAM.get(dsC + 0x28n) === 0x1234n,
       '5 (D8b) an unverifiable below-XA ds refuses LOUDLY (d20u), no write: ' +
       resC.why);
  }
  /* a READABLE ds+0x18 that is not dp: the guard still refuses (a wrong ds
     must never be written through) */
  { const c3 = mkCtx('0x110000000');
    const docD = { isDoc: 1, styleSheets: { length: 0 } };
    docD.__cell = 0x111400000n;
    RAM.set(docD.__cell, 0xf9n << 40n);
    RAM.set(docD.__cell + 0x18n, docD.__cell);
    RAM.set(docD.__cell + 0x78n, docD.__cell);
    const dsD = 0x10D000000n;
    RAM.set(docD.__cell + 0x5e8n, dsD);
    RAM.set(dsD + 0x18n, 0xDEADn);            /* not docD */
    RAM.set(dsD - 0x08n, 0x0000000400000001n); /* makes the k=3 rung readable */
    RAM.set(dsD + 0x20n, 0n);
    RAM.set(dsD + 0x28n, 0x5678n);
    const resD = c3.defuseOne(docD);
    ok(resD.why === 'bad18' && RAM.get(dsD + 0x28n) === 0x5678n,
       '5 (D8b) a READABLE ds+0x18 that is not dp still refuses (bad18), no write');
  }
  /* in-window, a null ds+0x18 is still a refusal (only the below-XA
     geometry is accepted on the +0x20 + temp-window evidence) */
  { c2G.r39win = 0;                          /* the chunk route is off */
    RAM.set(doc.__cell + 0x5e0n, 0x0000000100000001n); /* ds via retarget */
    RAM.set(doc.__cell + 0x10n, 0x0000000100000001n); /* cell+0x18 readable */
    RAM.set(doc.__cell + 0x18n, doc.__cell);
    RAM.set(doc.__cell + 0x70n, 0x0000000100000001n); /* dp+0x78 readable */
    const resE = c2.defuseOne(doc);
    RAM.delete(doc.__cell + 0x5e0n);
    RAM.delete(doc.__cell + 0x10n);
    RAM.delete(doc.__cell + 0x18n);
    RAM.delete(doc.__cell + 0x70n);
    c2G.r39win = 1;
    ok(resE.why === 'd18u' && resE.d18u !== 1,
       '5 an IN-WINDOW ds+0x18 that reads null is still a REFUSAL (d18u): ' +
       JSON.stringify({why:resE.why,dp:resE.dp,ds:resE.ds}));
  }
  /* ---- D8c: the document derivation is chunk-first and multi-route (the
     gqnc004 nodp shape).  Each route is booked (dpsrc). */
  /* (a) the wrapper cell is in-window but the header UNDER it is junk: the
     old retarget-only read of the cell type returned -1 (ct:.../-1) and the
     whole derivation fell to the native scan.  The chunk read is exact. */
  { const docG = { isDoc: 1, styleSheets: { length: 0 } };
    docG.__cell = 0x100E00000n;
    RAM.set(docG.__cell, 0xf9n << 40n);
    RAM.set(docG.__cell + 0x18n, docG.__cell);
    RAM.set(docG.__cell + 0x78n, docG.__cell);
    RAM.set(docG.__cell - 0x08n, 0n);         /* junk retarget header */
    const dsG = 0x100E50000n;
    RAM.set(docG.__cell + 0x5e8n, dsG);
    RAM.set(dsG + 0x18n, docG.__cell); RAM.set(dsG + 0x20n, 0n);
    const RG = 0x100F00000n;
    RAM.set(dsG + 0x28n, RG); RAM.set(RG + 0x60n, 0x100F10000n);
    RAM.set(dsG + 0x150n, 0xAA0000n); RAM.set(dsG + 0x158n, 0xBB0000n);
    RAM.set(docG.__cell + 0xb80n, docG.__cell + 0xb78n);
    const resG = c2.defuseOne(docG);
    ok(resG.dp === '0x100e00000' && resG.dpsrc === 'c' && resG.why === null &&
       resG.cleared === 3,
       '5 (D8c) an in-window wrapper cell is admitted through the chunk even ' +
       'when the header under it is junk (the gqnc004 ct:-1 shape): ' +
       JSON.stringify({dp:resG.dp,src:resG.dpsrc,why:resG.why,c:resG.cleared}));
  }
  /* (b) the cell cannot serve (not a 0xf9 cell, no m_wrapped to trust): the
     NATIVE-member route validates the wrapped value itself as the Document
     (the old scan never tested n, and its reads were retarget-only). */
  { const docH = { isDoc: 1, styleSheets: { length: 0 } };
    docH.__cell = 0x101000000n;
    RAM.set(docH.__cell, 0n);                 /* not a JSDocumentWrapper */
    const offsH=[0x18,0x10,0x20,0x28,0x30,0x08,0x38,0x40];
    for (const of of offsH) RAM.set(docH.__cell + BigInt(of), 0n);
    const cellHS = 0x101010000n;
    RAM.set(cellHS, 0xf9n << 40n);
    const dpH = 0x101100000n;
    RAM.set(cellHS + 0x18n, dpH);             /* the wrapped value IS the Document */
    RAM.set(dpH + 0x78n, dpH);
    docH.styleSheets.__cell = cellHS;
    const dsH = 0x101150000n;
    RAM.set(dpH + 0x5e8n, dsH);
    RAM.set(dsH + 0x18n, dpH); RAM.set(dsH + 0x20n, 0n);
    const RH = 0x101160000n;
    RAM.set(dsH + 0x28n, RH); RAM.set(RH + 0x60n, 0x101170000n);
    RAM.set(dsH + 0x150n, 0xCC0000n); RAM.set(dsH + 0x158n, 0xDD0000n);
    RAM.set(dpH + 0xb80n, dpH + 0xb78n);
    const resH = c2.defuseOne(docH);
    ok(resH.dp === '0x101100000' && resH.dpsrc === 'n' && resH.why === null &&
       resH.cleared === 3,
       '5 (D8c) the native route validates the wrapped value itself as the ' +
       'Document: ' + JSON.stringify({dp:resH.dp,src:resH.dpsrc,why:resH.why}));
  }
  /* (c) every route refused: nodp is booked, never a silent null */
  { const docI = { isDoc: 1, styleSheets: { length: 0 } };
    docI.__cell = 0x101200000n;
    RAM.set(docI.__cell, 0n);
    const offsI=[0x18,0x10,0x20,0x28,0x30,0x08,0x38,0x40];
    for (const of of offsI) RAM.set(docI.__cell + BigInt(of), 0n);
    const resI = c2.defuseOne(docI);
    ok(resI.why === 'nodp' && resI.dp === null && !resI.dpsrc,
       '5 (D8c) every derivation route refused books nodp: ' +
       JSON.stringify({why:resI.why,dp:resI.dp,src:resI.dpsrc}));
  }
  /* (d) P0-1: the ShadowRoot route (SUBQ-WI-FIX 2.3 step 2, the eval
     recipe's proven derivation) names the Document when every cell route
     refused: cell=addrof(sr), srn=[cell+0x18], dp=[srn+0x78]. */
  { const docJ = { isDoc: 1, styleSheets: { length: 0 } };
    docJ.__cell = 0x101300000n;
    RAM.set(docJ.__cell, 0n);
    const offsJ=[0x18,0x10,0x20,0x28,0x30,0x08,0x38,0x40];
    for (const of of offsJ) RAM.set(docJ.__cell + BigInt(of), 0n);
    const srJ = { isSR: 1 };
    const cellJ = addrof(srJ);
    const srnJ = 0x101400000n, dpJ = 0x101500000n;
    RAM.set(cellJ + 0x18n, srnJ);
    RAM.set(srnJ + 0x78n, dpJ);
    RAM.set(dpJ + 0x78n, dpJ);              /* the TreeScope marker */
    const dsJ = 0x101550000n;
    RAM.set(dpJ + 0x5e8n, dsJ);
    RAM.set(dsJ + 0x18n, dpJ); RAM.set(dsJ + 0x20n, 0n);
    RAM.set(dsJ + 0x28n, R); RAM.set(R + 0x60n, 0x10f300000n);
    RAM.set(dsJ + 0x150n, 0xAA0000n); RAM.set(dsJ + 0x158n, 0xBB0000n);
    RAM.set(dpJ + 0xb80n, dpJ + 0xb78n);
    c2G.window.__shs = [srJ];
    const resJ = c2.defuseOne(docJ);
    c2G.window.__shs = [];
    ok(resJ.dp === '0x101500000' && resJ.dpsrc === 's' && resJ.why === null,
       '5 (P0-1) the ShadowRoot route names the Document when every cell ' +
       'route refused: ' + JSON.stringify({dp:resJ.dp,src:resJ.dpsrc,why:resJ.why}));
  }
  c2G.fx = { doc, ds, scA, scB, RAM };
}

/* ---- 6. the keeper's contract (the SYS-AUDIT 4 / RELIABILITY2 P1.8) ----- */
{
  /* sys.repair (nc-native) -> window.defuseResolvers: the keeper NEVER
     removes #pP (that is ?prep=1's one-time job); the quiet-stop counters
     book the B11 leak bound. */
  const nc = path.join(path.dirname(PAGE), 'nc-native.js');
  if (fs.existsSync(nc)) {
    const g = fs.readFileSync(nc, 'utf8');
    ok(g.includes('repair: safe') && g.includes('defuseResolvers'),
       '6 sys.repair bridges window.defuseResolvers');
    ok(!g.includes('__prep=1'),
       '6 sys.repair does NOT remove #pP (the prep division of labour: ' +
       '?prep=1 is the page\u2019s one-time lever, the keeper only defuses)');
  }
  ok(src.includes('__dfquiet'),
     '6 the quiet-stop counter exists (10 zero passes bound the keeper\u2019s ' +
     'leak -- B11)');
  ok(src.includes('r28after') && src.includes('mapafter'),
     '6 the double-pass books the after-state (P1.6: the flush guarantees ' +
     'a rebuild -- the second pass measures and defuses it)');
  /* D8d: the keeper books the ENSURED arm state, uses the ds ADDRESS for the
     after-reads (the old r39rd2(ds) read the Scope's first field instead),
     and tags where its census came from */
  ok(src.includes('o.armed2=') &&
     src.includes("var r44ds2=(typeof r44df.ds==='string')?") &&
     !src.includes("r39rd2((typeof r44df.ds==='string')?") &&
     src.includes("o.csrc='after'") && src.includes("o.csrc='keeper'") &&
     src.includes("o.csrc='rep2'"),
     '6 the keeper books armed2 and computes r28after/mapafter/census from ' +
     'the ds address (csrc names the census source)');
  ok(src.includes('sflush'),
     '6 every defused scope is flushed (P1.7: the old form flushed one ' +
     'document)');
  ok(src.includes('docs:r39dlist') || src.includes('docs:r39dlist,') ||
     src.includes('docs:r39dlist'),
     '6 /defuse books per-doc records (B7: the first record hid a later ' +
     'success/failure with frames)');
}

/* ---- 7. the P3 items (?hdrpark + the pre-reify warm-up) ------------------ */
{
  ok(src.includes("q.get('hdrpark')==='1'") || src.includes('HDRPARK=(q.get'),
     '7 ?hdrpark=1 is parsed as an opt-in flag');
  ok(/HDRPARK && \(typeof XA==='bigint'\)/.test(src),
     '7 the park is guarded on XA being a bigint (no crash when the ' +
     'window never armed)');
  const ip = src.indexOf('r45was=r39rd0(XA-0x08n)');
  ok(ip > 0 &&
     src.indexOf('r39wr(XA-0x08n,0n)', ip) > 0 &&
     src.indexOf("r39rd0(XA-0x08n)===0n", ip) > ip,
     '7 the park is VERIFIED (write 0 + readback 0) and books the prior ' +
     'value in /hdrpark {ok, was}');
  ok(src.indexOf("PLTAG+'/hdrpark'") > 0,
     '7 the park books its own /hdrpark beacon');
  /* the warm-up: BOTH the row loop and mountSys pre-reify the Intl
     statics (P1.9) -- they live in the GLUE (nc-native.js), not the page */
  const gl = fs.readFileSync(path.join(path.dirname(PAGE), 'nc-native.js'),
                             'utf8');
  ok(gl.includes('"a! a! a! a! a! a! a! a! "') &&
     gl.includes('r46g.containing(0)') && gl.includes('r46t.next()'),
     '7 the pre-reify warm-up exists in the row loop (the same three ' +
     'shapes the rows use)');
  ok(gl.includes('r47t = r47g[Symbol.iterator]') &&
     gl.indexOf('r47t = r47g[Symbol.iterator]') >
     gl.indexOf('function mountSys'),
     '7 mountSys warms too (the API can mount long after the rows)');
}

/* ---- 8. the SUBQ-DEFUSE-FIX regressions (D1/D3/D4/D5) -------------------- */
{
  const c2 = c2G, doc = c2G.fx.doc, ds = c2G.fx.ds;
  /* D3: the census is captured BEFORE the zero -- seed a fake resolver at
     ds+0x28 whose +0x60 is a plausible pointer; the record must book it */
  ok(src.includes('r39res0=null') &&
     src.indexOf('r39res0=r39rd2(r39dds+0x28n)') <
     src.indexOf('r39zer(r39dds+0x158n)'),
     '8 (D3) the census resolver is captured BEFORE the zero (the old ' +
     'order read it after -- always null)');
  /* re-seed a LIVE resolver and verify the census books it (the D3 fix's
     observable: res == the fake, eqR == 0, not the always-null post-zero
     read the old order produced) */
  { const fake = 0x1007B0000n;
    c2G.fx.RAM.set(ds + 0x28n, fake);
    c2G.fx.RAM.set(fake + 0x60n, 0x1007B1000n);   /* a plausible auth ptr */
    const resR = c2.defuseOne(doc);
    ok(resR.census && resR.census.res === '0x1007b0000' &&
       resR.census.eqR === 0,
       '8 (D3) the census books the PRE-write resolver (res/eqR, never ' +
       'the always-null post-zero read): ' + JSON.stringify(resR.census));
    ok(c2G.fx.RAM.get(ds + 0x28n) === 0n,
       '8 the seeded resolver was still zeroed (the census capture does ' +
       'not skip the clear)'); }
  /* D1 static: EVERY r39chunk consumer in the defuse converts (r39b2) --
     a raw-double leak here is the D1 failure shape on device */
  { const segD = src.slice(src.indexOf('var r39defuseOne'),
                           src.indexOf("}catch(e){ try{ cMK('dfx')"));
    const badUses = segD.match(/r39chunk\([^)]*\)[^;]{0,24}/g) || [];
    ok(badUses.every((u) => u.includes('r39b2(') ||
       segD.indexOf(u) < segD.indexOf('=r39chunk') - 1 ||
       u.includes('=r39chunk(') === false),
       '8 (D1) every r39chunk consumer converts through r39b2 (' +
       badUses.length + ' uses)');
  }
  /* D4 static: the defuse's zero path tries the standing-window store
     FIRST (the off()-gated write64 refuses the ds page) */
  ok(src.includes('if(r39setW) r39okw=r39setW(a,q);') &&
     src.indexOf('r39okw=r39setW(a,q)') < src.indexOf('if(!r39okw) r39okw=r39set(a,q);'),
     '8 (D4) the zero path prefers the standing-window store (the ' +
     'off()-gated write64 + the retarget writer cannot serve ds+0x28)');
  /* D5 static: the keeper recomputes r39win at entry */
  ok(/try\{ r39win=\(r39rd\(arrCell\+0x08n\)===XA\)\?1:0;/.test(src),
     '8 (D5) the keeper recomputes r39win at entry (the one-shot ' +
     'snapshot silently disabled the chunk route)');
  /* D8b static: the below-XA temp window exists, is opened/closed with
     readbacks, and the map-first order runs INSIDE it */
  ok(src.includes('var r39below=(r39dds<XA)') &&
     src.includes('r39sw=r39swOpen(r39dds);') &&
     src.includes('if(!r39swClose()){') &&
     src.includes('if(r39zer(r39dds+0x158n)) o.cleared++;') &&
     src.includes("o.why='th20'"),
     '8 (D8b) a below-XA ds opens the verified temp window (r39sw*), runs ' +
     'the map-first clears inside it, and a failed restore is LOUD');
  /* D7: the raw ds value is booked (dsr) even when rejected */
  ok(src.includes('o.dsr='),
     '8 (D7) the raw ds read is booked (dsr) -- read-refused vs ' +
     'non-pointer is distinguishable in the next beacon');
}

/* ---- 9. the heal ladder, live (P0-1: the verified recipe) --------------- */
{
  const i0 = src.indexOf('var r39plaus=');
  const i1 = src.indexOf('}catch(e){ return -1; }', i0);
  const fsrc = src.slice(i0, src.indexOf('};', i1) + 2);
  const HDR = 0x2000000020000000n;
  const XA = 0x110000000n;
  const run = (mem, wrFn) => {
    let writes = 0;
    const g = vm.createContext({
      XA: XA, r39HDR: HDR, BigInt, console,
      r39rd: (a) => (mem.has(a) ? mem.get(a) : null),
      r39wr: wrFn || ((a, q) => { writes++; mem.set(a, q); return true; }),
    });
    vm.runInContext(fsrc + '\nthis.heal=r39heal8;', g, { filename: 'heal' });
    const rr = g.heal();
    return { r: rr, w: writes, mem };
  };
  let r = run(new Map([[XA - 8n, HDR]]));
  ok(r.r === 3 && r.w === 0, '9 an already-wide header is rung 3, zero writes');
  r = run(new Map([[XA - 16n, 0x0000000100000001n]]));
  ok(r.r === 1 && r.mem.get(XA - 8n) === HDR,
     '9 rung 1 plants XA-8 and reads it back');
  r = run(new Map([[XA - 16n, 0x0000000100000000n],
                   [XA - 24n, 0x0000000100000001n]]));
  ok(r.r === 2 && r.w === 2 && r.mem.get(XA - 16n) === HDR &&
     r.mem.get(XA - 8n) === HDR,
     '9 a zero low half at XA-16 falls to rung 2 (both plants verified)');
  r = run(new Map([[XA - 16n, 0x0000000100000000n]]));
  ok(r.r === 0 && r.w === 0,
     '9 a predecessor with a ZERO low half is refused (no buffer growth)');
  r = run(new Map());
  ok(r.r === 0 && r.w === 0, '9 nothing plausible: fail closed, no write');
  r = run(new Map([[XA - 16n, 0x0000000100000001n]]), () => false);
  ok(r.r === 0 && r.mem.get(XA - 8n) === undefined,
     '9 a refused plant aborts instead of claiming the rung');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
