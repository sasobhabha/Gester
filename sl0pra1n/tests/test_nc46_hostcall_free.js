/* nc46 offline test: the repair scan must not enter a HOST FUNCTION while it
   walks the damaged heap.

   Why: nc45a died between 'rp0d' and 'rp0s' (inside document 0's scan) with
   EXC_ARM_PAC_FAIL at 0x00000000d71f0c4d, frame 0 vmEntryHostFunction, JIT
   frames below it and runInternalMicrotask above -- the nc33a/nc34ba
   lazy-call class, i.e. a host-function ENTRY dying over the heap the release
   just damaged.  The merged Guava finder (4049ee5) added, per document:

     * one Array.prototype.push per probed qword (r39probe's 0x100-byte
       window: 32 per candidate, ~300 candidates),
     * a push per record array (r39t/r39a/r39dps/r39qw/rec.mm/rec.shs),
     * a BigInt(off) per scanned qword (r39pass) and a Number(bigint) per
       candidate (r39vec, the page-room clamps, the raw-double index).

   nc46 replaces all three: the window is read into one reused scratch array
   by index, every loop address is `base + r39OF[off>>3]` (a table of
   pre-built BigInts made pre-free in ISO_FN), and every Number(bigint) is
   `r39low(v)` -- one store into a shared BigUint64Array and one read out of
   its Uint32Array view.  Vector validation stays in BigInt comparisons.

   This test proves it on the wire model, not by reading the source alone:

     A  with ISO_FN present (as under ?iso=1) a full scan with 192 plausible
        non-inside candidates -- 192 x 32 window qwords -- makes ZERO
        Array.prototype.push calls, ZERO BigInt(...) calls and ZERO
        Number(...) calls, and the record is byte-identical to the same scan
        run without ISO_FN (which still has the fallbacks).
     B  HEX is called a bounded number of times (formatting, not per qword):
        it must stay under 40 for that scan.
     C  the scan still patches the resolver behind those candidates and the
        pending group, the window is never grown, no fault is raised.
     D  the structural invariants: no push() in the hot loops, the ISO_FN
        table/pair built pre-free, the nc44/nc45 records and markers kept.

   Run: node tests/test_nc46_hostcall_free.js [page.html]
*/
'use strict';
const fs = require('fs');
const path = require('path');

const PAGE = process.argv[2] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');
const SRC = fs.readFileSync(PAGE, 'utf8');

function extractBlock(src) {
  const start = src.indexOf('if(ISOND&&plret){');
  if (start < 0) throw new Error('repair block not found in ' + PAGE);
  let depth = 0, i = src.indexOf('{', start);
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); if (e < 0) break; i = e + 1; continue; }
    if (c === '/' && src[i + 1] === '/') { const e = src.indexOf('\n', i); if (e < 0) break; i = e; continue; }
    if (c === "'" || c === '"' || c === '`') {
      const q = c; i++;
      while (i < src.length) { if (src[i] === '\\') { i += 2; continue; } if (src[i] === q) break; i++; }
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unterminated repair block in ' + PAGE);
}

const BLOCK = extractBlock(SRC);
const A = (x) => BigInt(x);
const pack = (cap, size) => (A(size) << 32n) | A(cap);

let bad = 0, ncase = 0;
const chk = (name, v, extra) => {
  ncase++;
  console.log((v ? 'ok   ' : 'FAIL ') + name + (v || extra === undefined ? '' : '  ' + JSON.stringify(extra)));
  if (!v) bad++;
};

/* one run of the block over a fixed fake heap; `iso` decides whether the
   pre-free ISO_FN cache is present (the ?iso=1 state) or absent (the sim). */
function runCase(opt) {
  opt = opt || {};
  const heap = new Map(), mapped = [], faults = [];
  /* `hdepth` marks "inside a harness stub" (read64Any/write64/writeBytes are the
     sim's stand-ins for the prims); the page's own calls are the ones counted,
     the sim's internals are not. */
  let hdepth = 0, hdepthLook = false;
  const mapRange = (s, n) => {
    const start = A(s), end = start + A(n);
    mapped.push([start, end]);
    for (let a = start; a < end; a += 8n) if (!heap.has(a)) heap.set(a, 0n);
  };
  const isMapped = (a) => mapped.some(([s, e]) => a >= s && a < e);
  const DVB = new DataView(new ArrayBuffer(8));
  const qwordToDouble = (b) => { DVB.setBigUint64(0, b); return DVB.getFloat64(0); };
  const q = (a) => (heap.has(a) ? heap.get(a) : 0n);
  q.get = (k) => (new RegExp('[?&]' + k + '=1(?:&|$)').test((global.location && global.location.search) || '') ? '1' : null);

  const R = A('0x111a638e0');
  const XA = R + 0x150n, BND = 0x20000000n, HDR = 0x0400000004000000n;
  const DP0 = A('0x112307000');      /* the page's own document */
  const CEL0 = A('0x112200190');     /* its JSDocumentWrapper (in the window) */
  const SP0 = A('0x112400000');      /* the DocumentScope, o=0x20 (StyleScope.h) */
  const HBC = A('0x113000000');
  const ARRC = A('0x111a638a8');

  /* 192 plausible pointers ahead of the real scope: every one of them makes
     r39probe read a full 0x100-byte window (32 qwords) and come back empty. */
  const NOC = 192, NCAND = [];
  const CAND0 = A('0x112500000');
  for (let k = 0; k < NOC; k++) NCAND.push(CAND0 + A(k * 0x200));

  mapRange(XA - 0x20n, 0x40n);
  mapRange(ARRC - 0x10n, 0x50n);
  mapRange(HBC - 0x10n, 0x30n);
  mapRange(CEL0 - (CEL0 & 0xfffn), 0x1000n);
  mapRange(DP0, 0x9000n);
  mapRange(SP0 - 0x10n, 0x420n);
  mapRange(CAND0 - 0x200n, A(NOC * 0x200) + 0x400n);

  heap.set(XA - 0x08n, HDR);
  heap.set(XA - 0x10n, A('0x115999000'));
  heap.set(ARRC + 0x08n, XA);
  heap.set(ARRC, 0x2e07000000000024n);
  const winOK = () => heap.get(XA - 0x08n) === HDR;

  const rdAny = (a) => {
    if (hdepth++ === 0) counters.rd++;
    try {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    const v = q(a);
    if (a >= XA && a < XA + BND) return winOK() ? v : null;
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return null;
    return v;
    } finally { hdepth--; }
  };
  let grows = 0;
  const wrAny = (a, v) => {
    hdepth++;
    try {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT write 0x' + a.toString(16)); }
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : 0n;
    if (((hd >> 32n) & 0xffffffffn) === 0n) { grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true; }
    heap.set(a, v); return true;
    } finally { hdepth--; }
  };
  const wrWin = (a, v) => {
    hdepth++;
    try {
    if (a < XA || a >= XA + BND) return false;
    if (!winOK()) { grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true; }
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win write 0x' + a.toString(16)); }
    heap.set(a, v); return true;
    } finally { hdepth--; }
  };
  const wrBytes = (addr, bytes, off, len) => {
    hdepth++;
    try {
    if (off === undefined) off = 0;
    const start = addr - (addr & 7n);
    let v = rdAny(start);
    const b = [0, 0, 0, 0, 0, 0, 0, 0];
    for (let i = 0; i < 8; i++) b[i] = Number((v >> A(8 * i)) & 0xffn);
    if (len === undefined) len = bytes.length - off;
    for (let i = 0; i < len; i++) b[Number(addr - start) + i] = bytes[off + i];
    v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | A(b[i]);
    return (start >= XA && start < XA + BND) ? wrWin(start, v) : wrAny(start, v);
    } finally { hdepth--; }
  };
  const read64 = (a) => {
    hdepth++;
    try {
    if (a < XA || a >= XA + BND) return null;
    if (!winOK()) return null;
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win read 0x' + a.toString(16)); }
    return q(a);
    } finally { hdepth--; }
  };

  /* ---- the document and its cells ------------------------------------- */
  const doc0 = { styleSheets: { length: 2 }, __k: 'doc0' };
  heap.set(DP0 + 0x00n, 0n);
  heap.set(DP0 + 0x78n, DP0);              /* TreeScope marker */
  heap.set(CEL0 + 0x18n, DP0);             /* JSDOMWrapper::m_wrapped */
  const cells = new Map([['doc0', CEL0]]);

  /* the 192 empty candidates sit in DP0+0x100.., ahead of the scope slot */
  for (let k = 0; k < NOC; k++) heap.set(DP0 + 0x100n + A(k * 8), NCAND[k]);
  /* each candidate's window holds qwords that are neither dp nor R */
  for (let k = 0; k < NOC; k++)
    for (let o = 0; o < 0x100; o += 8) heap.set(NCAND[k] + A(o), 0n);

  const o0 = 0x20n;
  heap.set(DP0 + 0x800n, SP0);             /* Document::m_styleScope */
  heap.set(SP0 + o0, DP0);
  heap.set(SP0 + o0 + 0x08n, 0n);
  heap.set(SP0 + o0 + 0x10n, R);           /* m_resolver == R */
  heap.set(SP0 + o0 + 0x18n, A('0x113020000'));
  heap.set(SP0 + o0 + 0x20n, pack(3, 3));
  heap.set(SP0 + o0 + 0x28n, A('0x113030000'));
  heap.set(SP0 + o0 + 0x30n, pack(2, 2));
  heap.set(SP0 + o0 + 0x198n, 0x10101n);
  heap.set(SP0 + o0 + 0x1a0n, A('0x113040000'));
  heap.set(SP0 + o0 + 0x1a8n, A('0x113050000'));

  const marks = [], beacons = [];
  const counters = { push: 0, big: 0, num: 0, hex: 0, slice: 0, rd: 0 };

  global.window = {
    __R: R, __EV: A('0x1114c4ac8'), __H: doc0, __frames: [],
    addrof: (x) => (x === doc0 ? CEL0 : null)
  };
  global.document = doc0;
  global.ISOND = true;
  global.plret = true;
  global.PLTAG = 'nc46sim';
  global.location = { search: '?iso=1&scan=1' };
  global.C1 = new Proxy([null], {
    set(t, k, v) { if (k === '0') heap.set(HBC, cells.get(v && v.__k) || 0n); t[k] = v; return true; },
    get(t, k) { return t[k]; } });
  global.C2 = new Proxy([null], {
    set(t, k, v) { if (k === '0') heap.set(HBC, cells.get(v && v.__k) || 0n); t[k] = v; return true; },
    get(t, k) { return t[k]; } });
  global.HB = HBC; global.H2B = HBC;
  global.XA = XA; global.arrCell = ARRC; global.Barr = A('0x111c1a208');
  global.read64 = read64;
  global.write64 = wrWin;
  /* the fake butterfly as the page sees it: ARR's elements live at XA+8*i, and
     slice() copies them out of that memory (the nc46b batched reader). */
  global.ARR = {
    length: 4,
    slice: function (lo, hi) {
      counters.slice++;
      hdepth++;
      try {
        if (!winOK()) return [];
        const out = [];
        for (let i = lo; i < hi; i++) {
          const a = XA + A(i) * 8n;
          if (!isMapped(a)) { faults.push(a); throw new Error('FAULT slice 0x' + a.toString(16)); }
          out[out.length] = qwordToDouble(q(a));
        }
        return out;
      } finally { hdepth--; }
    }
  };
  global.F64S = new Float64Array(1);
  global.U32S = new Uint32Array(global.F64S.buffer);
  global.RGET = (obj, key) => (obj !== global.ARR ? Reflect.get(obj, key)
                               : (key === 'length' ? (winOK() ? 0x04000000 : 131073) : undefined));
  global.cMK = (n) => { marks[marks.length] = n; };
  global.beacon = (t, p) => { beacons[beacons.length] = [t, p]; };
  global.HEX = (v) => { counters.hex++; return (v === null || v === undefined) ? null : '0x' + v.toString(16); };
  global.read64Any = rdAny;
  global.write64Any = wrAny;
  global.writeBytes = wrBytes;
  let queued = null;
  global.setTimeout = (f) => { queued = f; return 1; };

  /* the pre-free ISO_FN, exactly what ?iso=1 builds at :966 (the page's own
     construction is exercised by the block-level check in case D). */
  if (opt.iso) {
    const ofs = [];
    for (let i = 0; i <= 0x4800; i += 8) ofs[i >> 3] = BigInt(i);
    const b64 = new BigUint64Array(1), b32 = new Uint32Array(b64.buffer);
    global.ISO_FN = { ofs, b64, b32,
                      slice: function (o, lo, hi) { return o.slice(lo, hi); } };
  } else delete global.ISO_FN;

  /* count the builtin entries the scan makes.  Only the block runs with the
     wrappers installed; the harness's own arrays are filled by index. */
  const realPush = Array.prototype.push, realBig = global.BigInt, realNum = global.Number;
  const wrapOn = (on) => {
    if (on) {
      Array.prototype.push = function () {
        if (!hdepth) counters.push++;
        return realPush.apply(this, arguments); };
      global.BigInt = function () {
        if (!hdepth) counters.big++;
        return realBig.apply(null, arguments); };
      global.Number = function () {
        if (!hdepth) counters.num++;
        return realNum.apply(null, arguments); };
    } else {
      Array.prototype.push = realPush; global.BigInt = realBig; global.Number = realNum;
    }
  };
  counters.hex = 0;
  wrapOn(true);
  try { (function () { eval(BLOCK); })(); } catch (e) { wrapOn(false); throw e; }
  wrapOn(false);
  if (typeof queued === 'function') queued();

  const payload = (re) => {
    for (let i = beacons.length - 1; i >= 0; i--)
      if (re.test(beacons[i][0])) { try { return JSON.parse(beacons[i][1]); } catch (e) { return null; } }
    return null;
  };
  const strip = (d) => (d === null || d === undefined) ? d
    : JSON.parse(JSON.stringify(d, (k, v) => (k === 'reads' ? undefined : v)));
  return {
    heap, R, XA, DP0, SP0, NOC, marks, counters, faults,
    q, grows: () => grows,
    rep0d: payload(/\/rep0d$/), rep1d: payload(/\/rep1d$/),
    rep1e: payload(/\/rep1e$/), rep2d: payload(/\/rep2d$/),
    recs: (d) => (d && d.recs) || [],
    allRecs: () => ((payload(/\/rep1d$/) || {}).recs || []).concat((payload(/\/rep1e$/) || {}).recs || []),
    json: () => JSON.stringify({ a: payload(/\/rep1d$/), b: payload(/\/rep1e$/), c: payload(/\/rep2d$/) })
  };
}

/* ---- A/B: zero builtin entries with ISO_FN, same record without it ------- */
{
  const iso = runCase({ iso: true });
  if (process.env.NC46DBG) console.log('DBG iso recs ' + JSON.stringify(iso.recs(iso.rep1d)));
  chk('A no fault', iso.faults.length === 0, iso.faults.map(String));
  chk('A the 192 candidates were all probed (np >= 192)',
      iso.rep1d && iso.recs(iso.rep1d)[0] && iso.recs(iso.rep1d)[0].np >= 192,
      iso.rep1d && iso.recs(iso.rep1d)[0] && iso.recs(iso.rep1d)[0].np);
  chk('A the probe used the batched window (rec.op stays 0 for in-window q)',
      iso.recs(iso.rep1d)[0] && iso.recs(iso.rep1d)[0].op === undefined,
      iso.recs(iso.rep1d)[0] && iso.recs(iso.rep1d)[0].op);
  chk('A the scan still patched the resolver behind them (p=1)',
      iso.rep1d && iso.rep1d.p === 1 && iso.q(iso.SP0 + 0x20n + 0x10n) === 0n, iso.rep1d && iso.rep1d.p);
  chk('A ZERO Array.prototype.push calls inside the block', iso.counters.push === 0, iso.counters);
  chk('A ZERO BigInt(...) calls inside the block', iso.counters.big === 0, iso.counters);
  chk('A ZERO Number(...) calls inside the block', iso.counters.num === 0, iso.counters);
  chk('B HEX is formatting only, bounded (< 40 calls)', iso.counters.hex > 0 && iso.counters.hex < 40,
      iso.counters.hex);

  const plain = runCase({});
  if (process.env.NC46DBG) console.log('DBG plain recs ' + JSON.stringify(plain.recs(plain.rep1d)));
  /* rec.op is the ONLY field that may differ: it counts the candidates that had
     to take the per-qword reader (present only when there is no slice). */
  const noop = (x) => x.replace(/,"op":\d+/g, '');
  chk('A the ISO_FN-free run makes the same record',
      noop(iso.json()) === noop(plain.json()),
      { iso: noop(iso.json()).slice(0, 200), plain: noop(plain.json()).slice(0, 200) });
  /* nc46b: the batched reader -- one slice entry per window instead of one
     Reflect.get per qword.  193 windows exist here (192 candidates + the
     document), so the slice count is small and the per-qword reader almost
     unused; without ISO_FN the record was built from 8 000+ single reads. */
  chk('A the window reader is batched (slice per window, not per qword)',
      iso.counters.slice > 0 && iso.counters.slice < 1000 && iso.counters.rd * 4 < plain.counters.rd,
      { iso: iso.counters, plain: plain.counters });
  chk('A every read the batch did NOT cover fell back (no lost reads)',
      noop(iso.json()) === noop(plain.json()));
  chk('C the pending group at o+0x198 was converted to 2,1,0',
      (iso.q(iso.SP0 + 0x20n + 0x198n) & 0xffffffn) === 0x0102n,
      iso.q(iso.SP0 + 0x20n + 0x198n).toString(16));
  chk('C window intact and never grown',
      iso.grows() === 0 && iso.q(iso.XA - 0x08n) === 0x0400000004000000n);
  chk('C markers rep0..y1 unchanged',
      iso.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') === 'rep0,rep1,rep2,y0,y1', iso.marks);
  chk('C the page document record carries its own counts',
      iso.recs(iso.rep1d)[0] && iso.recs(iso.rep1d)[0].nr === 0 && iso.recs(iso.rep1d)[0].nd === 1,
      iso.recs(iso.rep1d)[0] && [iso.recs(iso.rep1d)[0].nr, iso.recs(iso.rep1d)[0].nd]);
}

/* ---- D: structural invariants ------------------------------------------- */
{
  const hot = BLOCK.slice(BLOCK.indexOf('var r39cell='), BLOCK.indexOf('var r39mk='));
  for (const pat of ['r39t.push', 'r39a.push', 'r39dps.push', 'r39qw.push', 'w.push(',
                     'ev.mm.push', 'rec.mm.push', 'rec.shs.push', 'r39o.recs.push',
                     'r39recs.push', 'r39docs.push', 'r39deep.push'])
    chk('D no ' + pat + ' in the finder block', hot.indexOf(pat) < 0);
  for (const pat of ['w[i>>3]=rdq(', 'r39OF[', 'r39low(', 'r39S', 'r39qn'])
    chk('D the indexed/table form is present: ' + pat, hot.indexOf(pat) >= 0);
  chk('D the table and the pair are built pre-free in ISO_FN',
      SRC.indexOf('ISO_FN.ofs=isoOfs') > 0 && SRC.indexOf('ISO_FN.b64=isoB64') > 0 &&
      SRC.indexOf('ISO_FN={') > 0 && SRC.indexOf('ISO_FN.ofs=isoOfs') < SRC.indexOf('if(ISOND&&plret){'));
  chk('D the fallbacks exist (a bare block still runs)',
      /if\(!r39low\) r39low=function\(v\)\{ return Number\(v&0xffffffffn\); \};/.test(SRC) &&
      SRC.indexOf('if(!r39OF||!r39OF.length)') > 0);
  chk('D nc44/nc45 records are untouched (cs/ct/crc/dpw/sh/fc/nr/mm)',
      ['rec.cs=', 'rec.ct=', 'rec.crc=', "rec.dpw='pa'", 'rec.nsh=', 'ev.fc=',
       'rec.nr=', 'rec.mm='].every((p) => BLOCK.indexOf(p) > 0));
  chk('D nc44 HEX(null) guard still in the page', /r44rv===null/.test(SRC));
  /* nc46b: the read path, batched -- one slice entry per window */
  chk('D the slice reader is pre-bound pre-free and used by the block',
      SRC.indexOf('ISO_FN.slice=isoSl') > 0 && SRC.indexOf('var r39slice=') > 0 &&
      SRC.indexOf('r39chunk(') > 0 &&
      SRC.indexOf('ISO_FN.slice=isoSl') < SRC.indexOf('if(ISOND&&plret){'));
  chk('D no BigInt(number) left in the window bounds',
      SRC.indexOf('BigInt(nq*8)') < 0 && SRC.indexOf('BigInt(ew)') < 0);
  chk('D out-of-window candidates are capped, not retargeted in bulk',
      BLOCK.indexOf('ev.ow>8) continue;') > 0 && BLOCK.indexOf('ev.owv') > 0);
  chk('D nx is split into zeros and refusals', BLOCK.indexOf('ev.nx0') > 0 &&
      BLOCK.indexOf('ev.nxn') > 0);
  chk('D the skipped in-page candidates are named', BLOCK.indexOf('ev.ninv') > 0);
  chk('D the two DOM mitigations are opt-in and OFF by default',
      /var UNLINKOPT=false, BLANKOPT=false;/.test(SRC) &&
      /UNLINKOPT=\(q.get\('unlink'\)==='1'\)/.test(SRC) &&
      /BLANKOPT=\(q.get\('blank'\)==='1'\)/.test(SRC) &&
      SRC.indexOf("cMK('nounlink')") > 0 &&
      SRC.indexOf("cMK('unlinkx')") > 0 &&
      SRC.indexOf("cMK('blk')") > 0);
  chk('D nc49 pdet is opt-in, iso-only, and leaves #pD (pdet=1) / #pP+#pD (pdet=2) detached',
      /const PDET=\(q\.get\('pdet'\)==='1'&&q\.get\('iso'\)==='1'\);/.test(SRC) &&
      /const PDET2=\(q\.get\('pdet'\)==='2'&&q\.get\('iso'\)==='1'\);/.test(SRC) &&
      SRC.indexOf('if(!PDET&&!PDET2) P.appendChild(D);') > 0 &&
      SRC.indexOf('if(!PDET2) GCB.appendChild(P);') > 0 &&
      SRC.indexOf('if(!PDET&&!PDET2) GCB.appendChild(a); window.__preAnchor=a;') > 0 &&
      SRC.indexOf("beacon(RUNID+'/pdet'") > 0 &&
      SRC.indexOf('if(!PDET&&!PDET2) P.appendChild(D);') < SRC.indexOf('window.__P=P; window.__D=D;'));
  chk('D the default path is still one false test',
      SRC.indexOf('if(ISOND&&plret){') > 0 && SRC.indexOf('?raw=1') > 0);
  chk('D nc49 gckill reads the real VM (MarkedBlock blk+8 / precise -0x10), dedupes addresses, requires gnv===1 && vote>=2',
      SRC.indexOf('const gk8=a=>') > 0 &&
      SRC.indexOf('const gkRead=async a=>') > 0 &&
      SRC.indexOf("addr=phys+0x08n; src=o.src+':blk+8'") > 0 &&
      SRC.indexOf("addr=o.c-0x10n; src=o.src+':cell-0x10'") > 0 &&
      SRC.indexOf('if(gseen[ak]) continue;') > 0 &&
      SRC.indexOf("else if(gnv!==1 || gvmN<2){ gk.st='unproven'; gk.ok=false; }") > 0 &&
      SRC.indexOf('vm>0x100000000n && vm<0x200000000n') > 0 &&
      SRC.indexOf("gk.st='corrob-no-write'") < 0);
  chk('D nc49 gckill gates on header halves (q350), sane flag/shut, idempotent pre-frozen write, and readback',
      SRC.indexOf('const hdrOk=!!(typeof q350===\'bigint\' &&') > 0 &&
      SRC.indexOf("if(!hdrOk){ gk.st='badhdr'; }") > 0 &&
      SRC.indexOf("gk.sane=!!((flag===1 || flag===0) && shut===0);") > 0 &&
      SRC.indexOf("if(flag===0) gk.pre=true;") > 0 &&
      SRC.indexOf('writeBytes(gvb,[0],0,1)') > 0 &&
      SRC.indexOf("gk.ok=!!(w && q2!==null") > 0 &&
      SRC.indexOf("(q2&0xffn)===(q358&0xffn)") > 0);
  /* gckill now runs right after install and before the repair block/flush */
  chk('D nc49 gckill is emitted before the repair block and forced style flush',
      SRC.indexOf("cMK('postinst');") > 0 &&
      SRC.indexOf("cMK('postinst');") < SRC.indexOf("beacon(PLTAG+'/gckill'") &&
      SRC.indexOf("beacon(PLTAG+'/gckill'") < SRC.indexOf("if(ISOND&&plret){"));
  chk('D advisory #4 A-M1/A-M3: /nodes opt-in, __rep gated, y1 before /nodes',
      BLOCK.indexOf("if((PDET||PDET2)&&q.get('nodes')==='1')") > 0 &&
      BLOCK.indexOf("if(q.get('nodes')==='1') try{ window.__rep=") > 0 &&
      BLOCK.indexOf("setTimeout(function(){ cMK('y1'); }") > 0 &&
      BLOCK.indexOf("setTimeout(function(){ cMK('y1'); }") <
        BLOCK.indexOf("if((PDET||PDET2)&&q.get('nodes')==='1')"));
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
