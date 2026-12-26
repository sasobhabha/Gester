/* nc45 offline test: the Guava (24A437) Scope-finder result merged onto the
   nc44 page (HEAD dbccd7b).

   Source of the cases: RESEARCH.md §3.3.1 and the development-only Scope
   finder evidence (the 9/9 test of page-next-untested.html).  The Guava
   harness is adapted to the MERGED page:

     * the merged block keeps nc44's two-pass structure (pass 1 = 0x1000,
       deep pass = 0x4000 under /rep1e), so a record is read from /rep1d OR
       /rep1e (the nc42/nc44 tests do the same) instead of assuming the
       Guava page's single scan;
     * Guava's per-candidate /scd<k> beacon does not exist on this page; the
       same evidence is `rec.fc` (first non-inside candidate) and `rec.shs`,
       which is what the parent asked the merged page to record;
     * the fault model is test_nc44's: an address outside the mapped set
       throws and is recorded, an in-window read needs the fake
       IndexingHeader at XA-8, and a BELOW/OUTSIDE-window read is a retarget
       read that only works when the qword at a-8 has a non-zero high half.
       That is exactly why Guava's wrapper cells (outside the 512 MiB window)
       could not report their JSType.

   Cases:
     A  wrapper cell OUTSIDE the window: header read refused (no fault), the
        m_wrapped value at +0x18 is accepted, the real scope at o=0x20 is
        found BEHIND an earlier non-R candidate, resolver zeroed, pending
        group converted, interior false positive refused.
     B  addrof null -> an out-of-window CARRIER value is kept as the cell
        candidate (nc45 (a)/(b)) and the Document is still found.
     C  the raw-double scan (?raw=1) reaches the same scope and reports
        rm='raw'; the read64Any fallback owns the record when it does not.
     D  a shadow-tree Scope (m_shadowRoot != 0, resolver R) reached through
        the host element -> shadowRoot -> addrof -> m_wrapped route is
        patched (sig='s') when no document scope was patched.
     E  no fault anywhere and nothing written inside a Document except the
        triple/resolver + pending group.

   Run: node tests/test_nc45_merged.js [page.html]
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
const DV = new DataView(new ArrayBuffer(8));
const bitsOf = (n) => { DV.setFloat64(0, n); return DV.getBigUint64(0); };
const numOf = (b) => { DV.setBigUint64(0, b); return DV.getFloat64(0); };

function runCase(opt) {
  opt = opt || {};
  const heap = new Map();
  const mapped = [];
  const faults = [];
  const reads = [];
  const mapRange = (s, n) => {
    const start = A(s), end = start + A(n);
    mapped.push([start, end]);
    for (let a = start; a < end; a += 8n) if (!heap.has(a)) heap.set(a, 0n);
  };
  const isMapped = (a) => mapped.some(([s, e]) => a >= s && a < e);
  const q = (a) => (heap.has(a) ? heap.get(a) : 0n);
  q.get = (k) => (new RegExp('[?&]' + k + '=1(?:&|$)').test((global.location && global.location.search) || '') ? '1' : null);

  const R = A('0x111a638e0');
  const XA = R + 0x150n, BND = 0x100000000n, HDR = 0x2000000020000000n;
  const DP0 = A('0x112307000');     /* the page's own document (IN the window) */
  const CEL0 = A('0x101000000');    /* Guava scope4: the wrapper is OUTSIDE the window */
  const SP0 = A('0x112400000');     /* its DocumentScope (m_document at o=0x20) */
  const DP1 = A('0x112317000');     /* a frame document with a LIVE resolver */
  const SP1 = A('0x112500000');
  const DP2 = A('0x112327000');     /* a document whose only "scope" is interior */
  const CEL2 = A('0x13e194190');    /* outside the window too (carrier case) */
  const HBC = A('0x113000000'), HBC2 = A('0x113001000');
  const ARRC = A('0x111a638a8');
  const EVC = A('0x1114c4ac8');
  const FSP = A('0x112600000');     /* the earlier false candidate (res not R) */

  mapRange(XA - 0x20n, 0x40n);
  mapRange(ARRC - 0x10n, 0x50n);
  mapRange(HBC - 0x10n, 0x30n);
  mapRange(HBC2 - 0x10n, 0x30n);
  mapRange(CEL0 - (CEL0 & 0xfffn), 0x1000n);   /* mapped: it just has no header */
  mapRange(CEL2 - (CEL2 & 0xfffn), 0x1000n);
  mapRange(DP0, 0x9000n);
  mapRange(SP0 - 0x10n, 0x420n);
  mapRange(DP1, 0x2000n);
  mapRange(SP1 - 0x10n, 0x420n);
  mapRange(DP2, 0x2000n);
  mapRange(FSP - 0x10n, 0x120n);
  for (const b of ['0x113020000', '0x113030000', '0x113040000', '0x113050000',
                   '0x113060000', '0x113070000', '0x113090000', '0x1130a0000'])
    mapRange(b, 0x100n);

  /* the window: header + ARR.butterfly */
  heap.set(XA - 0x08n, HDR);
  heap.set(XA - 0x10n, A('0x115999000'));
  heap.set(XA - 0x18n, A('0x115999000'));
  heap.set(ARRC + 0x08n, XA);
  heap.set(ARRC, 0x2e07000000000024n);
  const winOK = () => heap.get(XA - 0x08n) === HDR;

  const rdAny = (a) => {
    reads.push(a);
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    const v = q(a);
    if (a >= XA && a < XA + BND) return winOK() ? v : null;   /* in-window */
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;     /* retarget */
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return null;
    return v;
  };
  let grows = 0;
  const wrAny = (a, v) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT write 0x' + a.toString(16)); }
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : 0n;
    if (((hd >> 32n) & 0xffffffffn) === 0n) { grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true; }
    heap.set(a, v); return true;
  };
  const wrWin = (a, v) => {
    if (a < XA || a >= XA + BND) return false;
    if (!winOK()) { grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true; }
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win write 0x' + a.toString(16)); }
    heap.set(a, v); return true;
  };
  const wrBytes = (addr, bytes, off, len) => {
    if (off === undefined) off = 0;
    const start = addr - (addr & 7n);
    let v = rdAny(start);
    const b = [];
    for (let i = 0; i < 8; i++) b.push(Number((v >> BigInt(8 * i)) & 0xffn));
    if (len === undefined) len = bytes.length - off;
    for (let i = 0; i < len; i++) b[Number(addr - start) + i] = bytes[off + i];
    v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
    return (start >= XA && start < XA + BND) ? wrWin(start, v) : wrAny(start, v);
  };
  const read64 = (a) => {
    if (a < XA || a >= XA + BND) return null;
    if (!winOK()) return null;
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win read 0x' + a.toString(16)); }
    return q(a);
  };

  /* ---- documents ------------------------------------------------------- */
  const cells = new Map();
  const mkdoc = (key, cell, dp, n) => {
    const d = { styleSheets: { length: n === undefined ? 1 : n }, __k: key };
    cells.set(key, cell);
    heap.set(dp + 0x00n, 0n);
    heap.set(dp + 0x78n, dp);         /* the TreeScope marker nc44 validates with */
    return d;
  };
  const doc0 = mkdoc('doc0', CEL0, DP0, 2);
  const doc1 = mkdoc('doc1', A('0x13f194190'), DP1, 0);   /* scan finds nothing for it */
  const doc2 = mkdoc('doc2', CEL2, DP2, 1);
  mapRange(A('0x13f194190') - 0x200n, 0x400n);

  /* A: the wrapper cell is OUTSIDE the window.  Its JSType byte cannot be
     read (the qword at CEL0-8 has a zero high half -> the retarget read is
     refused, as Guava measured), while the read at CEL0+0x18 works because
     the qword at CEL0+0x10 is header-like (Guava w10 = 0x1eb1e5dc8). */
  heap.set(CEL0 - 0x08n, 0n);
  heap.set(CEL0 + 0x10n, A('0x1eb1e5dc8'));
  heap.set(CEL0 + 0x18n, DP0);            /* JSDOMWrapper::m_wrapped */
  heap.set(CEL2 - 0x08n, 0n);
  heap.set(CEL2 + 0x10n, A('0x1eb1e5dc8'));
  heap.set(CEL2 + 0x18n, DP2);

  /* A: an earlier NON-inside candidate with a live, non-R resolver, seen
     BEFORE the real scope (docoff 0x100).  Guava page-fix-roll4 stopped
     here; page-next/this page must keep scanning. */
  heap.set(DP0 + 0x100n, FSP);
  heap.set(FSP + 0x10n, DP0);             /* m_document at o=0x10 */
  heap.set(FSP + 0x18n, 0n);
  heap.set(FSP + 0x20n, A('0x113070000'));/* a live resolver, not R */

  /* a second scope FAR from the document (400 MB): the raw pass's near guard
     must skip it and the read64Any fallback must still find it (C3). */
  const SPFAR = A('0x12b400000');
  if (opt.farScope) {
    mapRange(SPFAR - 0x10n, 0x420n);
    heap.set(DP0 + 0x900n, SPFAR);
    heap.set(SPFAR + 0x18n, DP0);
    heap.set(SPFAR + 0x20n, 0n);
    heap.set(SPFAR + 0x28n, R);
    heap.set(SPFAR + 0x30n, A('0x113020000'));
    heap.set(SPFAR + 0x38n, pack(3, 3));
    heap.set(SPFAR + 0x40n, A('0x113030000'));
    heap.set(SPFAR + 0x48n, pack(2, 2));
    heap.set(SPFAR + 0xb0n, 0x10100n);
    heap.set(SPFAR + 0xb8n, A('0x113040000'));
    heap.set(SPFAR + 0xc0n, A('0x113050000'));
  }
  /* the real DocumentScope: m_document at o=0x20 (Guava's hypothesis), the
     resolver right behind it, Vector pairs after. */
  const o0 = 0x20n;
  if (!opt.noDocScope) heap.set(DP0 + 0x800n, SP0);   /* Document::m_styleScope */
  heap.set(SP0 + o0, DP0);
  heap.set(SP0 + o0 + 0x08n, 0n);
  heap.set(SP0 + o0 + 0x10n, R);
  heap.set(SP0 + o0 + 0x18n, A('0x113020000'));
  heap.set(SP0 + o0 + 0x20n, pack(3, 3));
  heap.set(SP0 + o0 + 0x28n, A('0x113030000'));
  heap.set(SP0 + o0 + 0x30n, pack(2, 2));
  /* Guava's pending group position: q+0x198, far outside o+0x90..o+0x110 */
  heap.set(SP0 + o0 + 0x198n, 0x10101n);
  heap.set(SP0 + o0 + 0x1a0n, A('0x113040000'));
  heap.set(SP0 + o0 + 0x1a8n, A('0x113050000'));

  /* a live resolver in another document: reported, never written */
  heap.set(DP1 + 0x300n, SP1);
  heap.set(SP1 + o0, DP1);
  heap.set(SP1 + o0 + 0x08n, 0n);
  heap.set(SP1 + o0 + 0x10n, A('0x113060000'));
  heap.set(SP1 + o0 + 0x18n, A('0x113020000'));
  heap.set(SP1 + o0 + 0x20n, pack(3, 3));
  heap.set(SP1 + o0 + 0x28n, A('0x113030000'));
  heap.set(SP1 + o0 + 0x30n, pack(2, 2));

  /* the interior false positive nc41ba reported: q = DP2+0x70 with o=8 */
  heap.set(DP2 + 0x68n, DP2 + 0x70n);
  heap.set(DP2 + 0x78n, DP2);
  heap.set(DP2 + 0x80n, 0n);
  heap.set(DP2 + 0x88n, 0n);
  heap.set(DP2 + 0x90n, pack(1, 1));
  heap.set(DP2 + 0x98n, 0n);
  heap.set(DP2 + 0xa0n, pack(1, 1));

  /* D: a shadow-tree scope, only reachable through a shadow root */
  const HOSTCELL = A('0x113100190'), HOSTN = A('0x113200000');
  const SRCELL = A('0x113300190'), SRN = A('0x113400000');
  const SPS = A('0x113500000'), SPSO = 0x18n;
  const host = { __k: 'host', shadowRoot: { __k: 'sr' } };
  cells.set('host', HOSTCELL);
  cells.set('sr', SRCELL);
  mapRange(HOSTCELL - 0x10n, 0x40n);
  mapRange(SRCELL - 0x10n, 0x40n);
  mapRange(SRN, 0x400n);
  mapRange(SPS - 0x10n, 0x420n);
  heap.set(SRCELL + 0x18n, SRN);        /* the shadow root wrapper's m_wrapped */
  heap.set(SRN + 0x40n, SPS);           /* ShadowRoot::m_styleScope */
  heap.set(SPS + SPSO, DP0);            /* m_document */
  heap.set(SPS + SPSO + 0x08n, SRN);    /* m_shadowRoot == this ShadowRoot* */
  heap.set(SPS + SPSO + 0x10n, R);      /* m_resolver == R */
  heap.set(SPS + SPSO + 0x18n, A('0x113020000'));
  heap.set(SPS + SPSO + 0x20n, pack(3, 3));
  heap.set(SPS + SPSO + 0x28n, A('0x113030000'));
  heap.set(SPS + SPSO + 0x30n, pack(2, 2));
  heap.set(SPS + SPSO + 0x198n, 0x10100n);
  heap.set(SPS + SPSO + 0x1a0n, A('0x1130a0000'));
  heap.set(SPS + SPSO + 0x1a8n, A('0x113090000'));

  const marks = [], beacons = [];
  global.window = {
    __R: opt.noR ? null : R, __EV: EVC, __H: doc0, __frames: [],
    addrof: (x) => {
      if (opt.shadow && x === host.shadowRoot) return SRCELL;
      if (x === doc0) return opt.noAddrof0 ? null : CEL0;
      if (x === doc1) return CEL2;          /* its own cell; scan finds nothing */
      if (x === doc2) return opt.noAddrof2 ? null : CEL2;
      return null;
    }
  };
  global.document = doc0;
  if (opt.shadow) doc0.querySelectorAll = () => [host];
  global.ISOND = true;
  global.plret = true;
  global.PLTAG = 'nc45sim';
  global.location = { search: opt.raw ? '?iso=1&raw=1&scan=1' : '?iso=1&scan=1' };
  let c1val = null;
  global.C1 = new Proxy([null], {
    set(t, k, v) { if (k === '0') { c1val = v; heap.set(HBC, cells.get(v && v.__k) || 0n); } t[k] = v; return true; },
    get(t, k) { return t[k]; } });
  global.C2 = new Proxy([null], {
    set(t, k, v) { if (k === '0') heap.set(HBC2, cells.get(v && v.__k) || 0n); t[k] = v; return true; },
    get(t, k) { return t[k]; } });
  global.HB = HBC; global.H2B = HBC2;
  global.XA = XA; global.arrCell = ARRC; global.Barr = A('0x111c1a208');
  global.read64 = read64;
  global.write64 = wrWin;
  global.ARR = { length: 4 };
  global.F64S = new Float64Array(1);
  global.U32S = new Uint32Array(global.F64S.buffer);
  global.RGET = (obj, key) => {
    if (obj !== global.ARR) return Reflect.get(obj, key);
    if (key === 'length') return winOK() ? 0x20000000 : 131073;
    if (typeof key !== 'number' || !opt.raw) return undefined;
    const a = XA + BigInt(key) * 8n;
    if (!isMapped(a)) { faults.push('raw:' + a.toString(16)); throw new Error('FAULT raw 0x' + a.toString(16)); }
    global.U32S[0] = Number(q(a) & 0xffffffffn);
    global.U32S[1] = Number(q(a) >> 32n);
    return global.F64S[0];
  };
  global.bitsOf = bitsOf;
  global.cMK = (n) => marks.push(n);
  global.beacon = (t, p) => beacons.push([t, p]);
  global.HEX = (v) => (v === null || v === undefined) ? null : '0x' + v.toString(16);
  global.read64Any = rdAny;
  global.write64Any = wrAny;
  global.writeBytes = wrBytes;
  let queued = null;
  global.setTimeout = (f) => { queued = f; return 1; };

  (function () { eval(BLOCK); })();
  if (typeof queued === 'function') queued();

  const payload = (re) => {
    for (let i = beacons.length - 1; i >= 0; i--)
      if (re.test(beacons[i][0])) { try { return JSON.parse(beacons[i][1]); } catch (e) { return null; } }
    return null;
  };
  const rep1d = payload(/\/rep1d$/), rep1e = payload(/\/rep1e$/);
  const recsOf = (d) => (d && d.recs) || [];
  const allRecs = () => recsOf(rep1d).concat(recsOf(rep1e));
  return {
    heap, R, XA, DP0, SP0, CEL0, DP1, SP1, DP2, FSP, SPS, marks, beacons, faults,
    reads, q, grows: () => grows,
    rep0d: payload(/\/rep0d$/), rep1d, rep1e,
    rep1s: payload(/\/rep1s$/), rep2d: payload(/\/rep2d$/),
    rec: (i) => allRecs().find((x) => x.i === i) || null,
    anyRec: (pred) => allRecs().find(pred) || null
  };
}
const C = (x) => A(x);

/* ---- A: wrapper outside the window, real scope behind a false candidate -- */
{
  const c = runCase({});
  chk('A no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  chk('A the window was never grown', c.grows() === 0);
  const r = c.rec(0);
  chk('A the out-of-window cell was kept and its type refusal recorded',
      r && r.cr === '0x101000000' && r.ct && /ad\/0x101000000\/-1/.test(r.ct.join(' ')), r);
  chk('A the Document came from m_wrapped at +0x18 (cs=adf)',
      r && r.cs === 'adf' && r.wo === 0x18, r);
  chk('A the real scope at o=0x20 was found behind the false candidate',
      r && r.sig === 'd' && r.o === 0x20 && r.mo === 0x800, r);
  chk('A the false earlier candidate is reported, not patched',
      c.q(c.FSP + 0x20n) === 0x113070000n && c.q(c.DP0 + 0x800n) === c.SP0);
  chk('A resolver zeroed', c.q(c.SP0 + 0x20n + 0x10n) === 0n);
  chk('A the pending group at o+0x198 was converted to 2,1,0',
      (c.q(c.SP0 + 0x20n + 0x198n) & 0xffffffn) === 0x0102n, c.q(c.SP0 + 0x20n + 0x198n).toString(16));
  chk('A interior false positive refused (nothing written in DP2)',
      c.q(c.DP2 + 0x88n) === 0n && c.q(c.DP2 + 0x90n) === pack(1, 1));
  chk('A rep1d p=1 and rep2d p=1', c.rep1d && c.rep1d.p === 1 && c.rep2d && c.rep2d.p === 1,
      [c.rep1d && c.rep1d.p, c.rep2d && c.rep2d.p]);
  chk('A the forced flush ran on the patched document (fl=2)', c.rep2d && c.rep2d.fl === 2, c.rep2d);
  chk('A markers rep0,rep1,rep2,y0,y1',
      c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') === 'rep0,rep1,rep2,y0,y1', c.marks);
  chk('A rec.fc names the first non-inside candidate', r && r.fc && r.fc.q === '0x112600000',
      r && r.fc);
  chk('A the wrapper cell header was read and refused (no write to it)',
      c.q(c.CEL0 + 0x18n) === c.DP0 && c.q(c.CEL0) === 0n);
}

/* ---- B: addrof null -> an out-of-window carrier cell is still a candidate -- */
{
  const c = runCase({ noAddrof0: true, noAddrof2: true });
  chk('B no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  const r = c.anyRec((x) => x.i === 0);
  chk('B the carrier value became the cell candidate', r && r.crc && /^c1\/0x101000000$/.test(r.crc), r);
  chk('B the Document came from m_wrapped (cs=adf)', r && r.cs === 'adf' && r.wo === 0x18, r);
  chk('B the scope was patched', c.rep2d && c.rep2d.p >= 1 &&
      c.q(c.SP0 + 0x20n + 0x10n) === 0n);
}

/* ---- C: the raw-double scan reaches the same scope ---------------------- */
{
  const c = runCase({ raw: true });
  chk('C no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  const r = c.rec(0);
  chk('C the raw reader ran and is named (rm=raw)', r && r.rm === 'raw', r && r.rm);
  chk('C the raw pass scanned and hit (rec.ra > 0, no fallback)', r && r.ra > 0 &&
      r.fb === undefined, r && [r.ra, r.fb]);
  chk('C the scope was patched by the raw pass (sig=d, o=0x20, mo=0x800)',
      r && r.sig === 'd' && r.o === 0x20 && r.mo === 0x800 &&
      c.q(c.SP0 + 0x20n + 0x10n) === 0n, r);
  chk('C the pending group was converted by the raw pass too',
      (c.q(c.SP0 + 0x20n + 0x198n) & 0xffffffn) === 0x0102n);
  chk('C window intact and never grown', c.grows() === 0 && c.q(c.XA - 0x08n) === 0x2000000020000000n);
}
/* C2: with the raw reader disabled (default) the record says rm=any */
{
  const c = runCase({});
  const r = c.rec(0);
  chk('C2 default is the proven read64Any path (rm=any, no raw counters)',
      r && r.rm === 'any' && r.ra === undefined && r.fb === undefined, r && [r.rm, r.ra]);
}
/* C3: the raw pass's near guard skips a scope 400 MB away; the read64Any
   fallback still patches it, and the record says so (fb=1). */
{
  const c = runCase({ raw: true, farScope: true, noDocScope: true });
  chk('C3 no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  const r = c.anyRec((x) => x.i === 0 || x.i === 100);
  chk('C3 the raw pass fell back (fb=1) and named the far candidate', r && r.fb === 1 &&
      r.rfc && r.rfc.q, r && [r.fb, r.rfc]);
  chk('C3 the far scope was patched by the fallback',
      c.q(0x12b400028n) === 0n && c.rep1d && c.rep1d.p === 1,
      [c.q(0x12b400028n).toString(16), c.rep1d && c.rep1d.p]);
  chk('C3 window intact and never grown', c.grows() === 0 && c.q(c.XA - 0x08n) === 0x2000000020000000n);
}

/* ---- D: a shadow-tree scope is patched when no document scope was ------- */
{
  const c = runCase({ shadow: true, noDocScope: true, noAddrof0: true, noAddrof2: true });
  chk('D no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  chk('D the document scan found no scope holding R (p is the shadow patch)',
      c.rep1d && c.rep1d.p === 0 &&
      c.rep1s && c.rep1s.p === 1 &&
      c.rep1s.shd && c.rep1s.shd.patched === 1, c.rep1s && [c.rep1s.p, c.rep1s.shd]);
  chk('D the shadow scope is named (sr/q/so)',
      c.rep1s.shd.recs.some((x) => x.q === '0x113500000' && x.so === 0x40 &&
                                       x.sr === '0x113400000'));
  chk('D the shadow resolver zeroed', c.q(c.SPS + 0x18n + 0x10n) === 0n);
  chk('D m_shadowRoot untouched', c.q(c.SPS + 0x18n + 0x08n) === 0x113400000n);
  chk('D rep2d.sh=1 and the flush ran', c.rep2d && c.rep2d.sh === 1 && c.rep2d.fl === 2, c.rep2d);
}
/* D2: no shadow roots -> nothing happens, no fault */
{
  const c = runCase({});
  chk('D2 no shadow roots, no shadow record',
      c.rep1s && c.rep1s.shd === null && c.rep1s.sh2 && c.rep1s.sh2.reg === 0,
      c.rep1s);
}

/* ---- G: window.__R absent -> the scan is a no-op, no write, no fault ----- */
{
  const c = runCase({ noR: true });
  chk('G no fault', c.faults.length === 0, c.faults.map((a) => String(a)));
  chk('G nothing was patched (p=0)', c.rep2d && c.rep2d.p === 0, c.rep2d);
  chk('G the stale resolver is still there', c.q(c.SP0 + 0x20n + 0x10n) === c.R);
  chk('G markers still rep0..y1',
      c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') === 'rep0,rep1,rep2,y0,y1', c.marks);
}

/* ---- E: nothing but the resolver/triple/pending group is ever written ---- */
{
  for (const opt of [{}, { raw: true }, { noAddrof0: true, noAddrof2: true }]) {
    const c = runCase(opt);
    chk('E no fault ' + JSON.stringify(opt), c.faults.length === 0,
        c.faults.map((a) => String(a)));
    chk('E the Document was not written ' + JSON.stringify(opt),
        c.q(c.DP0 + 0x78n) === c.DP0 && c.q(c.DP2 + 0x78n) === c.DP2);
  }
}

/* ---- F: the static merge invariants ------------------------------------- */
{
  chk('F the nc44 HEX(null) guard is still in the page',
      /r44rv===null/.test(SRC) && SRC.indexOf('v:HEX(read64(arrCell+0x08n))') < 0);
  chk('F the nc44 markers and __rep exposure are still in the page',
      SRC.indexOf("cMK('rep0')") > 0 &&
      SRC.indexOf('window.__rep={p:r39patched') > 0);
  chk('F window.__rep carries the shadow result',
      /sh:\(r39shd\?r39shd\.patched:0\)/.test(SRC));
  chk('F the default path is still one false test',
      SRC.indexOf('if(ISOND&&plret){') > 0 && SRC.indexOf('?raw=1') > 0);
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
