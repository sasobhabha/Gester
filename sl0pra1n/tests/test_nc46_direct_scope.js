/* nc46c offline test: the DIRECT Scope route (RESEARCH.md §2.3.3).

   The 0x4000-byte scan is retired as the default (?scan=1 is now the opt-in
   fallback).  This build lays the chain out flat, so a document's Style::Scope
   is three reads from the Document pointer, and the write is the engine's own
   clearResolver() minus the refcount release:

       ds = *(dp + 0x5e8)                 Document::m_styleScope (UniqueRef)
       *(ds + 0x18) == dp                 Scope::m_document
       *(ds + 0x20) == 0                  Scope::m_shadowRoot (0 = DocumentScope)
       *(ds + 0x28)                        Scope::m_resolver  <- zeroed
       *(res + 0x20) -> RuleSet, +0xa8 buffer / +0xb0 high u32 = size
                                          (buffer == ruleSet+0xb8 while size<=1)

   and for every shadow root (the crash is a SHADOW scope's :host vector):

       srn = *(*(addrof(host.shadowRoot) + 0x18))   ShadowRoot*
       sc  = *(srn + 0xf8)                          ShadowRoot::m_styleScope
       *(sc + 0x18) == *(srn + 0x78) && *(sc + 0x20) == srn   -> zero *(sc+0x28)

   Cases:
     A  the document scope: 3 reads, m_resolver zeroed, p=1, NO scan
        (the record says why='direct' and no scan counters exist);
     B  m_document mismatch -> 'bad18', nothing written, no fault;
     C  a scope outside the fake window -> refused, nothing written, no fault;
     D  a shadow scope at ShadowRoot+0xf8 -> verified triple -> zeroed, and
        its record names sr/sc/res;
     E  the health probe (RuleSet buffer == ruleSet+0xb8) is reported.

   Run: node tests/test_nc46_direct_scope.js [page.html]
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

let bad = 0, ncase = 0;
const chk = (name, v, extra) => {
  ncase++;
  console.log((v ? 'ok   ' : 'FAIL ') + name + (v || extra === undefined ? '' : '  ' + JSON.stringify(extra)));
  if (!v) bad++;
};

function runCase(opt) {
  opt = opt || {};
  const heap = new Map(), mapped = [], faults = [];
  const mapRange = (s, n) => {
    const start = A(s), end = start + A(n);
    mapped.push([start, end]);
    for (let a = start; a < end; a += 8n) if (!heap.has(a)) heap.set(a, 0n);
  };
  const isMapped = (a) => mapped.some(([s, e]) => a >= s && a < e);
  const q = (a) => (heap.has(a) ? heap.get(a) : 0n);
  q.get = (k) => (new RegExp('[?&]' + k + '=1(?:&|$)').test((global.location && global.location.search) || '') ? '1' : null);

  const R = A('0x111a638e0');
  const XA = R + 0x150n, BND = 0x20000000n, HDR = 0x0400000004000000n;
  const DP0 = A('0x112307000');      /* the page's own document */
  const CEL0 = A('0x112200190');
  const DS = A('0x112400000');       /* DocumentScope */
  const RS = A('0x112500000');       /* the Resolver's RuleSet */
  const ARRC = A('0x111a638a8'), HBC = A('0x113000000');

  mapRange(XA - 0x20n, 0x40n);
  mapRange(ARRC - 0x10n, 0x50n);
  mapRange(HBC - 0x10n, 0x30n);
  mapRange(CEL0 - (CEL0 & 0xfffn), 0x1000n);
  mapRange(DP0, 0x1000n);
  mapRange(DS, 0x1000n);
  mapRange(R, 0x1a0n);
  mapRange(RS, 0x400n);

  heap.set(XA - 0x08n, HDR);
  heap.set(XA - 0x10n, A('0x115999000'));
  heap.set(ARRC + 0x08n, XA);
  heap.set(ARRC, 0x2e07000000000024n);            /* so arrCell+8 reads as a JSArray */
  heap.set(R - 0x08n, A('0x1eb1e5dc8'));          /* R is BELOW XA: a retarget read needs
                                                     a header-shaped qword at a-8 */
  heap.set(R + 0x18n, A('0x1eb1e5dc8'));          /* ...R+0x20 (m_ruleSets) rides on it */
  const winOK = () => heap.get(XA - 0x08n) === HDR;

  const rdAny = (a) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    const v = q(a);
    if (a >= XA && a < XA + BND) return winOK() ? v : null;
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return null;
    return v;
  };
  const wrWin = (a, v) => {
    if (a < XA || a >= XA + BND) return false;     /* the window writer only */
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win write 0x' + a.toString(16)); }
    heap.set(a, v); return true;
  };
  /* write64Any: like JSC's inline element-0 store, it only lands when the
     qword at a-8 is a plausible IndexingHeader (publicLength and vectorLength
     both non-zero); otherwise it refuses (and must not grow anything).  nc48b's
     header-temp writer deliberately relies on this: scope+0x18 is m_document (a
     pointer) and scope+0x20 can be made a temp HDR. */
  const wrAny = (a, v) => {
    if (!isMapped(a)) { faults.push('any:' + a.toString(16)); return false; }
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n || (hd & 0xffffffffn) === 0n) {
      faults.push('anyhdr:' + a.toString(16)); return false;
    }
    heap.set(a, v); return true;
  };

  /* nc47b: d.doctype must never be read -- its wrapper does not exist yet, so
     the getter builds a JSDocumentType through hostFunctionStub, i.e. the
     nc45a/nc46ba/nc47b PAC class over the damaged heap. */
  let doctypeRead = false, headRead = false;
  const doc0 = { styleSheets: { length: 2 }, __k: 'doc0',
                 get doctype() { doctypeRead = true; return null; },
                 get head() { headRead = true; return null; } };
  heap.set(CEL0 + 0x18n, DP0);
  if (opt.wrapHdr) {
    heap.set(A('0x112200000'), opt.wrapMh);
    heap.set(A('0x112200008'), opt.gvm);
    heap.set(A('0x112200010'), A('0x112220000'));
  }
  if (opt.dsHdr) heap.set(DS + 0x08n, opt.gvm);
  heap.set(DP0 + 0x5e8n, DS);
  if (opt.lowScope) {                             /* move the scope out of band */
    const LD = A('0x111a00000');
    mapRange(LD - 0x10n, 0x100n);
    heap.set(LD + 0x10n, A('0x1eb1e5dc8'));
    heap.set(LD + 0x18n, DP0);
    heap.set(LD + 0x20n, A('0x1eb1e5dc8'));
    heap.set(LD + 0x28n, R);
    heap.set(DP0 + 0x5e8n, LD);
    opt = Object.assign({}, opt, { DSov: LD });
  }
  heap.set(DS + 0x18n, opt.bad18 ? A('0x123456000') : DP0);
  heap.set(DS + 0x20n, 0n);
  heap.set(DS + 0x28n, R);
  /* nc48 G: the nc48a shape -- the DocumentScope itself BELOW the E5 window and
     its m_shadowRoot == 0, so *(ds+0x28)'s own header qword is 0 and the plain
     retarget read is refused.  The interior window (butterfly := ds+0x20, header
     = ds+0x18 = the verified Document*) is the only way in. */
  const DSLOW = A('0x111a00000');
  if (opt.lowDoc) {
    /* D8b: the whole Scope (>= 0x168 bytes) -- the defuse's temp window now
       reads/writes ds+0x150/0x158 as well as ds+0x28 */
    mapRange(DSLOW - 0x20n, 0x200n);
    heap.set(DSLOW + 0x10n, A('0x1eb1e5dc8'));    /* header for the ds+0x18 read */
    heap.set(DSLOW + 0x18n, DP0);
    heap.set(DSLOW + 0x20n, 0n);                  /* m_shadowRoot: the fatal zero */
    heap.set(DSLOW + 0x28n, R);
    heap.set(DP0 + 0x5e8n, DSLOW);
    opt = Object.assign({}, opt, { DSov: DSLOW });
  }
  /* the resolver chain: res+0x20 -> RuleSet, +0xa8 buffer == rs+0xb8, size 1 */
  heap.set(R + 0x20n, RS);
  heap.set(RS + 0xa8n, RS + 0xb8n);
  heap.set(RS + 0xb0n, A('0x0000000100000001'));   /* cap 1 | size 1 */

  /* D: a shadow root + its scope */
  const host = { __k: 'host', shadowRoot: { __k: 'sr' } };
  const SRCELL = A('0x113300190'), SRN = A('0x112600000'), SC = A('0x112700000');
  mapRange(SRCELL - 0x10n, 0x40n);
  mapRange(SRN, 0x400n);
  mapRange(SC, 0x200n);
  heap.set(SRCELL + 0x18n, SRN);
  heap.set(SRN + 0x78n, DP0);                       /* ShadowRoot+0x78 = Document* */
  heap.set(SRN + 0xf8n, SC);                        /* ShadowRoot+0xf8 = Scope* */
  heap.set(SC + 0x18n, opt.shadowBad ? A('0x123456000') : DP0);
  heap.set(SC + 0x20n, SRN);
  heap.set(SC + 0x28n, R);

  const marks = [], beacons = [];
  /* nc48: ARR's butterfly, as set by retarget()/restorePtr() -- the interior
     window the direct route uses for a DocumentScope (m_shadowRoot == 0 makes the
     field's own header qword zero, so the plain retarget read is refused). */
  let B = XA;
  global.window = {
    __R: R, __EV: A('0x1114c4ac8'), __H: doc0, __frames: [],
    retarget: (a) => { if (!isMapped(a)) { faults.push('rt:' + a.toString(16));
                                             throw new Error('FAULT retarget'); }
                       B = a; return true; },
    restorePtr: () => { B = XA; return true; },
    addrof: (x) => (x === host.shadowRoot ? SRCELL : (x === doc0 ? CEL0 : null))
  };
  global.document = doc0;
  /* nc48: the shadow route uses the page's own registry, never a DOM walk.  Any
     selector call from the repair block is a hard test failure. */
  const shs = opt.shadow ? [host.shadowRoot] : [];
  global.window.__shs = shs; global.window.__shn = shs.length;
  if (opt.gvm) global.window.__gckVM = opt.gvm;
  doc0.querySelectorAll = () => { throw new Error('DOM WALK querySelectorAll'); };
  doc0.getElementsByTagName = () => { throw new Error('DOM WALK getElementsByTagName'); };
  global.ISOND = true;
  global.plret = true;
  global.PLTAG = 'nc46dsim';
  global.location = { search: '?iso=1' };            /* no ?scan=1: direct only */
  global.C1 = new Proxy([null], { set(t, k, v) { t[k] = v; return true; }, get(t, k) { return t[k]; } });
  global.C2 = new Proxy([null], { set(t, k, v) { t[k] = v; return true; }, get(t, k) { return t[k]; } });
  global.HB = HBC; global.H2B = HBC;
  global.XA = XA; global.arrCell = ARRC; global.Barr = A('0x111c1a208');
  global.read64 = (a) => (a >= XA && a < XA + BND && winOK()) ? (isMapped(a) ? q(a) : null) : null;
  global.write64 = wrWin;
  global.ARR = { length: 4 };
  global.F64S = new Float64Array(1);
  global.U32S = new Uint32Array(global.F64S.buffer);
  global.RGET = (obj, key) => {
    if (obj !== global.ARR) return Reflect.get(obj, key);
    if (key === 'length') return winOK() ? 0x04000000 : 131073;
    if (typeof key === 'string' && /^\d+$/.test(key)) {
      const idx = BigInt(Number(key));
      const a = B + 8n * idx;
      const hd = isMapped(B - 0x08n) ? q(B - 0x08n) : null;
      /* JSC answers an index at or beyond publicLength (high u32) with
         undefined: a Document* header has high u32 == 1, so index 1 through
         ds+0x20 is out of bounds (nc49ba live). */
      if (hd === null || ((hd >> 32n) & 0xffffffffn) <= idx) return undefined;
      if (!isMapped(a)) { faults.push('rg:' + a.toString(16));
                          throw new Error('FAULT get 0x' + a.toString(16)); }
      global.U32S[0] = Number(q(a) & 0xffffffffn);
      global.U32S[1] = Number(q(a) >> 32n);
      return global.F64S[0];
    }
    return undefined; };
  global.RSET = (obj, key, val) => {
    if (obj !== global.ARR) return Reflect.set(obj, key, val);
    if (typeof key !== 'string' || !/^\d+$/.test(key)) return false;
    const a = B + 8n * BigInt(Number(key));
    const hd = isMapped(B - 0x08n) ? q(B - 0x08n) : null;
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return false;
    if (!isMapped(a)) { faults.push('rs:' + a.toString(16)); return false; }
    global.F64S[0] = val;
    heap.set(a, (BigInt(global.U32S[1]) << 32n) | BigInt(global.U32S[0]));
    return true; };
  global.bitsOf = (v) => { global.F64S[0] = v;
    return (BigInt(global.U32S[1]) << 32n) | BigInt(global.U32S[0]); };
  global.f64 = (b) => { global.U32S[0] = Number(b & 0xffffffffn);
    global.U32S[1] = Number(b >> 32n); return global.F64S[0]; };
  global.cMK = (n) => { marks[marks.length] = n; };
  global.beacon = (t, p) => { beacons[beacons.length] = [t, p]; };
  global.HEX = (v) => (v === null || v === undefined) ? null : '0x' + v.toString(16);
  global.read64Any = rdAny;
  global.write64Any = wrAny;
  global.writeBytes = () => { faults.push('BYTES'); return false; };
  let queued = null;
  global.setTimeout = (f) => { queued = f; return 1; };
  delete global.ISO_FN;

  (function () { eval(BLOCK); })();
  if (typeof queued === 'function') queued();

  const payload = (re) => {
    for (let i = beacons.length - 1; i >= 0; i--)
      if (re.test(beacons[i][0])) { try { return JSON.parse(beacons[i][1]); } catch (e) { return null; } }
    return null;
  };
  const rep1d = payload(/\/rep1d$/);
  const payloads = (re) => {
    const out = [];
    for (const [t, p] of beacons) if (re.test(t)) { try { out.push(JSON.parse(p)); } catch (e) { out.push(null); } }
    return out;
  };
  return {
    heap, R, XA, DP0, DS: opt.DSov ? opt.DSov : DS, RS, SRN, SC, marks, faults, q,
    doctypeRead, headRead,
    rep0d: payload(/\/rep0d$/), rep1d, rep1s: payload(/\/rep1s$/),
    rep2d: payload(/\/rep2d$/), order: beacons.map((b) => b[0]),
    hdrchk: payloads(/\/hdrchk$/), hdrref: payloads(/\/hdrref$/),
    bget: () => B,
    rec: (i) => ((rep1d && rep1d.recs) || []).find((x) => x.i === i) || null
  };
}

/* ---- A: the document scope, three reads, one write, no scan ------------ */
{
  const c = runCase({});
  chk('A no fault', c.faults.length === 0, c.faults.map(String));
  const r = c.rec(0);
  chk('A p=1 from the direct route', c.rep1d && c.rep1d.p === 1, c.rep1d && c.rep1d.p);
  chk('A m_resolver was zeroed', c.q(c.DS + 0x28n) === 0n);
  chk('A the record names the scope and the resolver',
      r && r.dirs && r.dirs[0] && r.dirs[0].ds === '0x112400000' &&
      r.dirs[0].ok === 1 && r.dirs[0].res === '0x111a638e0' && r.dirs[0].b === 1, r && r.dirs);
  chk('A the record says why=direct and carries no scan counters',
      r && r.why === 'direct' && r.n === undefined && r.np === undefined, r);
  chk('A ?scan=1 was NOT needed (falls back only when asked)',
      c.marks.indexOf('rp0s') > 0 && c.marks.indexOf('rp0x') > 0);
  chk('A the write went through the window writer (no Any path)',
      c.faults.indexOf('ANYPATH') < 0 && c.faults.indexOf('BYTES') < 0);
  chk('E the health probe reports a live RuleSet (buffer == ruleSet+0xb8)',
      r && r.dirs[0].hi === 1 && r.dirs[0].rs === '0x112500000' &&
      r.dirs[0].buf === '0x1125000b8' && r.dirs[0].szn === 1, r && r.dirs[0]);
  chk('A rep2d p=1', c.rep2d && c.rep2d.p === 1, c.rep2d);
  chk('A document.doctype was never read (no lazy JSDocumentType wrapper)',
      c.doctypeRead === false, c.doctypeRead);
  chk('A document.head was never read either (nc48: no second new wrapper)',
      c.headRead === false, c.headRead);
}

/* ---- B: m_document mismatch -> refuse, write nothing ------------------- */
{
  const c = runCase({ bad18: true });
  chk('B no fault', c.faults.length === 0, c.faults.map(String));
  const r = c.rec(0);
  chk('B the scope was refused (bad18)', r && r.dirs && r.dirs[0] &&
      r.dirs[0].ok === 0 && r.dirs[0].why === 'bad18', r && r.dirs && r.dirs[0]);
  chk('B nothing was written and p=0', c.q(c.DS + 0x28n) === c.R &&
      c.rep1d && c.rep1d.p === 0, [c.q(c.DS + 0x28n).toString(16), c.rep1d && c.rep1d.p]);
}

/* ---- C: a scope the window writer cannot reach -> no write, no fault ---- */
{
  /* DS below XA: readable through the retarget path, but write64 (the E5 window
     writer, the only writer this code uses) refuses it -- so nothing is written
     and p stays 0.  This is the "scope out of band" case the analysis warns about. */
  const c = runCase({ lowScope: true });
  chk('C no fault', c.faults.length === 0, c.faults.map(String));
  chk('C nothing written and p=0', c.q(c.DS + 0x28n) === c.R && c.rep1d && c.rep1d.p === 0,
      [c.q(c.DS + 0x28n).toString(16), c.rep1d && c.rep1d.p]);
}

/* ---- G: a DocumentScope below XA with m_shadowRoot == 0 (nc48a's shape) -- */
{
  const c = runCase({ lowDoc: true });
  chk('G no fault', c.faults.length === 0, c.faults.map(String));
  const r = c.rec(0);
  chk('G the below-window document scope was patched (p=1, m_resolver=0)',
      c.rep1d && c.rep1d.p === 1 && c.q(c.DS + 0x28n) === 0n,
      [c.rep1d && c.rep1d.p, c.q(c.DS + 0x28n).toString(16)]);
  chk('G it used the header-temp writer (hdr=1, rsr=1, ht=1, w=1, b=1, win2=1)',
      r && r.dirs[0] && r.dirs[0].hdr === 1 && r.dirs[0].rsr === 1 &&
      r.dirs[0].ht === 1 && r.dirs[0].w === 1 && r.dirs[0].b === 1 &&
      r.dirs[0].win2 === 1,
      r && r.dirs && r.dirs[0]);
  chk('G the temp header was restored (m_shadowRoot == 0) and ARR window intact',
      c.q(c.DS + 0x20n) === 0n && c.heap.get(c.XA - 0x08n) === 0x0400000004000000n,
      [c.q(c.DS + 0x20n).toString(16), c.heap.get(c.XA - 0x08n).toString(16)]);
  chk('G the resolver value was read as R through the interior window',
      r && r.dirs[0] && r.dirs[0].res === '0x111a638e0' && r.dirs[0].rxa === 1,
      r && r.dirs[0]);
  chk('G ARR butterfly was restored to XA after the access',
      c.bget() === c.XA, c.bget().toString(16));
}

/* ---- D: the shadow scope at ShadowRoot+0xf8 --------------------------- */
{
  const c = runCase({ shadow: true });
  chk('D no fault', c.faults.length === 0, c.faults.map(String));
  chk('D the document scope and the shadow scope were both zeroed',
      c.q(c.DS + 0x28n) === 0n && c.q(c.SC + 0x28n) === 0n,
      [c.q(c.DS + 0x28n).toString(16), c.q(c.SC + 0x28n).toString(16)]);
  chk('D rep1d carries the document pass only (p=1), before the shadow sweep',
      c.rep1d && c.rep1d.p === 1, c.rep1d && c.rep1d.p);
  chk('D rep1s carries the shadow result (p=2, wr=1)',
      c.rep1s && c.rep1s.p === 2 && c.rep1s.sh2 && c.rep1s.sh2.wr === 1,
      c.rep1s && [c.rep1s.p, c.rep1s.sh2]);
  chk('D the shadow record names sr/sc/res and validates',
      c.rep1s.sh2 && c.rep1s.sh2.sc[0] &&
      c.rep1s.sh2.sc[0].sr === '0x112600000' && c.rep1s.sh2.sc[0].sc === '0x112700000' &&
      c.rep1s.sh2.sc[0].ok === 1 && c.rep1s.sh2.sc[0].res === '0x111a638e0',
      c.rep1s && c.rep1s.sh2);
  chk('D the shadow sweep used the page registry (reg=1), not a DOM walk',
      c.rep1s.sh2.reg === 1 && c.rep1s.sh2.seen === 1, c.rep1s && c.rep1s.sh2);
  chk('D rep2d still counts both', c.rep2d && c.rep2d.p === 2, c.rep2d);
  chk('D m_shadowRoot was left alone', c.q(c.SC + 0x20n) === c.SRN);
}

/* ---- D2: a shadow scope whose triple does not verify is not written ---- */
{
  const c = runCase({ shadow: true, shadowBad: true });
  chk('D2 no fault', c.faults.length === 0, c.faults.map(String));
  chk('D2 the shadow resolver was left alone',
      c.q(c.SC + 0x28n) === c.R && c.rep1s.sh2.sc[0].ok === 0,
      c.rep1s && c.rep1s.sh2 && c.rep1s.sh2.sc[0]);
}

/* ---- H: advisory #4 B-M1 -- never write into a verified MarkedBlock header ---- */
{
  const VMF = A('0x114400000');
  const c = runCase({ gvm: VMF, dsHdr: true });
  chk('H no fault', c.faults.length === 0, c.faults.map(String));
  chk('H the header-targeted repair was refused (p=0, resolver untouched)',
      c.rep1d && c.rep1d.p === 0 && c.q(c.DS + 0x28n) === c.R &&
      c.q(c.DS + 0x20n) === 0n,
      [c.rep1d && c.rep1d.p, c.q(c.DS + 0x28n).toString(16), c.q(c.DS + 0x20n).toString(16)]);
  chk('H refusal beacons /hdrref with blk/mh/mv/ms fields',
      c.hdrref.length > 0 && c.hdrref[0] &&
      c.hdrref[0].blk === '0x112400000' && c.hdrref[0].mv === '0x114400000',
      c.hdrref[0]);
}

/* ---- I: advisory #4 B-M2 -- /hdrchk header-health beacon ------------------ */
{
  const VMF = A('0x114400000');
  const good = runCase({ gvm: VMF, wrapHdr: true, wrapMh: A('0x112210000') });
  chk('I no fault', good.faults.length === 0, good.faults.map(String));
  chk('I healthy addrof doc-wrapper block reports ok=1 with all fields',
      good.hdrchk.some((x) => x && x.blk === '0x112200000' &&
        x.mh === '0x112210000' && x.mv === '0x114400000' &&
        x.ms === '0x112220000' && x.ok === 1), good.hdrchk);
  const badHdr = runCase({ gvm: VMF, wrapHdr: true,
                           wrapMh: A('0x01082e0981002860') });
  chk('I corrupt m_handle is reported raw and ok=0',
      badHdr.hdrchk.some((x) => x && x.blk === '0x112200000' &&
        x.mh === '0x1082e0981002860' && x.ok === 0), badHdr.hdrchk);
}

/* ---- F: structural invariants ----------------------------------------- */
{
  for (const pat of ['0x5e8n', 'r39direct', 'r39setWin', 'r39shdir', '+0xf8n'])
    chk('F the page carries ' + pat, BLOCK.indexOf(pat) > 0);
  chk('F rep1d is emitted before any shadow sweep, rep1s after it',
      BLOCK.indexOf("/rep1d") > 0 && BLOCK.indexOf("/rep1s") > 0 &&
      BLOCK.indexOf("/rep1d") < BLOCK.indexOf("r39shdir()") &&
      BLOCK.indexOf("r39shdir()") < BLOCK.indexOf("/rep1s"));
  chk('F the shadow sweep reads the page+frame registries, not a selector walk',
      BLOCK.indexOf('window.__shs') > 0 &&
      BLOCK.indexOf('fw.__shs') > 0 &&
      SRC.indexOf('function shReg(r)') > 0 &&
      SRC.indexOf("shReg(rootB)") > 0 &&
      SRC.indexOf('var ssa=new Array(192)') > 0);
  const cf = fs.readFileSync(path.join(__dirname, '..', 'chainframe.html'), 'utf8');
  chk('F chainframe registers every attachShadow root (preallocated 512)',
      cf.indexOf('window.__shs=new Array(512)') > 0 &&
      cf.indexOf('function shReg(r)') > 0 &&
      (cf.match(/attachShadow\(/g) || []).length === (cf.match(/shReg\(/g) || []).length - 1);
  chk('F the scan is opt-in (?scan=1) and not the default',
      SRC.indexOf('r39scanOn=/[?&]scan=1/') > 0 &&
      /var r39rawOn=false, r39shOn=true, r39scanOn=false;/.test(SRC));
  chk('F the below-window write is ordered: E5 window, then guarded header-temp, then interior window',
      BLOCK.indexOf('r39setWin(r39wt2,0n)') > 0 &&
      BLOCK.indexOf('r39hdrWr=function') > 0 &&
      BLOCK.indexOf('write64Any(s+0x20n,0x0400000004000000n)') > 0 &&
      BLOCK.indexOf('write64Any(s+0x28n,q)') > 0 &&
      BLOCK.indexOf('r39winWr(r39wt2,0n)') > 0 &&
      BLOCK.indexOf('r39setWin(r39swt,0n)') > 0 &&
      BLOCK.indexOf('write64Any(r39swt,0n)') > 0 &&
      BLOCK.indexOf('r39rw') < 0 &&
      BLOCK.indexOf('write64Any(sc+') < 0 &&
      BLOCK.indexOf('r39wr(a,q)') === BLOCK.lastIndexOf('r39wr(a,q)') /* only r39set */);
  chk('F the below-window fallback is one ARR element access + restore',
      BLOCK.indexOf('r39winRd=function(t)') > 0 &&
      BLOCK.indexOf("RGET(ARR,'1')") > 0 &&
      BLOCK.indexOf("RSET(ARR,'1',f64(q))") > 0 &&
      BLOCK.indexOf('window.restorePtr()') > 0);
  chk('F the nc49 header-temp READ/WRITE half exists and is fail-closed',
      BLOCK.indexOf('r39hdrRd=function(s,restore20)') > 0 &&
      BLOCK.indexOf('r39rd0(ds+0x28n)') > 0 &&
      BLOCK.indexOf('r39wr0(ds+0x20n,H47)') > 0 &&
      BLOCK.indexOf('r39wr0(r39wt,0n)') > 0 &&
      BLOCK.indexOf('r39bk2=r39hdrRd(ds,d20)') > 0 &&
      BLOCK.indexOf('write64Any(s+0x20n,restore20)') > 0 &&
      BLOCK.indexOf("o.why='rsrfail'") > 0);
  chk('F the old scan is still there, unchanged, behind the flag',
      BLOCK.indexOf('r39scope(r39dp,r39dlim,r39one)') > 0);
  chk('F advisory #4 B-M1 guards r39set/r39wr0/r39hdrWr and leaves gckill outside it',
      BLOCK.indexOf("r39hdrBad(a,'r39set')") > 0 &&
      BLOCK.indexOf("r39hdrBad(a,'r39wr0')") > 0 &&
      BLOCK.indexOf("r39hdrBad(s+0x20n,'r39hdrWr20')") > 0 &&
      BLOCK.indexOf("r39hdrBad(s+0x28n,'r39hdrWr28')") > 0 &&
      BLOCK.indexOf('(a & 0x3fffn) >= 0x400n') > 0 &&
      BLOCK.indexOf('r39rd(blk+8n)!==r39gvm') > 0 &&
      SRC.indexOf('write64Any(gvm+0x358n,qn)') > 0 &&
      SRC.indexOf('r39hdrBad') > SRC.indexOf("beacon(PLTAG+'/gckill'"));
  chk('F advisory #4 B-M2 emits /hdrchk after rep1d for doc cells + arrCell/cellEl',
      BLOCK.indexOf("/hdrchk") > 0 &&
      BLOCK.indexOf("/hdrchk") > BLOCK.indexOf("/rep1d") &&
      BLOCK.indexOf('r39hchk(r39hcells[') > 0 &&
      BLOCK.indexOf('r39hchk(arrCell)') > 0 &&
      BLOCK.indexOf('r39hchk(cellEl)') > 0);
  chk('F advisory #4 A-M1/A-M3 doors: nodes opt-in, __rep gated, y1 before /nodes',
      BLOCK.indexOf("if((PDET||PDET2)&&q.get('nodes')==='1')") > 0 &&
      BLOCK.indexOf("if(q.get('nodes')==='1') try{ window.__rep=") > 0 &&
      BLOCK.indexOf("setTimeout(function(){ cMK('y1'); }") > 0 &&
      BLOCK.indexOf("setTimeout(function(){ cMK('y1'); }") <
        BLOCK.indexOf("if((PDET||PDET2)&&q.get('nodes')==='1')"));
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
