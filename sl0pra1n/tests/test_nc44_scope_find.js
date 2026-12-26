/* nc44 offline test: the finder must reach the DOCUMENT WHOSE WRAPPER IT CANNOT
   READ, and must repair a Scope that is not where nc39..nc43 looked.

   The record this test is built from is nc43a (see RESEARCH.md §2.1.22):
   four document entries, two scanned, and the two that never produced a cell
   reported only `nocell` with `cr` = 0x112175b88 / 0x112175c48.  Everything
   below is a consequence of one measured fact about those two values: they lie
   BELOW XA (0x112a33a30), while both cells that passed the 0xf9 gate lie above
   it.  A read below the window is a RETARGET read, and that read only works
   when the qword at A-8 happens to look like an IndexingHeader -- so "nocell"
   in nc43a was the HEADER failing, not the cell being wrong.

   Cases (each one a mechanism nc44 adds):
     A  cell below the window, header unreadable, m_wrapped at +0x18 readable
        -> r39dpField finds the Document, its Scope is patched (cs='adf').
     B  cell below the window AND every m_wrapped offset unreadable -> the
        document's own natives (StyleSheetList::m_document) give the Document
        (cs='nat'); its Scope is patched.
     C  the resolver is INLINE in the Document ([dp][0][R]) -> patched with
        sig='i', and the Document is otherwise not written.
     D  a Scope whose m_resolver sits at o+0x40, past the old 0x90 window, is
        found (the candidate window is the whole first 0x100 bytes).
     E  a Document larger than 0x2000 whose page 1 holds members: the 0x4000
        pass reaches the slot at 0x2800; a Document whose page 2 is all zeros
        stops there (the page-aligned zero-page rule, no neighbour walk).
     F  an R holder whose resolver is at 0xa0 -- past nc43a's 0x90 -- is
        reported as evidence (nr) and never patched.
     G  the static beacon guard: /pl/restored + /budget cannot be lost to
        HEX(null) again (the nc43a :2779 throw).
     H  no fault in any of the above, and nothing is ever written inside the
        Document except the [m_document][m_shadowRoot][m_resolver] triple.

   Run: node tests/test_nc44_scope_find.js [page.html]
   Synthetic heap = the test_nc42_scope_find.js model: an address outside the
   mapped set throws and every fault is recorded; a below-window read needs
   ((q(a-8))>>32) != 0, an in-window read needs the fake header at XA-8.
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

/* one synthetic boot; every address is a case parameter ------------------- */
function runCase(opt) {
  opt = opt || {};
  const heap = new Map();
  const mapped = [];
  const faults = [];
  const mapRange = (s, n) => {
    const start = A(s), end = start + A(n);
    mapped.push([start, end]);
    for (let a = start; a < end; a += 8n) if (!heap.has(a)) heap.set(a, 0n);
  };
  const isMapped = (a) => mapped.some(([s, e]) => a >= s && a < e);
  const q = (a) => (heap.has(a) ? heap.get(a) : 0n);
  q.get = (k) => (new RegExp('[?&]' + k + '=1(?:&|$)').test((global.location && global.location.search) || '') ? '1' : null);

  /* nc43a's numbers: XA above both failing cells */
  const XA = A('0x112a33a30'), BND = 0x100000000n, HDR = 0x2000000020000000n;
  const DP = A(opt.dp || '0x113350000');       /* the page's own Document */
  const CEL = A(opt.cel || '0x111175c48');     /* its JSDocument wrapper (BELOW XA) */
  const CEL_OK = A('0x116a181c0');             /* a wrapper that does work (above XA) */
  const HBC = A('0x11694e768');
  const H2BC = A('0x11694e788');
  const ARRC = A('0x112a33a88');
  const EVC = A('0x1114c4ac8');
  const R = A('0x112a338e0');
  const SP = A(opt.spot || '0x115600000');     /* DocumentScope* */

  mapRange(XA - 0x20n, 0x40n);
  mapRange(ARRC - 0x10n, 0x50n);
  mapRange(HBC - 0x10n, 0x30n);
  mapRange(H2BC - 0x10n, 0x30n);
  mapRange(CEL - (CEL & 0xfffn), 0x1000n);
  mapRange(CEL_OK - (CEL_OK & 0xfffn), 0x1000n);
  mapRange(DP, 0x4000n);
  mapRange(SP - 0x10n, 0x420n);
  for (const b of ['0x113020000', '0x113030000', '0x113040000', '0x113050000',
                   '0x113090000', '0x115700000'])
    mapRange(b, 0x100n);

  heap.set(XA - 0x08n, HDR);
  heap.set(XA - 0x10n, A('0x115999000'));
  heap.set(XA - 0x18n, A('0x115999000'));
  heap.set(ARRC + 0x08n, XA);
  heap.set(ARRC, 0x2e07000000000024n);
  const winOK = () => heap.get(XA - 0x08n) === HDR;

  const rdAny = (a) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    const v = q(a);
    if (a >= XA && a < XA + BND) return winOK() ? v : null;   /* in-window */
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;     /* retarget header */
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return null;
    return v;
  };
  let grows = 0;
  const wrAny = (a, v) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT write 0x' + a.toString(16)); }
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : 0n;
    if (((hd >> 32n) & 0xffffffffn) === 0n) {
      grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true;
    }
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

  /* ---- the document and its two wrappers -------------------------------- */
  const cells = new Map();
  const doc = { styleSheets: { length: 1 }, __k: 'doc' };
  cells.set('doc', CEL);
  heap.set(CEL, opt.celHeader === undefined ? 0n : A(opt.celHeader));  /* nc43a: type read refused */
  heap.set(CEL + 0x18n, DP);                 /* m_wrapped */

  /* A: every field read below XA needs its own header at (target-8): the
     retarget read is refused unless the qword there has a non-zero high half
     (vectorLength), so a plain small integer models "header unreadable". */
  if (!opt.fieldsDead) {
    heap.set(CEL + 0x10n, A('0x115999000')); /* header for the read at CEL+0x18 */
  }
  if (opt.natOnly) {
    /* B: no field read can land -> the native route must carry it */
    heap.set(CEL + 0x10n, 0n);
  }

  /* the Document's own tree + the StyleSheetList native (route B) */
  heap.set(DP + 0x78n, DP);                  /* *(dp+0x78)==dp */
  const SS = { length: 1, __k: 'ss' };
  const SSC = A('0x113630000');              /* above XA: readable */
  const SSN = A('0x114000000');              /* StyleSheetList* */
  if (opt.natOnly) {
    cells.set('ss', SSC);
    mapRange(SSC - 0x10n, 0x50n);
    mapRange(SSN, 0x80n);
    heap.set(SSC, 0xf9n << 40n);             /* a DOM wrapper cell */
    heap.set(SSC + 0x18n, SSN);              /* m_wrapped */
    heap.set(SSN + 0x10n, DP);               /* StyleSheetList::m_document */
    doc.styleSheets = SS;
  }
  /* the body element of the same document, for the Node route */
  if (opt.bodyRoute) {
    const BODY = { __k: 'body' }, BC = A('0x113640000'), BN = A('0x114200000');
    cells.set('body', BC);
    mapRange(BC - 0x10n, 0x50n);
    mapRange(BN, 0x80n);
    heap.set(BC, 0xf9n << 40n);
    heap.set(BC + 0x18n, BN);
    heap.set(BN + 0x28n, DP);                /* Node::m_treeScope */
    doc.body = BODY;
  }

  /* the false positive nc41ba reported, so the Document refusal stays tested */
  heap.set(DP + 0x80n, 0n);
  heap.set(DP + 0x88n, 0n);
  heap.set(DP + 0x90n, A('0x113020000'));
  heap.set(DP + 0x98n, pack(3, 3));

  /* a Scope: [m_document][m_shadowRoot][m_resolver] at o, Vector pairs behind */
  const mkScope = (s, dp, o, koff, res) => {
    const b = s + A(o);
    heap.set(b, dp); heap.set(b + 0x08n, 0n);
    for (let g = 0x10; g < koff; g += 8) heap.set(b + A(g), 0x101n);
    heap.set(b + A(koff), res === undefined ? R : res);
    heap.set(b + A(koff) + 0x08n, A('0x113020000'));
    heap.set(b + A(koff) + 0x10n, pack(3, 3));
    heap.set(b + A(koff) + 0x18n, A('0x113030000'));
    heap.set(b + A(koff) + 0x20n, pack(2, 2));
    heap.set(b + 0xA8n, 0x10100n);
    heap.set(b + 0xB0n, A('0x113040000'));
    heap.set(b + 0xB8n, A('0x113050000'));
  };

  if (opt.inline) {
    /* C: the whole Scope lives inside the Document */
    heap.set(DP + 0x200n, DP);
    heap.set(DP + 0x208n, 0n);
    heap.set(DP + 0x210n, R);
  } else if (opt.holder) {
    /* F: an R holder with the resolver at 0xa0 -- past nc43a's 0x90 window */
    heap.set(DP + A(opt.slot === undefined ? 0x300 : opt.slot), A('0x115700000'));
    heap.set(A('0x115700000'), A('0x113090000'));
    heap.set(A('0x1157000a0'), R);
  } else {
    heap.set(DP + A(opt.slot === undefined ? 0x300 : opt.slot), SP);
    mkScope(SP, DP, opt.o === undefined ? 0x18 : opt.o,
            opt.koff === undefined ? 0x10 : opt.koff);
  }
  /* E: keep page 1 alive so the 0x4000 pass cannot stop before the slot */
  if (opt.alivePage1) { mapRange(A('0x113021000'), 0x100n);
                        heap.set(DP + 0x1100n, A('0x113021000')); }

  const marks = [], beacons = [];
  global.window = {
    __R: R, __EV: EVC, __H: doc, __frames: [],
    addrof: (o) => {
      if (o === doc) return CEL;
      const v = cells.get(o && o.__k);
      return v === undefined ? null : v;
    },
    retarget: () => true, restorePtr: () => true
  };
  global.document = doc;
  global.ISOND = true;
  /* nc46c: the 0x4000 scan is the opt-in fallback now (?scan=1); these cases
     exercise exactly that path. */
  global.location = { search: '?iso=1&scan=1' };
  global.plret = true;
  global.PLTAG = 'nc44sim';
  const C1 = { set 0(o) { heap.set(HBC, cells.get(o && o.__k) || 0n); } };
  const C2 = { set 0(o) { heap.set(H2BC, cells.get(o && o.__k) || 0n); } };
  global.C1 = C1; global.C2 = C2;
  global.HB = HBC; global.H2B = H2BC;
  global.XA = XA; global.arrCell = ARRC; global.Barr = A('0x1137ea208');
  global.read64 = read64;
  global.write64 = wrWin;
  global.ARR = { __arr: 1 };
  global.RGET = (obj, key) => {
    if (obj !== global.ARR || key !== 'length') return undefined;
    return winOK() ? 0x20000000 : 131073;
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
  return {
    heap, R, DP, SP, CEL, XA, arrCell: ARRC, marks, beacons, faults, q,
    rep0d: payload(/\/rep0d$/), rep1d: payload(/\/rep1d$/),
    rep1e: payload(/\/rep1e$/), rep2d: payload(/\/rep2d$/),
    rec: (i) => {
      for (const d of [this.rep1d, this.rep1e]) {
        if (d && d.recs) { const r = d.recs.find((x) => x.i === i); if (r) return r; }
      }
      return null;
    },
    recAny: (i) => [payload(/\/rep1d$/), payload(/\/rep1e$/)].map((d) => {
      return d && d.recs ? d.recs.find((x) => x.i === i) : null;
    }).find((x) => x) || null,
    grows: () => grows
  };
}

/* ---- A: cell below the window, header refused, m_wrapped readable -------- */
{
  const c = runCase({});
  const r = c.recAny(0);
  chk('A no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('A the cell value is kept and its type is reported as refused',
      r && r.cr === '0x111175c48' && r.ct && /ad\/0x111175c48\/-1/.test(r.ct.join(' ')), r);
  chk('A the Document came from the m_wrapped field route', r && r.cs === 'adf' && r.wo === 0x18, r);
  chk('A the Scope was patched (sig=d, slot 0x300)', c.rep1d && c.rep1d.p === 1 &&
      r && r.sig === 'd' && r.mo === 0x300, r);
  chk('A resolver zeroed', c.q(c.SP + 0x18n + 0x10n) === 0n);
  chk('A pending group converted', (c.q(c.SP + 0x18n + 0xA8n) & 0xffffffn) === 0x0102n);
  chk('A nothing written inside the Document', c.q(c.DP + 0x88n) === 0n &&
      c.q(c.DP + 0x78n) === c.DP);
  /* no rp0c here: the cell gate never passes, and that is the point of nc44 --
     the phases that matter are the Document (d) and the scan (s) markers. */
  chk('A markers name the phases', c.marks.indexOf('rp0d') >= 0 &&
      c.marks.indexOf('rp0s') >= 0 && c.marks.indexOf('rp0c') < 0, c.marks);
  chk('A window never grown', c.grows() === 0);
}

/* ---- B: no cell field readable -> the document's own natives ------------ */
{
  const c = runCase({ natOnly: true });
  const r = c.recAny(0);
  chk('B no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('B the Document came from StyleSheetList::m_document', r && r.cs === 'nat' &&
      r.nwo === 0x10 && r.nat && /^ss\//.test(r.nat[0]), r);
  chk('B the Scope was patched', c.rep1d && c.rep1d.p === 1 && c.q(c.SP + 0x18n + 0x10n) === 0n, r);
}

/* ---- B2: the Node route (body -> m_treeScope) --------------------------- */
{
  const c = runCase({ natOnly: true, bodyRoute: true });
  const r = c.recAny(0);
  chk('B2 no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('B2 a Document was found through a native', r && r.cs === 'nat' && c.rep1d && c.rep1d.p === 1, r);
}

/* ---- C: the resolver is INLINE in the Document -------------------------- */
{
  const c = runCase({ inline: true });
  const r = c.recAny(0);
  chk('C no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('C the inline triple is a hit (sig=i)', r && r.sig === 'i' && r.s === '0x113350000' &&
      r.o === 0x200 && r.k === 0x210, r);
  chk('C the resolver field is zero', c.q(c.DP + 0x210n) === 0n);
  chk('C m_document/m_shadowRoot untouched', c.q(c.DP + 0x200n) === c.DP &&
      c.q(c.DP + 0x208n) === 0n);
  chk('C p=1', c.rep1d && c.rep1d.p === 1);
}

/* ---- D: m_resolver at o+0x40 (past the old 0x90 candidate window) ------- */
{
  const c = runCase({ o: 0x18, koff: 0x40 });
  const r = c.recAny(0);
  chk('D no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('D patched with sig=a and the real field offset', r && r.sig === 'a' &&
      r.k === 0x58 && c.rep1d && c.rep1d.p === 1, r);
  chk('D resolver zeroed', c.q(c.SP + 0x18n + 0x40n) === 0n);
}

/* ---- E: Document > 0x2000, page 1 alive, slot at 0x2800 ----------------- */
{
  const c = runCase({ slot: 0x2800, alivePage1: true });
  const r = c.recAny(100);
  chk('E no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('E the 0x4000 pass reached the slot at 0x2800', r && r.mo === 0x2800 &&
      c.rep1e && c.rep1e.p === 1, r);
  chk('E resolver zeroed', c.q(c.SP + 0x18n + 0x10n) === 0n);
}
/* E2: a Document whose page 2 is zeros stops there (no neighbour walk) ---- */
{
  const c = runCase({ slot: 0x300 });    /* found in pass 1 */
  chk('E2 first pass alone can patch', c.rep1d && c.rep1d.p === 1 && !c.rep1e);
  const d = runCase({ slot: 0x2000, alivePage1: false });  /* slot in page 2, page 1 dead */
  const dr = d.recAny(100);
  chk('E2 a dead page 1 stops the deep pass at 0x2000', d.rep1d && d.rep1d.p === 0 &&
      dr && dr.n === 0x400 && dr.why === 'noscope', dr);
}

/* ---- F: R holder with the resolver at 0xa0 ------------------------------ */
{
  const c = runCase({ holder: true });
  const r = c.recAny(0);
  chk('F no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('F the R holder at 0xa0 is reported (nr)', r && r.nr >= 1, r);
  chk('F the near miss names k=0xa0', r && r.mm && r.mm.some((m) => m.k === 0xa0), r && r.mm);
  chk('F nothing was written', c.q(C(0x1157000a0)) === c.R);
}
function C(x) { return A(x); }

/* ---- G: the beacon guard (nc43a :2779 HEX(null) TypeError) -------------- */
{
  const iRestored = SRC.indexOf("PLTAG+'/pl/restored'");
  const seg = SRC.slice(iRestored, iRestored + 400);
  chk('G /pl/restored is still emitted', iRestored > 0);
  chk('G its value is read into a local and guarded', /r44rv===null/.test(seg) &&
      /v:\(r44rv/.test(seg), seg.slice(0, 200));
  chk('G no unguarded HEX(read64(arrCell+0x08n)) remains',
      SRC.indexOf('v:HEX(read64(arrCell+0x08n))') < 0);
  chk('G /budget cannot be skipped by a throw on that path',
      SRC.indexOf("try{ beacon(PLTAG+'/budget'") > 0 &&
      SRC.indexOf("try{ QEND(); }catch(e){}") > 0);
  chk('G the other HEX(read64(...)) site is guarded too',
      /wq===null\|\|wq===undefined\)\?null:HEX\(wq\)/.test(SRC));
}

/* ---- H: nothing patched anywhere but the resolver/optional triple ------- */
{
  for (const opt of [{}, { natOnly: true }, { inline: true }, { o: 0x18, koff: 0x40 }]) {
    const c = runCase(opt);
    chk('H no fault ' + JSON.stringify(opt), c.faults.length === 0,
        c.faults.map((a) => '0x' + a.toString(16)));
    chk('H m_shadowRoot untouched ' + JSON.stringify(opt), c.q(c.SP + 0x18n + 0x08n) === 0n);
  }
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
