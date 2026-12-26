/* nc42 offline test: the nc39 Style::Scope repair block must LOCATE the real
   DocumentScope, not just survive the scan.

   nc41ba (RESEARCH.md §2.1.20) is the record this test is built
   from: the block ran to completion on the release frame's Document
   (dp=0x115322000) and reported p=0 -- "no scope holds R" -- with a single
   candidate at dp+0x70, o=8, m_resolver=0.  That candidate is INSIDE the
   Document: *(dp+0x78)==dp is the Document's own TreeScope self pointer.

   Three nc42 changes are modelled here, one per defect:

     E  the false positive is refused (a DocumentScope is a separate
        allocation) AND a real Scope whose Vector members are not where
        StyleScope.h puts them is still patched, because the R test now runs
        before the shape test.  The pre-nc42 page fails this case.
     F  a Document whose m_styleScope sits beyond the first 0x1000 is found by
        the deeper pass (0x2000) and reported with its Document offset (so).
     G  an alternate member layout (m_resolver not at m_document+0x10) is
        patched and tagged sig='a'.
     H  a real scope holding a LIVE resolver is reported (why='live') and not
        written.
     I  a clobbered fake IndexingHeader at XA-8 (nc41ba: ARR.length read
        131073 by /pl/arr) is healed, and the scan works again.
     J  the window cannot be healed -> no fault, win=0, p=0, and the cell is
        still obtained through the retarget path (cs='rt').
     K  a second document reuses the member offset the first one proved
        (fast path): both scopes are patched.
     L  a pointer candidate that holds R but has no Document back-pointer is
        reported (nr) and NEVER patched.
     M  the nc40a/nc41 guard still holds: 0x100000000 and friends in the
        Document are refused, zero faults.

   The synthetic heap MODELS A FAULT: an address outside the mapped set
   throws and every fault is recorded (as in test_nc41_scope_scan.js), and
   the window is modelled the way the page serves it -- an in-window read is
   one indexed Reflect.get on ARR whose IndexingHeader is the qword at XA-8,
   so a clobbered header turns every in-window read into `undefined`.

   Run: node tests/test_nc42_scope_find.js [page.html]
        (argv[2] = another copy of the page; the pre-nc42 one is expected to
         fail case E, which is how the fix is proved)
*/
'use strict';
const fs = require('fs');
const path = require('path');

const PAGE = process.argv[2] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');
const PTR_LO_BAD = 0x100000000n;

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

const BLOCK = extractBlock(fs.readFileSync(PAGE, 'utf8'));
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

/* ---- one synthetic boot ------------------------------------------------- */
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

  /* the chain's own numbers from nc41ba */
  const XA = A('0x111a63a30'), BND = 0x100000000n, HDR = 0x2000000020000000n;
  const DP = A('0x115322000');            /* the release frame's Document */
  const CEL = A('0x116dc0190');           /* its JSDocument wrapper cell */
  const HBC = A('0x11694e768');           /* H's carrier butterfly (Hbuf) */
  const H2BC = A('0x11694e788');
  const ARRC = A('0x11693f4a0');          /* arrCell */
  const EVC = A('0x1114c4ac8');           /* evCell (below XA) */
  const SP = A(opt.spot || '0x115600000');/* DocumentScope* */
  const R = A('0x111a638e0');             /* the freed resolver */
  const LIVE = A('0x1167ee248');          /* a live Resolver* */
  const DP2 = A('0x115400000');           /* a second document (case K) */
  const CEL2 = A('0x116dc0290');
  const SP2 = A(opt.spot2 || '0x115640000');

  mapRange(XA - 0x20n, 0x40n);            /* the fake IndexingHeader at XA-8 */
  mapRange(ARRC - 0x10n, 0x50n);
  mapRange(HBC - 0x10n, 0x30n);
  mapRange(H2BC - 0x10n, 0x30n);
  /* nc44: the wrapper's whole 4 KiB page is the mapped unit (the block probes
     m_wrapped offsets and a page-bounded hunt around addrof's value) */
  mapRange(CEL - (CEL & 0xfffn), 0x1000n);
  mapRange(DP, 0x4000n);
  mapRange(SP - 0x10n, 0x420n);
  mapRange(DP2, 0x4000n);
  mapRange(CEL2 - (CEL2 & 0xfffn), 0x1000n);
  mapRange(SP2 - 0x10n, 0x420n);
  /* every Vector buffer / registry pointer the synthetic scopes hold is a
     real heap address on a boot, so the fixture maps them too */
  for (const b of ['0x113020000', '0x113030000', '0x113040000', '0x113050000',
                   '0x113090000', '0x115700000', '0x115720000'])
    mapRange(b, 0x100n);

  /* the window: header, ARR's butterfly, ARR's cell */
  heap.set(XA - 0x08n, opt.header === undefined ? HDR : A(opt.header));
  /* XA-16 is what the heal store's own IndexingHeader would be: a plausible
     pointer there (vectorLength 1) lets the retarget store land inline */
  heap.set(XA - 0x10n, opt.hprev0 ? 0n : A('0x115999000'));
  /* ... and XA-24 is the header for the read of XA-16, so it must be readable
     too (the pool region above XA on a boot is dense with pointers) */
  heap.set(XA - 0x18n, A('0x115999000'));
  heap.set(ARRC + 0x08n, XA);
  heap.set(ARRC, 0x2e07000000000024n);    /* JSType 0x2e, IndexingType 0x07 */
  const winOK = () => heap.get(XA - 0x08n) === HDR;

  const rdAny = (a) => {
    reads.push(a);
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    const v = q(a);
    if (a >= XA && a < XA + BND) return winOK() ? v : null;   /* in-window: the header */
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;     /* retarget: IndexingHeader at a-8 */
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return null;
    return v;
  };
  /* the prims' write64Any: retarget V's butterfly at `a`, store ELEMENT 0.
     JSC takes the inline path only when the qword at a-8 (the IndexingHeader)
     has a non-zero vectorLength; otherwise it GROWS the butterfly, i.e. it
     does not write the target and ARR's butterfly is replaced (the window is
     gone).  Both outcomes are modelled so a regression is visible. */
  let grows = 0;
  const wrAny = (a, v) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT write 0x' + a.toString(16)); }
    if (opt.healFail && a === XA - 0x08n) return false;
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : 0n;
    if (((hd >> 32n) & 0xffffffffn) === 0n) {
      grows++;
      heap.set(ARRC + 0x08n, A('0x115999000'));   /* a fresh, grown butterfly */
      return true;                                 /* RSET still "succeeds" */
    }
    heap.set(a, v);
    return true;
  };
  /* the page's E5 window writer: one indexed store with the fake header at
     XA-8, so it writes EXACTLY at the target while the window is alive */
  const wrWin = (a, v) => {
    if (a < XA || a >= XA + BND) return false;
    if (!winOK()) { grows++; heap.set(ARRC + 0x08n, A('0x115999000')); return true; }
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win write 0x' + a.toString(16)); }
    heap.set(a, v);
    return true;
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
    /* the prims' writeBytes routes an in-window qword through winWrite (exact),
       and only a target outside [XA, END) through write64Any */
    return (start >= XA && start < XA + BND) ? wrWin(start, v) : wrAny(start, v);
  };
  /* the page's own E5 window read: index in range AND the header at XA-8 */
  const read64 = (a) => {
    if (a < XA || a >= XA + BND) return null;
    if (!winOK()) return null;
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT win read 0x' + a.toString(16)); }
    return q(a);
  };

  /* ---- the documents ---------------------------------------------------- */
  const cells = new Map();
  const mkdoc = (key, cell, dp, n) => {
    const d = { styleSheets: { length: n === undefined ? 1 : n }, __k: key };
    cells.set(key, cell);
    heap.set(cell, 0xf9n << 40n);           /* JSDocumentWrapperType */
    heap.set(cell + 0x18n, dp);             /* JSDocument::m_wrapped */
    heap.set(dp + 0x00n, 0n);
    if (opt.selfTree !== false) heap.set(dp + 0x78n, dp);   /* Node::m_treeScope */
    return d;
  };
  const doc = mkdoc('doc', CEL, DP, opt.len);
  const doc2 = mkdoc('doc2', CEL2, DP2, opt.len);
  const EV = { __k: 'ev' };
  cells.set('ev', EVC);
  heap.set(HBC - 0x08n, pack(1, 1));         /* H's real IndexingHeader (public|vector 1) */
  heap.set(H2BC - 0x08n, pack(1, 1));
  heap.set(HBC, CEL);                        /* C1's element 0 starts as __EV's cell */
  heap.set(H2BC, 0n);

  const C1 = { get 0() { return EV; }, set 0(v) { heap.set(HBC, cells.get(v && v.__k) || 0x999n); } };
  const C2 = { get 0() { return null; }, set 0(v) { heap.set(H2BC, cells.get(v && v.__k) || 0n); } };

  /* the false positive nc41ba reported: *(DP+0x78)==DP and the qwords behind
     it look like [0][0][Vector][cap|size][Vector][cap|size] when read from
     DP+0x70 with a m_document offset of 8 */
  if (opt.falsePos !== false) {
    heap.set(DP + 0x78n, DP);
    heap.set(DP + 0x80n, 0n);
    heap.set(DP + 0x88n, 0n);
    heap.set(DP + 0x90n, A('0x113020000'));
    heap.set(DP + 0x98n, pack(3, 3));
    heap.set(DP + 0xa0n, A('0x113030000'));
    heap.set(DP + 0xa8n, pack(2, 2));
  }

  /* One synthetic Style::Scope: m_document at o, m_shadowRoot at o+8, the
     resolver at o+koff (0x10 = the StyleScope.h order the nc39 block assumes),
     then the two Vector (buffer, capacity|size) pairs right behind it.  A
     layout with koff > 0x10 carries two decoy qwords in the gap. */
  const mkScope = (s, dp, o, koff, res, opt2) => {
    opt2 = opt2 || {};
    const b = s + A(o);
    heap.set(b, dp);                                          /* m_document */
    heap.set(b + 0x08n, 0n);                                  /* m_shadowRoot */
    for (let g = 0x10; g < koff; g += 8) heap.set(b + A(g), 0x101n);
    heap.set(b + A(koff), res === undefined ? R : res);        /* m_resolver */
    heap.set(b + A(koff) + 0x08n, A('0x113020000'));          /* Vector buffer */
    heap.set(b + A(koff) + 0x10n, pack(3, 3));                /* capacity|inline|size */
    heap.set(b + A(koff) + 0x18n, A('0x113030000'));
    heap.set(b + A(koff) + 0x20n, pack(2, 2));
    heap.set(b + 0xA8n, 0x10100n);                            /* pending: 0,1,1 */
    heap.set(b + 0xB0n, A('0x113040000'));
    heap.set(b + 0xB8n, A('0x113050000'));
    if (opt2.vecMismatch) {
      /* a build whose Vector members are not where StyleScope.h puts them:
         the nc39 shape test rejects it BEFORE it ever compares m_resolver
         with R, which is exactly the p=0 nc41ba reported */
      heap.set(b + A(koff) + 0x08n, 0x1234n);
      heap.set(b + A(koff) + 0x10n, 0x5678n);
    }
  };

  /* the Document's m_styleScope slot */
  if (opt.scope !== false) {
    heap.set(DP + A(opt.slot === undefined ? 0x300 : opt.slot), SP);
    mkScope(SP, DP, opt.o === undefined ? 0x18 : opt.o,
            opt.koff === undefined ? 0x10 : opt.koff, opt.res, opt);
  }
  /* a pointer candidate that holds R with no Document back-pointer (case L) */
  if (opt.holder) {
    heap.set(DP + A(opt.holder), A('0x115700000'));
    heap.set(A('0x115700000'), A('0x113090000'));
    heap.set(A('0x115700008'), R);
  }
  /* case K: the second document, same member offset, its own scope */
  if (opt.twoDocs) {
    heap.set(DP2 + A(opt.slot === undefined ? 0x300 : opt.slot), SP2);
    mkScope(SP2, DP2, opt.o === undefined ? 0x18 : opt.o,
            opt.koff === undefined ? 0x10 : opt.koff, opt.res, opt);
  }
  const noise = opt.noise || [];
  for (const [o, v] of noise) heap.set(DP + A(o), A(v));

  const marks = [], beacons = [];
  let retargets = 0;
  global.window = {
    __R: R, __EV: EV, __H: doc, __frames: opt.twoDocs ? [{ contentDocument: doc2 }] : [],
    addrof: opt.noAddrof ? () => null : (o) => { C1[0] = o; return rdAny(HBC); },
    retarget: (a) => { if (!isMapped(a)) return false; retargets++; __vf = A(a); return true; },
    restorePtr: () => { __vf = XA; return true; }
  };
  let __vf = XA;
  global.document = doc;
  global.ISOND = true;
  /* nc46c: the 0x4000 scan is the opt-in fallback now (?scan=1); these cases
     exercise exactly that path. */
  global.location = { search: '?iso=1&scan=1' };
  global.plret = true;
  global.PLTAG = opt.tag || 'nc42sim';
  global.C1 = C1; global.C2 = C2;
  global.HB = HBC; global.H2B = H2BC;
  global.XA = XA; global.arrCell = ARRC; global.Barr = A('0x1137ea208');
  global.read64 = read64;
  global.write64 = wrWin;
  global.ARR = { __arr: 1 };
  global.RGET = (obj, key) => {
    if (obj !== global.ARR || key !== 0) return undefined;
    const a = __vf;
    if (!isMapped(a)) return undefined;
    const hd = isMapped(a - 0x08n) ? q(a - 0x08n) : null;
    if (hd === null || ((hd >> 32n) & 0xffffffffn) === 0n) return undefined;
    return numOf(q(a));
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
    const b = beacons.find(([t]) => re.test(t));
    if (!b) return null;
    try { return JSON.parse(b[1]); } catch (e) { return null; }
  };
  return {
    heap, R, DP, DP2, SP, SP2, CEL, XA, arrCell: ARRC, marks, beacons, faults, reads, q, doc,
    rep0d: payload(/\/rep0d$/), rep1d: payload(/\/rep1d$/), rep2d: payload(/\/rep2d$/),
    retargets: retargets, vf: () => __vf, grows: () => grows,
    rep1e: payload(/\/rep1e$/),
    /* nc44: the deeper pass (i>=100) is its own beacon (/rep1e) so that neither
       pass can truncate the other in the 3500-character beacon URL. */
    rec: (i) => {
      for (const d of [payload(/\/rep1d$/), payload(/\/rep1e$/)]) {
        if (d && d.recs) { const r = d.recs.find((x) => x.i === i); if (r) return r; }
      }
      return null;
    }
  };
}

/* ---- E: the nc41ba false positive is refused, the real scope is patched ---
   The real scope's Vector members are NOT where StyleScope.h puts them: the
   nc39 order dropped this candidate before the R test, which is exactly the
   p=0 nc41ba reported. */
{
  const c = runCase({ vecMismatch: true });
  chk('E no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('E real scope patched despite unexpected Vector members',
      c.q(c.SP + 0x18n + 0x10n) === 0n, c.rec(0));
  chk('E pending group converted to 2,1,0',
      (c.q(c.SP + 0x18n + 0xA8n) & 0xffffffn) === 0x0102n);
  chk('E rep1d p=1, sig=d, mo=0x300 (the Document slot)', c.rep1d && c.rep1d.p === 1 &&
      c.rec(0).sig === 'd' && c.rec(0).mo === 0x300, c.rec(0));
  chk('E the Document-internal candidate was refused by address', c.rec(0).nin >= 1, c.rec(0));
  chk('E phase markers name the document phases', c.marks.indexOf('rp0c') >= 0 &&
      c.marks.indexOf('rp0d') >= 0 && c.marks.indexOf('rp0s') >= 0, c.marks);
  chk('E nothing was written inside the Document (dp+0x88 still 0)',
      c.q(c.DP + 0x88n) === 0n && c.q(c.DP + 0x78n) === c.DP);
  chk('E markers rep0,rep1,rep2,y0,y1', c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') ===
      'rep0,rep1,rep2,y0,y1', c.marks);
}

/* ---- F: m_styleScope beyond the first 0x1000 -> the 0x2000 pass ---------- */
{
  const c = runCase({ slot: 0x1800, scopeAt: '0x115600000' });
  chk('F no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('F first pass found nothing (p=0 records)', c.rec(0) && c.rec(0).why !== undefined, c.rec(0));
  chk('F deeper pass patched it', c.rep1e && c.rep1e.p === 1 &&
      c.rec(100) && c.rec(100).mo === 0x1800, c.rec(100));
  chk('F resolver zeroed', c.q(c.SP + 0x18n + 0x10n) === 0n);
}

/* ---- G: alternate member layout (m_resolver not at m_document+0x10) ------ */
{
  const c = runCase({ o: 0x20, koff: 0x20, decoy: true, vecMismatch: false });
  chk('G no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('G patched through the relaxed layout', c.rep1d && c.rep1d.p === 1 &&
      c.q(c.SP + 0x20n + 0x20n) === 0n, c.rec(0));
  chk('G reported as sig=a with the field offset', c.rec(0).sig === 'a' &&
      c.rec(0).k === 0x40 && c.rec(0).o === 0x20, c.rec(0));
  chk('G the decoy qwords were not touched',
      c.q(c.SP + 0x30n) === 0x101n && c.q(c.SP + 0x38n) === 0x101n);
  chk('G m_document/m_shadowRoot untouched',
      c.q(c.SP + 0x20n) === c.DP && c.q(c.SP + 0x28n) === 0n);
}

/* ---- H: a real scope with a LIVE resolver -> reported, never written ----- */
{
  const LIVE = A('0x1167ee248');
  const c = runCase({ res: LIVE });
  chk('H no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('H p=0 and nothing written', c.rep1d && c.rep1d.p === 0 &&
      c.q(c.SP + 0x18n + 0x10n) === LIVE, c.rec(0));
  chk('H the live scope is reported (why=live)', c.rec(0) && c.rec(0).why === 'live' &&
      c.rec(0).br === '0x1167ee248', c.rec(0));
  chk('H markers intact', c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') ===
      'rep0,rep1,rep2,y0,y1', c.marks);
}

/* ---- I: a clobbered XA-8 header is healed (nc41ba: ARR.length 131073) ---- */
{
  const c = runCase({ header: '0x20001' });
  chk('I no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('I header re-planted', c.q(c.XA - 0x08n) === 0x2000000020000000n);
  /* nc12x: the /rep2 reparm block heals FIRST (the verified ladder), so
     rep0d's own heal finds the header wide and books heal=0 -- the header
     IS wide either way (the assertion above), which is what the walk needs */
  chk('I rep0d win=1 (the reparm block healed first: heal=0)', c.rep0d &&
      c.rep0d.win === 1 && c.rep0d.heal === 0, c.rep0d);
  chk('I scope still patched', c.rep1d && c.rep1d.p === 1 &&
      c.q(c.SP + 0x18n + 0x10n) === 0n);
}

/* ---- J2: the heal is REFUSED when XA-16 cannot serve the retarget store ---
   (a zero vectorLength there would send the store down the grow-the-butterfly
   slow path: it would not land and ARR's butterfly would be replaced) */
{
  const c = runCase({ header: '0x20001', hprev0: true });
  chk('J2 no fault and no grow', c.faults.length === 0 && c.grows() === 0,
      { faults: c.faults.map((a) => '0x' + a.toString(16)), grows: c.grows() });
  chk('J2 rep0d win=0 heal=2 (refused, not attempted)', c.rep0d &&
      c.rep0d.win === 0 && c.rep0d.heal === 2, c.rep0d);
  chk('J2 nothing was written and the window is untouched',
      c.q(c.XA - 0x08n) === 0x20001n && c.q(c.arrCell + 0x08n) === c.XA);
  chk('J2 p=0', c.rep1d && c.rep1d.p === 0);
}

/* ---- J: window dead and unhealable -> no fault, and the retarget path ---- */
{
  const c = runCase({ header: '0x20001', healFail: true, noAddrof: false });
  chk('J no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('J the header was not planted', c.q(c.XA - 0x08n) === 0x20001n);
  chk('J rep0d win=0', c.rep0d && c.rep0d.win === 0, c.rep0d);
  chk('J p=0 and nothing written', c.rep1d && c.rep1d.p === 0 &&
      c.q(c.SP + 0x18n + 0x10n) === c.R);
  chk('J it said why (no cell: the header is unreadable)', c.rec(0) &&
      c.rec(0).why === 'nocell', c.rec(0));
  chk('J it never used a numeric get-by-val on the fake array (nc42ca)',
      c.retargets === 0, { rt: c.retargets });
  chk('J markers intact', c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m)).join(',') ===
      'rep0,rep1,rep2,y0,y1', c.marks);
}

/* ---- K: the second document reuses the proved member offset ------------- */
{
  const c = runCase({ twoDocs: true });
  chk('K no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('K both scopes patched', c.rep1d && c.rep1d.p === 2, c.rep1d && c.rep1d.p);
  chk('K frame scope zeroed', c.q(c.SP2 + 0x18n + 0x10n) === 0n);
  chk('K parent scope zeroed', c.q(c.SP + 0x18n + 0x10n) === 0n);
  chk('K rep2d flushed the last document', c.rep2d && c.rep2d.fl === 1, c.rep2d);
  chk('K both records name the same Document slot',
      c.rec(0).mo === 0x300 && c.rec(1).mo === 0x300, [c.rec(0).mo, c.rec(1).mo]);
}

/* ---- L: an R-holding object with no Document back-pointer is not patched -- */
{
  const c = runCase({ holder: 0x280 });
  chk('L no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('L the R holder was reported (nr>=1)', c.rec(0) && c.rec(0).nr >= 1, c.rec(0));
  chk('L it was not written', c.q(A('0x115700008')) === c.R);
  chk('L the real scope was still patched', c.rep1d && c.rep1d.p === 1);
}

/* ---- M: the nc40a/nc41 guard still refuses the integer band ------------- */
{
  const c = runCase({
    noise: [[0x40, '0x100000000'], [0x48, '0x100000008'], [0x50, '0x10000fff0'],
            [0x58, '0xffffffff'], [0x60, '0x200000000'], [0x68, '0x1ffffff000'],
            [0x70, '0x400000000'], [0x78, '0x116dc0191']]
  });
  chk('M no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('M none of the integer band was dereferenced',
      !c.reads.some((a) => a >= PTR_LO_BAD && a < 0x100010000n) &&
      c.reads.indexOf(0x100000018n) < 0 && c.reads.indexOf(0x200000000n) < 0 &&
      c.reads.indexOf(0x400000000n) < 0);
  chk('M the scope is still found behind the noise', c.rep1d && c.rep1d.p === 1);
}

/* ---- N: no case may grow ARR's butterfly (the window must survive) ------- */
{
  for (const opt of [{ vecMismatch: true }, { slot: 0x1800 }, { o: 0x20, koff: 0x20, decoy: true },
                     { twoDocs: true }, { header: '0x20001' }, { holder: 0x280 }]) {
    const c = runCase(opt);
    chk('N the window was never grown ' + JSON.stringify(opt), c.grows() === 0,
        { grows: c.grows(), faults: c.faults.map((a) => '0x' + a.toString(16)) });
    chk('N ARR.butterfly is still XA ' + JSON.stringify(opt), c.q(c.arrCell + 0x08n) === c.XA);
  }
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
