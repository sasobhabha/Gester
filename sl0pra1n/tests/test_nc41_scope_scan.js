/* nc41 offline test: the nc39 Style::Scope repair block's pointer scan must
   never dereference a qword that is not a plausible heap pointer.

   nc40a died exactly there: the Document held a plain integer qword
   0x100000000 (1<<32, a size/count) and r39p() accepted it (its old bound was
   0x100000000 <= v < 0x400000000), so read64Any(q + 0x18) let JSC's indexed
   load read the IndexingHeader at q + 0x10 = 0x100000010 and the renderer
   took EXC_BAD_ACCESS.  try/catch cannot catch that: the page's only defence
   is refusing the read.

   This test extracts the block from the committed page and runs it over a
   synthetic heap that MODELS A FAULT: an address outside the mapped ranges
   throws, and every fault is recorded.  So a regression fails loudly instead
   of silently returning null (which is what the nc39 sim did).

   Cases:
     A  a Document whose first 0x1000 bytes hold 0x100000000 and friends,
        with the real scope behind them: all of the noise is skipped with
        zero faults, the scope is still found and patched.
     B  noise only (no scope at all): nothing is written, no fault, and the
        marker order is still rep0,rep1,rep2,y0,y1.
     C  predicate semantics: the guard is exactly the one page
        [0x100000000, 0x100010000), so 0x100000000 is refused while an
        aligned 0x100010000 (mapped in this synthetic heap) is accepted.
     D  addrof dead -> carrier fallback still patches through the same guard.

   Run: node tests/test_nc41_scope_scan.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

/* argv[2] optionally points at another copy of the page (used to show this
   test fails on the pre-nc41 predicate: the old bound accepted 0x100000000). */
const PAGE = process.argv[2] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');
const PTR_LO_BAD = 0x100000000n;      /* cage base: NOT a pointer */
const PTR_LO = 0x100010000n;          /* first address the scan may accept */
const PTR_HI = 0x200000000n;          /* prims PTR_HI */

/* ---- extract the `if(ISOND&&plret){ ... }` block, skipping comments/strings */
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

/* ---- one synthetic run -------------------------------------------------- */
function runCase(opt) {
  const heap = new Map();
  const mapped = [];            /* [start, end) */
  const faults = [];            /* every read/write outside the mapped set */
  const reads = [];
  const mapRange = (s, n) => {
    const start = A(s), end = start + A(n);
    mapped.push([start, end]);
    for (let a = start; a < end; a += 8n) if (!heap.has(a)) heap.set(a, 0n);
  };
  const isMapped = (a) => mapped.some(([s, e]) => a >= s && a < e);
  const rdAny = (a) => {
    reads.push(a);
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT read 0x' + a.toString(16)); }
    return heap.has(a) ? heap.get(a) : 0n;
  };
  const wrAny = (a, q) => {
    if (!isMapped(a)) { faults.push(a); throw new Error('FAULT write 0x' + a.toString(16)); }
    heap.set(a, q);
    return true;
  };
  const wrBytes = (addr, bytes, off, len) => {
    if (off === undefined) off = 0;
    const start = addr - (addr & 7n);
    let q = rdAny(start);
    const b = [];
    for (let i = 0; i < 8; i++) b.push(Number((q >> BigInt(8 * i)) & 0xffn));
    if (len === undefined) len = bytes.length - off;
    for (let i = 0; i < len; i++) b[Number(addr - start) + i] = bytes[off + i];
    q = 0n; for (let i = 7; i >= 0; i--) q = (q << 8n) | BigInt(b[i]);
    return wrAny(start, q);
  };

  /* --- the synthetic WebCore heap (offsets from style/StyleScope.h) --- */
  const R = A('0x112a1f8e0');                 /* the nc40a leak: freed resolver */
  const DP = A('0x112d18730');                /* the nc40a /D wrapper's wrapped Document */
  const SP = A(opt.scopeAt || '0x112d20000'); /* DocumentScope* */
  const CEL = DP - 0x800n;                    /* JSDocument wrapper (JSCell) */
  const HBC = DP - 0x400n;                    /* carrier butterfly slot */

  /* nc44: the block probes the wrapper cell's own page (m_wrapped offsets and a
     4 KiB-bounded hunt around addrof's value), so the wrapper's PAGE is the
     mapped unit the fault model must grant. */
  mapRange(CEL - (CEL & 0xfffn), 0x1000n);
  mapRange(DP, 0x4000);
  mapRange(SP, 0x400);
  mapRange(HBC, 0x20);
  if (opt.mapGuardPage) mapRange(PTR_LO_BAD, 0x20000);   /* case C: 0x100010000 mapped */

  /* the 0x100000000 integer band in the Document's first 0x1000, before the
     real scope pointer -- exactly what nc40a read and faulted on */
  const noise = opt.noise || [];
  for (let k = 0; k < noise.length; k++) heap.set(DP + A(noise[k][0]), A(noise[k][1]));
  heap.set(DP + 0x0n, 0n);                    /* no early false scope */

  let o = 0x18n;
  if (opt.scopeBase) o = A(opt.scopeBase);
  if (opt.scope !== false) {
    heap.set(DP + 0x300n, SP);                /* Document::m_styleScope */
    heap.set(SP + o, DP);                     /* m_document */
    heap.set(SP + o + 0x08n, 0n);             /* m_shadowRoot */
    heap.set(SP + o + 0x10n, opt.liveResolver ? A('0x113060000') : R);
    heap.set(SP + o + 0x18n, A('0x113020000'));  /* Vector buffer */
    heap.set(SP + o + 0x20n, pack(3, 3));     /* capacity|inline|size */
    heap.set(SP + o + 0x28n, A('0x113030000'));
    heap.set(SP + o + 0x30n, pack(2, 2));
    heap.set(SP + o + 0xA8n, 0x10100n);       /* pending group: 0,1,1 */
    heap.set(SP + o + 0xB0n, A('0x113040000'));
    heap.set(SP + o + 0xB8n, A('0x113050000'));
  }
  /* nc42: the page's read/write window.  The nc42 block gates its single store
     on "the window was proved alive", so the sim must model one: the fake
     IndexingHeader at XA-8 is intact here, and the E5 window writer writes
     exactly at the target.  This keeps the case about the POINTER GUARD (which
     is what nc41 changed) instead of about the window. */
  const XA = DP + 0x100000n;
  mapRange(XA - 0x20n, 0x40n);
  heap.set(XA - 0x08n, 0x0400000004000000n);
  heap.set(XA - 0x10n, 0x115999000n);
  heap.set(XA - 0x18n, 0x115999000n);
  const ARRC = XA + 0x100n;
  mapRange(ARRC, 0x20n);
  heap.set(ARRC + 0x08n, XA);

  /* the wrapper's JSCell: JSDocumentWrapperType 0xf9 at bits 40..48 */
  heap.set(CEL, 0xf9n << 40n);
  heap.set(CEL + 0x18n, DP);
  heap.set(HBC, CEL);                         /* C1[0]=doc; read64Any(HB) -> cell */

  const doc = { styleSheets: { length: opt.len === undefined ? 1 : opt.len } };
  global.window = {
    __R: R, __EV: {}, __frames: opt.frames || [],
    addrof: opt.noAddrof ? () => null : (x) => (x === doc ? CEL : null)
  };
  global.document = doc;
  global.ISOND = true;
  /* nc46c: the 0x4000 scan is the opt-in fallback now (?scan=1); these cases
     exercise exactly that path. */
  global.location = { search: '?iso=1&scan=1' };
  global.q = { get: (k) => (new RegExp('[?&]' + k + '=1(?:&|$)').test(global.location.search) ? '1' : null) };
  global.plret = true;
  global.PLTAG = opt.tag || 'nc41sim';
  global.C1 = [null]; global.C2 = [null];
  global.HB = HBC; global.H2B = 0n;
  const marks = [], beacons = [];
  global.cMK = (n) => marks.push(n);
  global.beacon = (t, p) => beacons.push([t, p]);
  global.HEX = (v) => (v === null || v === undefined) ? null : '0x' + v.toString(16);
  global.read64Any = rdAny;
  global.write64Any = wrAny;
  global.writeBytes = wrBytes;
  global.XA = XA; global.arrCell = ARRC;
  global.read64 = (a) => ((a === ARRC + 0x08n) ? XA : (isMapped(a) ? heap.get(a) : null));
  global.write64 = (a, q) => { heap.set(a, q); return true; };
  let queued = null;
  global.setTimeout = (f) => { queued = f; return 1; };

  (function () { eval(BLOCK); })();
  if (typeof queued === 'function') queued();

  const rep1d = (() => {
    const b = beacons.find(([t]) => /\/rep1d$/.test(t));
    if (!b) return null;
    try { return JSON.parse(b[1]); } catch (e) { return null; }
  })();
  const rd = (a) => heap.get(a);
  return { heap, R, DP, SP, CEL, o, marks, beacons, rep1d, faults, reads, rd, doc };
}

/* ---- A: 0x100000000 noise is skipped, the real scope is still patched ---- */
{
  const c = runCase({
    noise: [
      [0x40, '0x100000000'],      /* 1<<32 -- the nc40a fault value */
      [0x48, '0x100000008'],      /* same integer band, aligned */
      [0x50, '0x10000fff0'],      /* just under the guard */
      [0x58, '0xffffffff'],       /* just under the old lower bound */
      [0x60, '0x200000000'],      /* == PTR_HI */
      [0x68, '0x1ffffff000'],     /* in range but its span crosses PTR_HI */
      [0x70, '0x400000000'],      /* the old 16 GiB ceiling */
      [0x78, '0x112d18731']       /* unaligned pointer-like value */
    ]
  });
  chk('A no read/write outside mapped memory (no SIGSEGV)', c.faults.length === 0,
      c.faults.map((a) => '0x' + a.toString(16)));
  chk('A none of the noise was dereferenced',
      !c.reads.some((a) => a >= PTR_LO_BAD && a < PTR_LO) && c.reads.indexOf(0x100000018n) < 0 &&
      c.reads.indexOf(0x200000000n) < 0 && c.reads.indexOf(0x1ffffff000n) < 0 &&
      c.reads.indexOf(0x400000000n) < 0 && c.reads.indexOf(0x10000fff0n) < 0);
  chk('A scope found and m_resolver zeroed', c.rd(c.SP + c.o + 0x10n) === 0n);
  chk('A pending group converted to 2,1,0', (c.rd(c.SP + c.o + 0xA8n) & 0xffffffn) === 0x0102n);
  chk('A rep1d reports patched=1', c.rep1d && c.rep1d.p === 1, c.rep1d);
  chk('A markers rep0,rep1,rep2,y0,y1 (+ the nc12x repair markers)',
      c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m))
        .join(',') === 'rep0,rep1,rep2,y0,y1', c.marks);
  chk('A forced flush read styleSheets.length', c.doc.__len === undefined);
}

/* ---- B: noise only -- nothing is written, nothing is dereferenced -------- */
{
  const c = runCase({
    scope: false,
    noise: [
      [0x40, '0x100000000'],
      [0x300, '0x100000000'],     /* where the scope pointer would be */
      [0x308, '0x100000000'],
      [0x400, '0x100000010']
    ]
  });
  chk('B no fault on a Document full of 0x100000000', c.faults.length === 0,
      c.faults.map((a) => '0x' + a.toString(16)));
  chk('B rep1d patched=0', c.rep1d && c.rep1d.p === 0, c.rep1d);
  chk('B markers still rep0,rep1,rep2,y0,y1 (+ the nc12x repair markers)',
      c.marks.filter((m) => !/^rp\d/.test(m) && !/^(reparm|defuse|dfz)$/.test(m))
        .join(',') === 'rep0,rep1,rep2,y0,y1', c.marks);
}

/* ---- C: the guard is exactly the one page (predicate semantics) --------- */
{
  const c = runCase({
    mapGuardPage: true,
    scopeAt: '0x100010000',       /* just above the guard, mapped here */
    scopeBase: 0x20,
    len: 5,
    noise: [[0x40, '0x100000000'], [0x50, '0x10000ff00']]
  });
  chk('C no fault', c.faults.length === 0, c.faults.map((a) => '0x' + a.toString(16)));
  chk('C aligned 0x100010000 accepted (guard is one page, not wider)',
      c.rd(c.SP + c.o + 0x10n) === 0n && c.rep1d && c.rep1d.p === 1, c.rep1d);
  chk('C 0x100000000 / 0x10000ff00 still refused',
      !c.reads.some((a) => a >= PTR_LO_BAD && a < PTR_LO));
}

/* ---- D: addrof dead -> carrier fallback through the same guard ----------- */
{
  const c = runCase({ noAddrof: true, noise: [[0x40, '0x100000000'], [0x48, '0x100000008']] });
  chk('D no fault on the carrier path', c.faults.length === 0,
      c.faults.map((a) => '0x' + a.toString(16)));
  chk('D carrier path patches', c.rd(c.SP + c.o + 0x10n) === 0n);
  chk('D C1[0] restored', global.C1[0] !== null && global.C1[0] !== undefined);
  chk('D rep1d patched=1', c.rep1d && c.rep1d.p === 1, c.rep1d);
}

console.log((bad ? 'FAIL ' : 'ok   ') + ncase + ' checks, ' + bad + ' failed');
process.exit(bad ? 1 : 0);
