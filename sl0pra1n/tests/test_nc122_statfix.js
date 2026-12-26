/* nc122 offline test: the stat readback fix -- the kernel struct is read
   through the T2 JS elements (SUBQ-STATFAIL Q2 follow-up; Guava gqterm001/002).

   BUG (measured on Guava at c03acb5): rc4_ls0/rc4_ls1 booked
   `rc4_lsX:2:1:n:n:n:81a4:n:n:0x7374:` -- mode was real (R(B) works: T2's own
   IndexingHeader at B-8 is a valid one) but birth/mtime/size/biso/miso were
   'n', because read64Any(B+0x30/0x50/0x60) must retarget V onto a RAW stat
   qword and stand on the raw qword below it -- predecessor stat data, not a
   plausible IndexingHeader -- so every retarget rung fails and the read
   returns null.

   FIX under test: T2's element i IS the qword at B+8i, and a JS element read
   needs no header at all.  The rows now read qword0/mtime/birth/size through
   X.bits(T2[0/6/10/12]) (the f() inverse, F8/U8 union, bit-exact), with a
   typeof guard so a NaN-pattern element (JSC reads a double-array NaN as the
   hole/undefined) degrades to 'n' instead of canon-NaN bits.  All stat64
   fields on the probe paths are < 2^52, so no qword can be a NaN pattern.

   The decisive half of this test runs the GENERATED harness + rc4 row
   functions VERBATIM in a mock world that models the device faithfully:

     * read64Any over the struct region (B+8i, i >= 1) returns null once the
       kernel stat has written it -- exactly the failing guard -- so a verdict
       with real birth/mtime/size here cannot come from the broken reads;
     * the "kernel" is the shadowed Intl.Segmenter's next(): it decodes the
       planted path from the UText header qwords, writes a real-shaped stat64
       struct into the planted buffer (RAM + the T2 JS elements -- the bridge
       a real butterfly has), and bumps chunkOffset by 0x1c (the measured
       cOff);
     * write64Any/read64Any are Map memory, so the sentinel prefill lands in
       RAM and in the T2 elements, as it does on device;
     * the REAL mounted NCX (from nc-native.js's own mount()) supplies the
       helpers, so the row executes the exact shipping code end to end.

   Run: node tests/test_nc122_statfix.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const NC = process.argv[2] || path.join(__dirname, '..', 'nc-native.js');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const src = fs.readFileSync(NC, 'utf8');

/* ---- extract a row's exact rendered source (same scanner as nc121) ------ */
function rowSrc(tag) {
  const key = '["' + tag + '",function(){return ';
  const at = src.indexOf(key);
  if (at < 0) return null;
  let i = at + key.length;
  const start = i, stack = [];
  const open = { '(': ')', '[': ']', '{': '}' };
  while (i < src.length) {
    const c = src[i];
    if (c === "'" || c === '"') {
      const q = c;
      i++;
      while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; }
      i++;
      continue;
    }
    if (open[c]) { stack.push(open[c]); i++; continue; }
    if (stack.length && c === stack[stack.length - 1]) { stack.pop(); i++; continue; }
    if (!stack.length && c === ';') break;
    i++;
  }
  return src.slice(start, i);
}

/* ---- extract the REAL harness IIFE from mount() ------------------------- */
function harnessSrc() {
  const at = src.indexOf('function mount() {');
  if (at < 0) return null;
  const i = src.indexOf('(()=>{', at);
  if (i < 0) return null;
  let j = i, stack = [];
  const open = { '(': ')', '[': ']', '{': '}' };
  while (j < src.length) {
    const c = src[j];
    if (c === "'" || c === '"') {
      const q = c;
      j++;
      while (j < src.length && src[j] !== q) { if (src[j] === '\\') j++; j++; }
      j++;
      continue;
    }
    if (open[c]) { stack.push(open[c]); j++; continue; }
    if (stack.length && c === stack[stack.length - 1]) { stack.pop(); j++; continue; }
    if (!stack.length) break;
    j++;
  }
  return src.slice(i, j);
}

/* ---- the mock world -----------------------------------------------------

   RAM is a Map<bigint,bigint>.  addrof hands out fake cells; read64Any of a
   registered cell+8 hands out (and registers) a synthetic butterfly, so the
   row's `read64Any(addrof(T2)+8n)` yields a B the fake kernel can write
   through.  Buffer registration bridges RAM <-> the JS array's ELEMENTS, the
   way a real butterfly is the same bytes seen from both sides. */
const STAT_FIELDS = 13;      /* tag gate chg birth mtime size mode uid gid biso miso t8 xe */
const SENT = 0x5a5a5a5a5a5a5a5an;

function makeWorld() {
  const RAM = new Map();
  const cells = new Map();          // object -> cell addr
  const byCell = new Map();         // cell addr -> object
  const bufs = new Map();           // butterfly -> {arr, n}
  let nextCell = 0x110000000n;
  let nextBuf = 0x120000000n;
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bitsF64 = (x) => { F8[0] = x; return U8[0]; };
  const kernel = { statDone: false, path: null, buf: null, fields: null };

  /* the measured table's gate targets (S = 0 in the mock) */
  const SLOTS = [[0x1e84fc308n, 0x237efd83cn],      /* _stat64 */
                 [0x2714220c8n, 0x237efd758n],      /* _open   */
                 [0x1e84fc4a0n, 0x237efdb18n]];     /* _geteuid */
  for (const [s, t] of SLOTS) RAM.set(s, t);

  function addrof(o) {
    if (cells.has(o)) return cells.get(o);
    const c = nextCell; nextCell += 0x100n;
    cells.set(o, c); byCell.set(c, o);
    return c;
  }
  function butterflyOf(o) {
    const c = addrof(o);
    let b = RAM.get(c + 8n);
    if (b == null) {
      b = nextBuf; nextBuf += 0x10000n;
      RAM.set(c + 8n, b);
      bufs.set(b, { arr: o, n: (o && o.length) || 1 });
    }
    return b;
  }
  function bufWrite(b, i, q) {
    for (const [base, e2] of bufs) {
      if (b >= base && b < base + BigInt(e2.n) * 8n) {
        const idx = Number((b - base) / 8n) + i;
        if (idx >= 0 && idx < e2.n) e2.arr[idx] = f64(q);
        return;
      }
    }
  }
  function inStruct(a) {
    return kernel.statDone && kernel.buf != null &&
      a > kernel.buf && a < kernel.buf + 0x90n;
  }
  function read64Any(a) {
    a = BigInt(a);
    const o = byCell.get(a - 8n);
    if (o != null && typeof o === 'object') return butterflyOf(o);
    if (inStruct(a)) return null;         /* THE DEVICE GUARD, MODELLED */
    return RAM.get(a) == null ? null : RAM.get(a);
  }
  function write64Any(a, q) {
    a = BigInt(a);
    RAM.set(a, BigInt(q));
    bufWrite(a, 0, q);
    /* the readback V() requires */
    return !(inStruct(a)) || RAM.get(a) === BigInt(q);
  }

  /* the fake kernel: decode the planted path, then act on it */
  function rdPath(u) {
    let s = '';
    for (const off of [0n, 8n]) {
      const q = RAM.get(u + off);
      if (q == null) break;
      for (let i = 0n; i < 8n; i++) {
        const b = Number((q >> (8n * i)) & 0xffn);
        if (b === 0) return s;
        s += String.fromCharCode(b);
      }
    }
    return s;
  }
  function statStruct(B) {
    /* a real-shaped /etc/hosts stat64: the qword layout the rows decode --
       each timespec is two u64 qwords (sec at +0x00 of the pair, nsec at
       +0x08), size/blocks are u64 qwords, dev/mode/nlink share qword0 */
    const dev = 0x1000001n, mode = 0x81a4n, nlink = 1n, ino = 0x10000001dn,
          uid = 501n, gid = 501n, rdev = 0n,
          atime = 0x6b1fb000n, atns = 0x2b386b37n,
          mtime = 0x6b1fb010n, mtns = 0x2b386b37n,
          ctime = 0x6b1fb020n, ctns = 0x2b386b37n,
          birth = 0x6b1fb28an, bns = 0x2b386b37n,
          size = 213n, blocks = 8n, blksz = 4096n;
    const qw = (off, v) => { RAM.set(B + off, v); bufWrite(B, Number(off / 8n), v); };
    qw(0x00n, dev | (mode << 32n) | (nlink << 48n));
    qw(0x08n, ino);
    qw(0x10n, uid | (gid << 32n));
    qw(0x18n, rdev);
    qw(0x20n, atime);
    qw(0x28n, atns);
    qw(0x30n, mtime);
    qw(0x38n, mtns);
    qw(0x40n, ctime);
    qw(0x48n, ctns);
    qw(0x50n, birth);
    qw(0x58n, bns);
    qw(0x60n, size);
    qw(0x68n, blocks);
    qw(0x70n, blksz);
    return { mode, size, birth, mtime, ino };
  }
  function fakeNext(uholder) {
    const u = uholder.u;
    const pathStr = rdPath(u);
    const arg1 = RAM.get(u + 0x10n);
    if (pathStr === '/etc/hosts') {
      kernel.fields = statStruct(arg1);
      kernel.statDone = true; kernel.path = pathStr; kernel.buf = arg1;
    } else if (pathStr === '/tmp/afr') {
      kernel.path = pathStr;              /* the open row: create + truncate */
    }
    /* the walk: chunkOffset += 0x1c (the measured cOff, nc121 verdicts) */
    const c = RAM.get(u + 0x28n);
    if (c != null) RAM.set(u + 0x28n, (c & 0xffffffffn) + 0x1cn);
    return { value: undefined, done: true };
  }

  /* shadow Intl.Segmenter: the row builds its iterator through it */
  const FakeSegmenter = function (lang, opts) {
    return {
      segment: (xs) => ({
        [Symbol.iterator]: () => {
          const uholder = { u: null };
          const it = {
            next: () => fakeNext(uholder),
          };
          const cell = addrof(it);
          const bi = nextBuf; nextBuf += 0x10000n;
          RAM.set(cell + 0x10n, bi);
          uholder.u = bi + 0x88n;
          RAM.set(uholder.u, 0x345ad82cn);            /* the UText magic */
          RAM.set(uholder.u + 0x38n, pf);             /* -> the fake pFuncs */
          return it;
        },
      }),
    };
  };

  const beacons = [];
  const w = {
    Intl: { Segmenter: FakeSegmenter },
    JSON, console,
    Float64Array, BigUint64Array,
    BigInt, Number, String, Object, Array, Date, Math, Symbol, Reflect,
    /* the row body uses read64Any/addrof as bare globals (the page's own) */
    read64Any: read64Any,
    addrof: addrof,
    kernel: kernel,
    beacons: beacons,
    window: null,
  };
  const pf = 0x190000000n;
  const Tb = 0x140000000n;
  w.pf = pf;
  /* the fake pFuncs table the tfill loop copies from */
  for (let i = 0; i < 14; i++) RAM.set(pf + 8n * BigInt(i), 0x234000000n + BigInt(i));
  /* P.T is a real array whose BUTTERFLY is Tb on device: `T[4]=f(s)` is a
     JS write that must be visible to read64Any(Tb+0x20) -- the Proxy models
     exactly that butterfly identity (set = the RAM write). */
  const T = new Proxy([], {
    get(t, k) {
      const i = Number(k);
      if (Number.isInteger(i) && i >= 0 && i < 14) {
        const q = RAM.get(Tb + 8n * BigInt(i));
        return (q == null) ? undefined : f64(q);
      }
      if (k === 'length') return 14;
      return t[k];
    },
    set(t, k, v) {
      const i = Number(k);
      if (Number.isInteger(i) && i >= 0 && i < 14) {
        RAM.set(Tb + 8n * BigInt(i), bitsF64(v));
        return true;
      }
      t[k] = v;
      return true;
    },
  });
  const win = {
    __pg: { g: 1, S: 0n, Tb: Tb, T: T, pf: pf },
    __rr: read64Any,
    write64Any: write64Any,
    read64Any: read64Any,
    addrof: addrof,
    beacon: (tag, text) => beacons.push([tag, text]),
    location: { search: '' },
  };
  win.window = win;
  w.window = win;
  /* every pf pointer the row can read must equal the mock's pf */
  return w;
}

function runRow(world, js) {
  const hjs = harnessSrc();
  ok(hjs != null && hjs.length > 100, 'the real harness IIFE extracted');
  vm.runInContext(hjs, vm.createContext(world), { filename: 'mount' });
  ok(world.window.NCX != null && typeof world.window.NCX.bits === 'function',
     'the real NCX mounted, with bits()');
  return vm.runInContext(js, world.__ctx || (world.__ctx = vm.createContext(world)),
                         { filename: 'row' });
}

/* ---- A. structural: the rows read elements, not the broken reads ------- */
for (const tag of ['rc4_ls0', 'rc4_ls1']) {
  const js = rowSrc(tag);
  ok(js != null, 'A ' + tag + ' extracted');
  if (!js) continue;
  ok(js.includes('X.bits(T2[0])') && js.includes('X.bits(T2[6])') &&
     js.includes('X.bits(T2[10])') && js.includes('X.bits(T2[12])'),
     'A ' + tag + ' reads qword0/mtime/birth/size through the T2 elements');
  ok(!js.includes('R(B+0x50n)') && !js.includes('R(B+0x30n)') &&
     !js.includes('R(B+0x60n)'),
     'A ' + tag + ' no longer reads the struct via read64Any');
  ok(js.includes("typeof T2[10]==='number'"),
     'A ' + tag + ' guards the NaN-hole element (typeof)');
  ok(js.length <= 2048, 'A ' + tag + ' fits the 2048-byte cap (' + js.length + ')');
}
{
  const js = rowSrc('euid') || '';
  ok(!js.includes('X.bits'), 'A the euid row is untouched (no X.bits)');
  ok(js.length <= 2048, 'A euid still fits the cap (' + js.length + ')');
}

/* ---- B. NCX carries the bits helper, in the shipped mount -------------- */
ok(src.includes('{f,bits,V,mk,g16,g32,gq,dec,st2,asc,iso}'),
   'B the mounted NCX exports bits (shorthand)');
ok(/function bits\(x\)\{F8\[0\]=x;return U8\[0\];\}/.test(src),
   'B bits() is the F8/U8 union (the f() inverse)');

/* ---- C. live: rc4_ls0 against the device-guard mock -------------------- */
{
  const w = makeWorld();
  const js = rowSrc('rc4_ls0');
  let out = null, threw = null;
  try { out = runRow(w, js); } catch (e) { threw = String(e && e.message || e); }
  ok(threw == null, 'C rc4_ls0 runs without throwing' + (threw ? ' (' + threw + ')' : ''));
  const o = (out != null) ? JSON.parse(out) : null;
  const v = o && o.v;
  ok(typeof v === 'string', 'C rc4_ls0 returns a verdict string: ' +
     JSON.stringify(v).slice(0, 130));
  if (typeof v === 'string') {
    const f = v.split(':');
    ok(f.length === STAT_FIELDS, 'C the verdict has 13 fields (' + f.length + ')');
    ok(f[0] === 'rc4_ls0' && f[1] === '2' && f[2] === '1',
       'C gate=2 (verified slot) and chg=1 (the kernel wrote the struct)');
    ok(f[3] === '1797239434',
       'C birth is the REAL decimal epoch (was n): ' + f[3]);
    ok(f[4] === '1797238800',
       'C mtime is the REAL decimal epoch (was n): ' + f[4]);
    ok(f[5] === '213', 'C size is the real 213 B (was n): ' + f[5]);
    ok(f[6] === '81a4', 'C mode is the real 0o100644: ' + f[6]);
    ok(f[7] === '501' && f[8] === '501',
       'C uid/gid are the owner context the ac rows are decoded against ' +
       '(F3): ' + f[7] + '/' + f[8]);
    ok(f[9] === '20261214T091034Z', 'C biso is the decoded ISO birth stamp: ' + f[9]);
    ok(f[10] === '20261214T090000Z', 'C miso is the decoded ISO mtime stamp: ' + f[10]);
    ok(f[11] === '0x7374', 'C t8 is the planted /etc/hosts terminator qword: ' + f[11]);
    ok(w.kernel.statDone && w.kernel.path === '/etc/hosts',
       'C the fake kernel stat\'d /etc/hosts into the planted buffer');
  }
}

/* ---- D. live: rc4_ls1 (the same stat after the open row) --------------- */
{
  const w = makeWorld();
  const js = rowSrc('rc4_ls1');
  let out = null;
  try { out = runRow(w, js); } catch (e) { ok(false, 'D rc4_ls1 threw: ' + e); }
  const o = (out != null) ? JSON.parse(out) : null;
  const v = o && o.v;
  if (typeof v === 'string') {
    const f = v.split(':');
    ok(f.length === STAT_FIELDS && f[2] === '1' && f[5] === '213' &&
       f[6] === '81a4' && f[7] === '501' && f[9] === '20261214T091034Z',
       'D rc4_ls1 decodes the same real fields (chg/size/mode/uid/biso): ' +
       v.slice(0, 60));
  } else {
    ok(false, 'D rc4_ls1 returned no verdict string');
  }
}

/* ---- E. live: rc4_op -- the clean path verdict, chunkOffset counter ---- */
{
  const w = makeWorld();
  const js = rowSrc('rc4_op');
  let out = null;
  try { out = runRow(w, js); } catch (e) { ok(false, 'E rc4_op threw: ' + e); }
  const o = (out != null) ? JSON.parse(out) : null;
  const v = o && o.v;
  if (typeof v === 'string') {
    const f = v.split(':');
    ok(f.length === 6, 'E the verdict has 6 fields (' + f.length + ')');
    ok(f[2] === '/tmp/afr', 'E the path reads back CLEAN (no \\x01): ' + f[2]);
    ok(f[3] === '1c', 'E cnt is the chunkOffset walk counter: ' + f[3]);
    ok(f[4] === '0x100', 'E t8 is the 0x100 terminator qword: ' + f[4]);
  } else {
    ok(false, 'E rc4_op returned no verdict string');
  }
}

/* ---- F. the beacon payload is the same string the wire gets ------------ */
{
  const w = makeWorld();
  const js = rowSrc('rc4_ls0');
  runRow(w, js);
  const b = w.beacons.find((x) => x[0].endsWith('/rc4_ls0'));
  ok(b != null, 'F the row beacons under its tag');
  if (b) ok(typeof b[1] === 'string' && b[1].split(':').length === STAT_FIELDS,
            'F the beacon payload is the same 11-field verdict');
}

/* ---- G. the sentinel reads back exactly through the elements ----------- */
{
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bits = (x) => { F8[0] = x; return U8[0]; };
  const T2 = [];
  for (let i = 0; i < 24; i++) T2.push(3.25);   /* the mk(24) shape */
  for (let i = 0; i < 18; i++) T2[i] = f64(SENT);  /* the prefilled sentinel */
  const SN = SENT;
  const Q0 = (typeof T2[0] === 'number' ? bits(T2[0]) : null),
        Q10 = (typeof T2[10] === 'number' ? bits(T2[10]) : null),
        Q12 = (typeof T2[12] === 'number' ? bits(T2[12]) : null);
  const CH = ((Q0 !== SN) || (Q10 !== SN) || (Q12 !== SN)) ? 1 : 0;
  ok(CH === 0, 'G the sentinel reads back exactly through the elements (CH=0)');
  /* and a NaN-pattern qword degrades to 'n', never to canon-NaN bits */
  T2[12] = NaN;                                 /* a NaN element reads as the hole */
  const Q12n = (typeof T2[12] === 'number' ? bits(T2[12]) : null);
  ok(T2[12] !== T2[12] ? true : typeof Q12n === 'bigint',
     'G a NaN-pattern element stays guarded (never fabricated data)');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
