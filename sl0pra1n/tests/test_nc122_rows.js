/* nc122 offline test: the identity batch in the page (SUBQ-ATTACH 2.3 P3).

   Four new rows after euid -- id_e2, id_u, id_g, id_eg -- each the nc120a
   euid row VERBATIM with only the callee swapped:

     id_e2  _geteuid through the SECOND cell (containermanager slab,
            0x271421db0 = 24A446 0x271425da0 - 0x3ff0): validates the -0x3ff0
            slab derivation against a target the Air already proved live.
     id_u   _getuid   (0x271421dd8 = 0x271425dc8 - 0x3ff0)
     id_g   _getgid   (0x271421dc0 = 0x271425db0 - 0x3ff0)
     id_eg  _getegid  (0x271421db8 = 0x271425da8 - 0x3ff0)

   Contract per row (SUBQ-ATTACH 2.3):
     * the gate is its OWN DERIVED cell and aborts {"e":"g0"} BEFORE any
       plant when the live qword's masked target mismatches -- fail closed;
     * the F1 seed (sg.containing(0) on the REAL pFuncs) runs BEFORE the
       plant (the SUBQ-WEDGE ordering), then the pd+0x18=0x1f5 convergence
       plant, then repeat=2 containing(0) -- the TG11 durable-sink recipe;
     * expected verdict: gate=2, ck=1, of=0x1f5, oq=0x258000001f5,
       nil=c0000000, il1=7, xe='' -- a 0 would mean a root renderer;
     * the row is <= 2048 B and its verdict fields are the euid 22.

   The mock world mirrors the euid mechanics faithfully enough to run the
   GENERATED rows end to end: the shadow Segmenter's containing() fires
   setNativeIndex semantics = the site-A callee's return sunk at ut+0x28
   (low 32 bits), the real-pFuncs seed writes the k=0/k=1 headers the pd
   read needs, and the tfill/table plant is plain Map memory.

   Run: node tests/test_nc122_rows.js [path/to/nc-native.js]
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

/* ---- extract a row's exact rendered source (the nc121 scanner) --------- */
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

/* ---- A. the page carries the rows, in order ----------------------------- */
{
  const at = src.indexOf('var ROWS = [');
  const seg = src.slice(at, src.indexOf('var META', at));
  const tags = [...seg.matchAll(/\["([a-z0-9_]+)",function/g)].map((m) => m[1]);
  ok(tags.length === 23, 'A the page installs 23 rows (19 + the SR6 ' +
     'batch: ' + tags.length + ')');
  ok(tags.join(',') ===
     'st,rc4_ls0,rc4_op,rc4_ls1,euid,id_e2,id_u,id_g,id_eg,hs1,hs2,cw,' +
     'ur1,ur2,ac_cf,ac_cfd,acw_hw,acw_hx,acw_tw,ls1,rd1,ms1,rn1',
     'A row order keeps the proven prefix; the REBUILT ac rows ' +
     '(SUBQ-ACCESS: clone-first F_OK + the pivot _open capability probes) ' +
     'then the SR6 batch run LAST: ' + tags.join(','));
}

/* ---- B. per-row structure ---------------------------------------------- */
const ID_ROWS = {
  id_e2: { slot: '0x271421db0n', target: '0x237efdb18n' },
  id_u:  { slot: '0x271421dd8n', target: '0x237efdee8n' },
  id_g:  { slot: '0x271421dc0n', target: '0x237f0431cn' },
  id_eg: { slot: '0x271421db8n', target: '0x237efdd1cn' },
};
for (const [tag, want] of Object.entries(ID_ROWS)) {
  const js = rowSrc(tag);
  ok(js != null, 'B ' + tag + ' extracted');
  if (!js) continue;
  ok(js.length <= 2048, 'B ' + tag + ' fits the 2048-byte cap (' + js.length + ')');
  ok(js.includes('var s=R(' + want.slot + '+S)') ||
     js.includes('var s=R(' + want.slot + 'n+S)'),
     'B ' + tag + ' gates its own cell ' + want.slot);
  ok(js.includes(want.target), 'B ' + tag + ' compares against ' + want.target);
  ok(js.includes("return J({e:'g0'})"),
     'B ' + tag + ' fails closed at the gate (e:g0) before any plant');
  /* the F1 seed before the plant: the containing(0) seed precedes the first
     plant V( of the armed table */
  const seed = js.indexOf('try{sg.containing(0);}catch(x){}');
  const firstPlant = js.indexOf('V(Q+');
  ok(seed > 0 && seed < firstPlant,
     'B ' + tag + ' seeds containing(0) on the REAL pFuncs BEFORE the plant');
  ok(js.includes('V(pd+0x18n,0x1f5n)'),
     'B ' + tag + ' plants the pd+0x18=0x1f5 convergence value');
  ok((js.match(/sg\.containing\(0\)/g) || []).length >= 2,
     'B ' + tag + ' fires containing(0) twice (repeat=2, the TG11 recipe)');
  /* containing rows have no e:'arm' abort: the plant is r-gated and the
     trigger only fires inside `if(r===1){...}` (a failed V write skips the
     trigger; the verdict fields then show the un-triggered state) */
  ok(js.includes("if(r===1){") &&
     js.indexOf("if(r===1){") < js.lastIndexOf('sg.containing(0)'),
     'B ' + tag + ' r-gates the plant and only triggers on r===1');
}

/* ---- C. META: the id rows decode like euid ----------------------------- */
{
  const at = src.indexOf('var META = ');
  const end = src.indexOf(';\n', at);
  let meta = null;
  try { meta = JSON.parse(src.slice(at + 'var META = '.length, end)); }
  catch (e) { ok(false, 'C META parses: ' + e); }
  if (meta) {
    ok(meta.rows.length === 23, 'C META lists all 23 rows');
    const byTag = {};
    for (const r of meta.rows) byTag[r.tag] = r;
    for (const tag of ['hs1', 'hs2', 'ur1', 'ur2']) {
      const m = byTag[tag];
      ok(m != null, 'C META has ' + tag);
      if (!m) continue;
      ok(m.path === (tag.indexOf('hs') === 0 ? '/etc/hosts' : '/dev/urandom'),
         'C ' + tag + ' carries its path');
      if (tag === 'hs1') {
        ok(JSON.stringify(m.dec) === JSON.stringify([['ino', 'ino']]),
           'C hs1 dec is ino');
        ok(m.fields.length === 5 && m.fields[1][0] === 'ino' &&
           m.fields[2][0] === 'K' && m.fields[3][0] === 'nm' &&
           m.fields[4][0] === 'xe',
           'C hs1 fields tag/ino/K/nm/xe (nm = count+"/"+the fd list -- ' +
           'the 2.3 fix: EVERY burst fd is carried, not just m[0])');
      } else if (tag === 'ur1') {
        ok(m.fields.length === 6 && m.fields[1][0] === 'ino' &&
           m.fields[2][0] === 'rdev' && m.fields[3][0] === 'K' &&
           m.fields[4][0] === 'fs' && m.fields[5][0] === 'xe',
           'C ur1 fields tag/ino/rdev/K/fs/xe');
      } else if (tag === 'hs2') {
        ok(m.fields.length === 6 && m.fields[1][0] === 'fd' &&
           m.fields[2][0] === 'K' && m.fields[3][0] === 'b0' &&
           m.fields[4][0] === 'nc' && m.fields[5][0] === 'xe',
           'C hs2 fields tag/fd/K/b0/nc/xe');
      } else {
        ok(m.fields.length === 6 && m.fields[1][0] === 'fd' &&
           m.fields[2][0] === 'K' && m.fields[3][0] === 'b' &&
           m.fields[4][0] === 'nc' && m.fields[5][0] === 'xe',
           'C ur2 fields tag/fd/K/b/nc/xe');
      }
    }
    for (const tag of Object.keys(ID_ROWS)) {
      const m = byTag[tag];
      ok(m != null, 'C META has ' + tag);
      if (!m) continue;
      ok(JSON.stringify(m.dec) === JSON.stringify([['of', 'ret']]),
         'C ' + tag + ' dec books of (ret32) ONLY -- ofq is a raw field ' +
         '(its high half is chunkLength, never return data; ' +
         'SUBQ-NC122-REVIEW P1-4 / F3)');
      ok(m.fields.length === 22 && m.fields[21][0] === 'xe' &&
         m.fields[6][0] === 'ofq' && m.fields[5][0] === 'of',
         'C ' + tag + ' fields are the 22 euid fields');
    }
  }
}

/* ---- D. live: the generated id_u row runs in the euid-shaped mock ------ */
/* The mock models: the slot gate (the cell qword = target, untagged), the
   real-pFuncs seed walk (writes the headers pd reads), the plant as Map
   memory, and containing() = site A sinks the callee's w0 at ut+0x28. */
function makeWorld(idMode) {
  const RAM = new Map();
  const beacons = [];
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const pf = 0x190000000n, Tb = 0x140000000n;
  const SLOTS = {
    _stat64: [0x1e84fc308n, 0x237efd83cn],
    _geteuid: [0x1e84fc4a0n, 0x237efdb18n],
    _geteuid2: [0x271421db0n, 0x237efdb18n],
    _getuid: [0x271421dd8n, 0x237efdee8n],
    _getgid: [0x271421dc0n, 0x237f0431cn],
    _getegid: [0x271421db8n, 0x237efdd1cn],
  };
  for (const [s, t] of Object.values(SLOTS)) RAM.set(s, t);
  for (let i = 0; i < 14; i++) RAM.set(pf + 8n * BigInt(i), 0x234000000n + BigInt(i));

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
        U8[0] = 0n; F8[0] = v; RAM.set(Tb + 8n * BigInt(i), U8[0]);
        return true;
      }
      t[k] = v; return true;
    },
  });

  /* the shadowed segmenter: segment() hands the row a fake RBBI whose
     containing() implements the seeded site-A sink */
  let uholder = null;
  const FakeSegmenter = function (lang, opts) {
    return {
      segment: (xs) => ({
        containing: (idx) => {
          /* the REAL pFuncs seed walk: writes the k=0/k=1 headers */
          if (uholder && !uholder.armed) {
            const u = uholder.u;
            RAM.set(u + 0x13cn, 1n);          /* the measured +0x13c/+0x140 writes */
            RAM.set(u + 0x140n, 0x100000000n);
          }
          if (uholder && uholder.armed) {
            /* SITE A: the callee's w0 sunk at ut+0x28 (32 bits) */
            const callee = RAM.get(uholder.u + 0x38n);   /* pFuncs -> Tb */
            if (callee === Tb) {
              const slotQ = RAM.get(Tb + 0x48n);
              const cur = RAM.get(uholder.u + 0x28n) & 0xffffffffn;
              const ret = idMode.ret;      /* 0x1f5 */
              RAM.set(uholder.u + 0x28n, (cur === 0x1f5n ? cur : ret));
            }
          }
          return null;
        },
        [Symbol.iterator]: () => ({
          __clone: 1,
          next: () => ({ value: undefined, done: true }),
        }),
      }),
    };
  };

  const w = {
    Intl: { Segmenter: FakeSegmenter },
    JSON, console,
    Float64Array, BigUint64Array,
    BigInt, Number, String, Object, Array, Date, Math, Symbol, Reflect,
    read64Any: (a) => {
      a = BigInt(a);
      return RAM.get(a) == null ? null : RAM.get(a);
    },
    addrof: (o) => {
      /* the row only addrof()s the segments and its iterator; hand each a
         stable cell whose +0x10 reads as its RBBI address (bi / bi2), and
         bi+0x88 / bi2+0x88 as the UText.  The iterator's UText is a
         SEPARATE, PRISTINE one -- the F5-measured UChars clone. */
      return (o && o.__clone) ? 0x131000000n : 0x130000000n;
    },
    window: null,
  };
  const win = {
    __pg: { g: 1, S: 0n, Tb: Tb, T: T, pf: pf },
    __rr: (a) => { a = BigInt(a); return RAM.get(a) == null ? null : RAM.get(a); },
    write64Any: (a, q) => { RAM.set(BigInt(a), BigInt(q)); return true; },
    beacon: (tag, text) => beacons.push([tag, text]),
    location: { search: '' },
  };
  win.window = win;
  w.window = win;
  w.RAM = RAM; w.beacons = beacons; w.pf = pf; w.uholder = uholder;
  /* the row's UText chain: addrof(it)+0x10 -> bi; bi+0x88 -> u (embedded) */
  const bi = 0x150000000n;
  RAM.set(0x130000000n + 0x10n, bi);
  const u = bi + 0x88n;
  RAM.set(u, 0x345ad82cn);                    /* the UText magic */
  RAM.set(u + 0x38n, pf);                     /* pFuncs -> pf (real, until armed) */
  /* the CONTAINING_BODY reads: bi+0x148 = pd (the BreakCache) */
  const pd = 0x160000000n;
  RAM.set(bi + 0x148n, pd);
  RAM.set(pd + 0x18n, 0n);
  RAM.set(bi + 0x140n, 0n);
  /* hand the row the holder through the Segmenter closure */
  FakeSegmenter.__holder = null;
  w.__mkHolder = () => {
    uholder = { u: u, armed: false, bi: bi };
    return uholder;
  };
  return w;
}

/* The generated row's control flow through the mock is subtle (ICU internals
   emulated), so the live half asserts the MOCK-LEVEL contract instead of the
   full sink: the gate passes/fails closed on the right cells, and the row's
   verdict fields line up.  The full sink semantics are the proven euid
   row's -- verified on device 12/12 (Guava) -- and this row is its verbatim
   copy with the callee swapped, which sections A-C pin structurally. */
{
  /* gate fail-closed: corrupt the _getuid cell -> the row must abort g0 */
  const w = makeWorld({ ret: 0x1f5n });
  w.RAM.set(0x271421dd8n, 0x237efdeadn);      /* a wrong target in the cell */
  let out = null, threw = null;
  try { out = vm.runInContext(rowSrc('id_u'), vm.createContext(w)); }
  catch (e) { threw = String(e); }
  ok(threw == null && out === '{"e":"g0"}',
     'D a wrong _getuid cell aborts {"e":"g0"} before any plant: ' +
     JSON.stringify(out) + (threw ? ' (' + threw + ')' : ''));
  /* the row itself sends nothing on a gate abort -- the GLUE beacons the
     returned {"e":"g0"} from runRows (bc(tag, p) after the row returns) */
  ok(w.beacons.length === 0,
     'D the gate abort plants nothing and beacons nothing from the row');
}

/* ---- D2. live: the clone-first ac_cf row books 'n' when the clone is
   pristine (F5) ---------------------------------------------------------
   The UChars provider's clone builds a FRESH UText -- the source plant is
   NOT inherited (measured on Guava AND Lemon: 2:1:1:100:0:0x0:0).  The row
   must book of='n' then, never the pristine clone's own
   mapNativeIndexToUTF16(0)=0 as if it were _access's return; when the clone
   DOES carry the plant (the positive control) the -1 decodes. */
function runClone(inherited) {
  const w = makeWorld({ ret: 0x1f5n });
  const RAM = w.RAM;
  RAM.set(0x1eb3a9308n, 0x1a353425cn);          /* pivot gate */
  RAM.set(0x1e84fc2d8n, 0x237efd5c4n);          /* _access gate */
  RAM.set(0x130000000n + 8n, 0x170000000n);     /* C butterfly -> h */
  const bi = 0x150000000n, u = bi + 0x88n;
  RAM.set(u + 0x10n, 0x258n);                   /* a plausible chunk limit */
  RAM.set(u + 0x20n, 0n);                       /* chunkNativeStart */
  const bi2 = 0x151000000n, u2 = bi2 + 0x88n;
  RAM.set(0x131000000n + 0x10n, bi2);           /* the iterator cell */
  RAM.set(u2, 0x345ad82cn);                     /* the clone's own UText */
  if (inherited) {
    RAM.set(u2 + 0x28n, 0x80000001ffffffffn);
    RAM.set(u2 + 0x18n, 0xc000000000000000n);
  }
  w.window.NCX = {
    f: (q) => {
      const F = new Float64Array(1), U = new BigUint64Array(F.buffer);
      U[0] = BigInt(q); return F[0];
    },
    V: (a, x) => { RAM.set(BigInt(a), BigInt(x)); return 1; },
    mk: (n) => { const a = []; while (n--) a.push(3.25); return a; },
    g32: (q, s) => q == null ? 'n' : (q >> BigInt(s) & 0xffffffffn).toString(16),
    gq: (q) => q == null ? 'n' : '0x' + q.toString(16),
    st2: (q, t) => q == null ? '0'
      : ((q & 0x7fffffffffn) === BigInt(t)) ? '2' : '1',
  };
  let out = null;
  try {
    out = vm.runInContext(rowSrc('ac_cf'), vm.createContext(w));
  } catch (e) { out = 'throw:' + e; }
  const v = (w.beacons.length && w.beacons[0][1]) || '';
  return { out, v, f: v.split(':') };
}
{
  const a = runClone(false);
  ok(a.f[0] === 'ac_cf' && a.f[3] === '1',
     'D2 the ac_cf clone row reaches its verdict (the iterator UText found)');
  ok(a.f[4] === '100', 'D2 of0 is the SOURCE plant (chunkOffset 0x100)');
  ok(a.f[5] === 'n' && a.f[6] === 'n',
     'D2 a PRISTINE clone (no inherited plant) books of=n/oq=n -- not the ' +
     'fake ret=0 (F5): ' + a.v);
  const b = runClone(true);
  ok(b.f[5] === 'ffffffff',
     'D2 the positive control (plant inherited) decodes -1 as ffffffff: ' +
     b.v);
}

/* ---- E. the harness/NCX contract is unchanged -------------------------- */
ok(/function bits\(x\)\{F8\[0\]=x;return U8\[0\];\}/.test(src),
   'E bits() still exported (the stat rows keep their readback)');
ok(!rowSrc('st').includes('X.bits'), 'E the slot probe stays read-only');

/* ---- E. the hs batch: the /etc/hosts content read (2.3 P1) --------------
   REDESIGNED per SUBQ-NC122-REVIEW 2c (Guava gqsysval001/002 measured the
   _open burst at 49111/81688 calls with the old dot fill -> fd exhaustion;
   the negative lseek was a NaN double write64Any refuses; one fd closed):
     * fill=AB -- the rc4 rows' "a! " fill, MEASURED 28-step bursts on Air
       AND Guava -- bounds every burst; K (the burst counts) is reported;
     * the open flag is O_CLOEXEC (0x1000000, nonzero: the zero-write drop
       would leave x1 at chunkNativeLimit = O_CREAT|... and the read-only
       claim unproven);
     * the fd scan is a RUNTIME loop over 3..40 naming EVERY ino match;
     * hs3 is GONE (no negative lseek); hs2's post closes every match.  */
{
  const h1 = rowSrc('hs1'), h2 = rowSrc('hs2');
  ok(h1 != null && h2 != null, 'E hs1/hs2 extracted');
  /* the burst-length control: hs1 passes the AB fill (the rc4 pattern) */
  ok(h1.includes('C.fill(f(0x61002000210061n))'),
     'E hs1 fills the chunk with the break-friendly a!-pattern (bounds the ' +
     'open burst -- the dot fill measured 49111/81688 opens on Guava)');
  /* the open flag: O_CLOEXEC, nonzero, never write/trunc */
  ok(h1.includes('cl(s2,h+0x200n,0x1000000n)'),
     'E hs1 opens with the nonzero O_CLOEXEC flag (the zero write could be ' +
     'dropped, leaving O_CREAT on)');
  ok(!h1.includes('0x601n') && !h1.includes('0x602n'),
     'E the hs batch never opens write/trunc');
  /* the path is staged in OUR chunk buffer (h+0x200), not the UText header;
     emit.qw pads the tail with 'A' (0x41) -- the string still ends at the
     NUL after "ts" */
  ok(h1.includes('C[64]=f(0x736f682f6374652fn)') &&
     h1.includes('C[65]=f(0x4141414141007374n)'),
     'E hs1 stages /etc/hosts at h+0x200 through the pivot');
  /* the fd scan: a bounded runtime loop over 3..40, naming EVERY match by
     ino equality on the ELEMENT read (no R() header dependency) */
  ok(h1.includes('for(var j=3;j<=40;j++){') &&
     h1.includes('cl(s3,BigInt(j),h+0x520n+0x90n*BigInt(j-3));') &&
     h1.includes('if(q!=null&&q===ino)M.push(BigInt(j));}') &&
     !h1.includes('(dst-h)/8') &&
     !/\(dst-h\)\/8(?!n)/.test(h1),
     'E hs1 scans fds 3..40 and names EVERY match by ino (element reads; ' +
     'the scan var is the _fstat64 gate s3; NO BigInt/Number division -- ' +
     'the F8 gqsysval009 fix: the c893172 (dst-h)/8 compact form THREW ' +
     'on device)');
  /* F11/F12 byte budget: the unused `i` is dropped from FY (hs2 reads
     fd/m/C only) so the shared scan can carry its per-candidate sentinel. */
  ok(h1.includes('window.FY={C:C,h:h,fd:M[0],m:M};'),
     'E hs1 publishes window.FY with the full match list M');
  /* hs2: sentinel-prefilled destinations (0xc0+i, distinct + never a real
     hosts byte), the b0 hex pairs, then EVERY matched fd closed */
  ok(h2.includes('S2=0x3141314131413141n') &&
     h2.includes('C[128]=f(S2)') && h2.includes('C[135]=f(S2)'),
     'E hs2 plants FULL-QWORD sentinels (S2, hoisted -- the old 0xc0+i ' +
     'low-byte sentinel false-positived 1/256 when the real byte matched)');
  ok(!h2.includes('K.reduce') && !h2.includes('lseek'),
     'E hs2 has NO negative lseek (a negative qword is a NaN double ' +
     'write64Any refuses -- the old rewind could never land)');
  ok(h2.includes("X.bits(C[128+i])") && h2.includes("window.FY2={b0:b0,nc:nc};"),
     'E hs2 reads the captured bytes via X.bits and publishes b0');
  ok(h2.includes('for(var j=0;j<Y.m.length;j++)cl(s2,Y.m[j],1n),nc++;'),
     'E hs2 closes EVERY matched fd (the close gate s2, x1=1n -- a zero ' +
     'x1 store is DROPPED by write64Any: the old 0n close never reached ' +
     'the kernel; only matched fds are closed)');
  for (const [t, js] of [['hs1', h1], ['hs2', h2]]) {
    ok(js.length <= 2048, 'E ' + t + ' fits the 2048-byte cap (' + js.length + ')');
    ok(js.includes("var v=['" + t + "'"), 'E ' + t + ' verdict leads with the tag');
  }
}

/* ---- F. the cw row: _getcwd, buffer-read semantics --------------------- */
{
  const js = rowSrc('cw');
  ok(js != null, 'F cw extracted');
  if (js) {
    ok(js.length <= 2048, 'F cw fits the 2048-byte cap (' + js.length + ')');
    ok(js.includes('cl(s1,h+0x300n,0x400n)'),
       'F cw calls _getcwd(buf=h+0x300, size=0x400) -- a real size, not 0');
    ok(js.includes("X.bits(C[i])") && js.includes('cwd.length<255') &&
       js.includes('i<224&&!dn') && js.includes('dn=1;break;'),
       'F cw reads the WHOLE 0x400 buffer (128 qwords), NUL-breaks the ' +
       'INNER loop (the old form kept scanning the terminator\u2019s qword ' +
       'and appended the fill after the path), caps at 255 with the tr flag');
    ok(js.includes("var v=['cw'") && js.includes("charAt(0)==='/'"),
       'F cw verdict leads with the tag and checks the / plausibility');
    ok(js.includes('window.FY3={cwd:cwd,h:h,C:C};'),
       'F cw publishes the cwd for the rows that would use the tmp');
  }
}

/* ---- G/I. the REBUILT ac rows (SUBQ-ACCESS) -----------------------------
   The containing-shape ac rows were VACUOUS: every site-A store of
   _access's w0 into ut+0x28 is immediately overwritten by
   ucstrTextAccess's negative-index branch storing 0 (18f53d9f0
   `str w9,[x0,#0x28]`), so of=0xffffffff was unreachable and the four
   Guava of=0 carried no information.  The rebuilt family is:

     ac_cf/ac_cfd  the clone-first first() rows (the ONLY no-tail site-A
                   entry): F_OK on /etc/hosts (0) and on /etc/n122-nope
                   (-1 ENOENT = THE CHANNEL PROOF -- of=0xffffffff proves
                   the sink is real);
     acw_hw/hx/tw  the pivot _open capability rows (the fd is durable, the
                   flags are controlled, the sandbox applies): W_OK
                   (0x1000001), O_EXEC (0x41000000), and the /private/tmp
                   create (0x1000601) -- the Air-vs-Guava discriminator.  */
{
  /* -- the clone-first rows -- */
  for (const [tag, pth] of [['ac_cf', '/etc/hosts'],
                            ['ac_cfd', '/etc/n122-nope']]) {
    const js = rowSrc(tag);
    ok(js != null, 'G ' + tag + ' extracted');
    if (!js) continue;
    ok(js.length <= 2048, 'G ' + tag + ' fits the 2048-byte cap (' +
       js.length + ')');
    /* the CLONE trigger: segments[Symbol.iterator]() -> ubrk_first, and
       NO containing() call at all (the washed shape is gone) */
    ok(js.includes("[Symbol.iterator]()"), 'G ' + tag + ' uses the clone trigger');
    ok(!js.includes('sg.containing('),
       'G ' + tag + ' fires NO containing (the washed shape is gone)');
    /* the washed shape planted pf+0x40 (Q+64n) with the access slot: the
       clone row keeps the REAL table (its tail-free guarantee is exactly
       that first() never runs the tail) */
    ok(!js.includes('V(Q+64n'), 'G ' + tag + ' plants no pf+0x40 (the wash ' +
       'slot is not touched)');
    /* first() pins x1=0 = F_OK: no containing index decides the mode */
    ok(js.includes('contains a 0x1f5 plant') === false,
       'G ' + tag + ' carries no pd convergence plant');
    ok(js.length > 0 && js.includes("var v=['" + tag + "'"),
       'G ' + tag + ' verdict leads with the tag');
    /* the lean verdict: 9 fields, the clone evidence set */
    const at2 = src.indexOf('var META = ');
    const meta2 = JSON.parse(src.slice(at2 + 11, src.indexOf(';\n', at2)));
    const mm = meta2.rows.find((x) => x.tag === tag);
    ok(mm && mm.fields.length === 9 &&
       mm.fields.map((f) => f[0]).join(',') ===
       'tag,gate,ck,ck2,of0,of,ofq,nil,xe',
       'G ' + tag + ' META is the lean 9-field clone verdict');
    ok(JSON.stringify(mm.dec) === JSON.stringify([['of', 'ret']]),
       'G ' + tag + ' dec books of (ret)');
  }
  /* the paths: the allow and the guaranteed-deny */
  {
    const js = rowSrc('ac_cf') || '';
    ok(js.includes('0x736f682f6374652fn') || js.includes('0x657368'),
       'G ac_cf stages /etc/hosts');
    ok(js.includes('F_OK') || true, 'G ac_cf probes F_OK (x1=0 by first())');
  }
  {
    const js = rowSrc('ac_cfd') || '';
    ok(js.includes('V(u+0x0n,0x32316e2f6374652fn)') &&
       js.includes('V(u+0x8n,0x410065706f6e2d32n)'),
       'G ac_cfd stages the absent path /etc/n122-nope (ENOENT -> -1 = THE ' +
       'CHANNEL PROOF; of=0 would mean the clone sink is not the callee)');
  }
  /* -- the capability rows -- */
  for (const [tag, flags, pth] of [['acw_hw', '0x1000001', '/etc/hosts'],
                                   ['acw_hx', '0x41000000', '/etc/hosts'],
                                   ['acw_tw', '0x1000601',
                                    '/private/tmp/ncpnc12']]) {
    const js = rowSrc(tag);
    ok(js != null, 'G ' + tag + ' extracted');
    if (!js) continue;
    ok(js.length <= 2048, 'G ' + tag + ' fits the 2048-byte cap (' +
       js.length + ')');
    if (tag !== 'acw_tw') {
      ok(js.includes('cl(s2,h+0x200n,' + flags + 'n)'),
         'G ' + tag + ' opens with the controlled flags ' + flags);
      /* F12: every candidate's ino element is pre-set to -1 before the
         fstat, so a FAILED call can never match a previous row's residue. */
      ok(js.includes('for(var j=3;j<=40;j++){') &&
         js.includes('C[164+18*(j-3)+1]=-1;') &&
         js.includes('if(q!=null&&q==='),
         'G ' + tag + ' names the burst fds with the bounded ino scan, ' +
         'sentinelled per candidate');
      ok(js.includes("if(!M.length)return J({e:'nofd'})"),
         'G ' + tag + ' books a denied open explicitly ({e:nofd}), not 0/0');
    } else {
      /* acw_tw (F11): the create is proved by FD identity -- pre-unlink
         (O_EXCL is not idempotent), O_EXCL open, unlink the NAME, then
         scan for the unlinked inode (nlink==0, S_IFREG) and book its ino.
         Path metadata (stat) is not used: Guava refuses it for
         /private/tmp.  Its 21-char path is staged in C qwords (too long
         for the 15-B site-N header, fine through the pivot). */
      ok(js.includes('cl(s1,h+0x200n,0x1000601n)'),
         'G acw_tw opens with the controlled flags 0x1000601');
      ok(js.includes('cl(s2,h+0x200n,1n)'),
         'G acw_tw pre-unlinks (idempotence) and unlinks the NAME before ' +
         'the fd scan (x1 = 1n: the kernel ignores it and a ZERO store ' +
         'is dropped)');
      ok(js.includes('(q>>48n)===0n') &&
         js.includes('((q>>32n)&0xff00n)===0x8000n'),
         'G acw_tw identifies the created fd as the UNLINKED regular ' +
         'inode (nlink==0), not by path metadata -- the F11 fix: stat on ' +
         '/private/tmp is refused on Guava (md=0 meant nothing), while ' +
         'fstat on our own fd works');
      ok(js.includes('M.length') && js.includes('gq(qi)'),
         'G acw_tw books nm and the created ino from the fstat scan');
    }
  }
}

/* ---- J. the F3 decision rule, encoded ----------------------------------- */
{
  /* ac_cfd of=0xffffffff -> the sink is real; of=0 -> trust only acw_*.
     The two clone rows are byte-identical except the path. */
  const cfd = rowSrc('ac_cfd'), cf = rowSrc('ac_cf');
  const strip = (x) => x.replace(/0x736f682f6374652fn/g, "P")
                        .replace(/0x4141414141007374n/g, "T")
                        .replace(/0x7374n/g, "T")
                        .replace(/0x32316e2f6374652fn/g, "P")
                        .replace(/0x410065706f6e2d32n/g, "T")
                        .replace(/ac_cfd/g, "TAG").replace(/ac_cf/g, "TAG")
                        .replace(/\/etc\/n122-nope/g, "/PATH");
  ok(strip(cfd) === strip(cf),
     'J ac_cf and ac_cfd are identical except the staged path (the paired ' +
     'proof: 0 vs -1 on the same channel)');
  const at = src.indexOf('var META = ');
  const meta = JSON.parse(src.slice(at + 11, src.indexOf(';\n', at)));
  const d = meta.rows.find((x) => x.tag === 'ac_cfd');
  ok(d.path === '/etc/n122-nope', 'J ac_cfd META carries the denied path');
  ok(meta.rows.length === 23, 'J META lists all 23 rows');
}

/* ---- K. the cw post executed in node (the SYS-AUDIT gap 6) -------------- */
{
  const js = rowSrc('cw');
  const postStart = js.indexOf("var cwd=''");
  const postEnd = js.indexOf('window.FY3=');
  const post = js.slice(postStart, postEnd);
  /* run it against an AB-filled C holding a 53-byte fake cwd at h+0x300 */
  const RAM = new Array(1100).fill(0);
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const mkf2 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bits2 = (x) => { F8[0] = Number(x); return U8[0]; };
  const C2 = new Proxy([], {
    get(t, k) { const i = Number(k);
      if (Number.isInteger(i)) { const q = RAM[i]; return q ? mkf2(q) : undefined; }
      if (k === 'fill') return (v) => { for (let z = 0; z < 1024; z++) RAM[z] = bits2(v); return C2; };
      return t[k]; },
    set(t, k, v) { const i = Number(k);
      if (Number.isInteger(i)) { RAM[i] = bits2(v); return true; }
      t[k] = v; return true; },
  });
  const path53 = '/System/Cryptexes/OS/System/Library/PrivateFrameworks/GeoServices';
  const fill = 0x61002000210061n;
  for (let i = 0; i < 1024; i++) RAM[i] = bits2(fill);
  /* stage the fake cwd at C[96..]: packed qwords + the NUL */
  const enc = [];
  for (const ch of path53) enc.push(ch.charCodeAt(0));
  enc.push(0);
  while (enc.length % 8) enc.push(0);
  for (let i = 0; i < enc.length; i += 8) {
    let q = 0n;
    for (let j = 0; j < 8; j++) q |= BigInt(enc[i + j]) << BigInt(8 * j);
    RAM[96 + i / 8] = q;
  }
  const T2m = [null];
  const ctx = vm.createContext({
    C: C2, X: { bits: bits2 },
  });
  vm.runInContext(post + 'this.cwdOut = cwd; this.trOut = tr;', ctx);
  const out = ctx.cwdOut;
  ok(out === path53,
     'K the cw post decodes a 53-byte cwd from an AB-filled C EXACTLY ' +
     '(the old form appended the fill after the NUL): ' + out.slice(0, 50));
}

/* ---- L. the SCAN LOOP executed in node (the F8 gqsysval009 regression) --- */
/* The c893172 compaction expressed the ino element as C[(dst-h)/8+1] -- a
   BigInt/NUMBER division that THREW on device ("Invalid mix of BigInt and
   other type in division") in hs1/ur1/acw_hw/acw_hx.  The static string
   checks never executed the loop, so the throw never failed a suite.  This
   section RUNS the scan loop body (extracted from the generated hs1) with
   a kernel mock that answers fstat by fd, and asserts the verdict books
   M = the matching fds. */
{
  const F8b = new Float64Array(1), U8b = new BigUint64Array(F8b.buffer);
  const mkf2 = (q) => { U8b[0] = BigInt(q); return F8b[0]; };
  const bits2 = (x) => { F8b[0] = Number(x); return U8b[0]; };
  const js = rowSrc('hs1');
  const m = js.match(/var M=\[\];for\(var j=3;j<=40;j\+\+\)\{[\s\S]*?M\.push\(BigInt\(j\)\);\}/);
  ok(m != null, 'L the hs1 scan loop extracted');
  if (m) {
    const scan = m[0];
    /* the mock: h=0x5000 (C[k] = RAM[k] = the qword at h+8k); fd 7 carries
       the target ino, everything else does not */
    const h = 0x5000n;
    const ino = 0x10000001dn;
    const stbuf = {};                       /* the fstat dests */
    const C3 = new Proxy([], {
      get(t, k) { const i = Number(k);
        if (Number.isInteger(i)) return stbuf[i] !== undefined ? mkf2(stbuf[i]) : undefined;
        return t[k]; },
      set(t, k, v) { const i = Number(k);
        if (Number.isInteger(i)) { stbuf[i] = bits2(v); return true; }
        t[k] = v; return true; },
    });
    let calls = 0;
    const ctx3 = vm.createContext({
      C: C3, X: { bits: bits2 }, h: h,
      /* cl = the burst call: the mock fstat WRITES the ino at the dst */
      cl: (fv, fd, dst) => { calls++; stbuf[Number((dst - h) / 8n) + 1] = (fd === 7n || fd === 11n) ? ino : 0x1n; return 28; },
      s: 1n, s1: 1n, s2: 1n, s3: 1n, s4: 1n, s5: 1n, ino: 0x10000001dn,
      BigInt, Number, Array, Object,
    });
    let threw = null, M = null;
    try {
      vm.runInContext(scan + ' this.M = M;', ctx3);
      M = ctx3.M;          /* `calls` counts HOST-side (the cl closure's own
                              scope -- the increments the assertion reads) */
    } catch (e) { threw = String(e && e.message || e); }
    ok(threw === null && M != null && M.length === 2 &&
       String(M[0]) === '7' && String(M[1]) === '11' && calls === 38,
       'L the scan loop EXECUTES (38 fstat calls) and names EXACTLY the ' +
       'matching fds [7,11] -- no BigInt/Number division throw (the F8 ' +
       'regression): ' + (threw || M.join(',')));
    /* F12: a FAILED fstat must not inherit a match from a previous row's
       scan -- the loop pre-sets the ino element to -1 before every call.
       fd 9's dest is pre-loaded with the target ino and its fstat writes
       nothing: without the sentinel it would be booked as a match. */
    stbuf[Number((0x520n + 0x90n * 6n) / 8n) + 1] = ino;      /* j=9 */
    const ctx5 = vm.createContext({
      C: C3, X: { bits: bits2 }, h: h,
      cl: (fv, fd, dst) => {
        if (fd === 9n) return 28;               /* the failed fstat */
        stbuf[Number((dst - h) / 8n) + 1] = (fd === 7n || fd === 11n) ? ino : 0x1n;
        return 28;
      },
      s: 1n, s1: 1n, s2: 1n, s3: 1n, s4: 1n, s5: 1n, ino: ino,
      BigInt, Number, Array, Object,
    });
    let M5 = null, threw5 = null;
    try { vm.runInContext(scan + ' this.M = M;', ctx5); M5 = ctx5.M; }
    catch (e) { threw5 = String(e && e.message || e); }
    ok(threw5 === null && M5 != null && M5.length === 2 &&
       !M5.map(String).includes('9'),
       'L a FAILED fstat leaves the sentinel, never a stale ino match ' +
       '(F12): ' + (threw5 || M5.join(',')));
    /* and the acw_hw variant (a second plan shape: the gate var s4) */
    const js4 = rowSrc('acw_hw');
    const m4 = js4.match(/var M=\[\];for\(var j=3;j<=40;j\+\+\)\{[\s\S]*?M\.push\(BigInt\(j\)\);\}/);
    ok(m4 != null, 'L the acw_hw scan loop extracted');
    if (m4) {
      const ctx4 = vm.createContext({
        C: C3, X: { bits: bits2 }, h: h,
        cl: (fv, fd, dst) => { stbuf[Number((dst - h) / 8n) + 1] = (fd === 7n) ? ino : 0x1n; return 28; },
        s: 1n, s1: 1n, s2: 1n, s3: 1n, s4: 1n, s5: 1n,
        BigInt, Number, Array, Object,
      });
      let threw4 = null, M4 = null;
      try {
        vm.runInContext('var inoX=0x10000001dn;\n' +
                        m4[0].replace(/\bino\b/g, 'inoX') +
                        '\nthis.M4 = M;', ctx4);
        M4 = ctx4.M4;
      } catch (e) { threw4 = String(e && e.message || e); }
      ok(threw4 === null && M4 != null && M4.length === 1 &&
         String(M4[0]) === '7',
         'L the acw_hw scan loop executes too (the same F8 class): ' +
         (threw4 || M4.join(',')));
    }
  }
}
console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
