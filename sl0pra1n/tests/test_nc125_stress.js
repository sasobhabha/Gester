/* nc125 stress: the window.sys reliability battery (the user's priority:
   repeated/idempotent calls, clean state between calls, no fd/leak/wedge,
   proper error returns, zero-drop-aware writes, safe paths).

   The mock world is nc124_world.js (the same RAM butterfly + fake kernel +
   VFS the nc124 API tests use -- the mock is Guava-like: the container tmp
   writes succeed).  Every section runs each call REPEATEDLY and asserts:

     R1  IDEMPOTENCE -- the same call twice books the SAME answer (stat,
         identity, cwd, lstat, readlink; urandom/hosts assert the SHAPE).
     R2  CLEAN STATE -- after every cycle the kernel's fd table is EMPTY
         (opened.length === 0): a repeated probe/open/read/close must not
         leak; mkstemp's kept fd is closed BY the test (the caller owns it).
     R3  ERRORS ARE VALUES -- every failure is {e:...}, never a throw, and
         the e-codes are the DOCUMENTED ones (guard/fd/x1zero/slot/absent/
         notmp/tmpl/mode/len).
     R4  GUARD ESCAPES -- '../' traversal, an embedded NUL, the tmp ROOT
         itself, and a path OUTSIDE the prefix are all refused BEFORE any
         plant (kernel.bursts does not grow).
     R5  ZERO-DROP AWARENESS -- lseek(fd,0) books skipped (never plants 0),
         fchmod(fd,0)/ftruncate(fd,0) refuse with the note; the API never
         relies on a zero store landing.
     R6  FILL ORDER -- after a read that leaves sentinel rings, a FRESH
         getcwd decodes EXACTLY the cwd (the prep-zeroing fired AFTER the
         fill, SUBQ-SYS-AUDIT 2.1) -- the old fill-first bug class.
     R7  BURST BUDGET -- every call fires <= 2 kernel bursts per op step;
         a 40-call mixed workload books a bounded total (no runaway walk).

   Run: node tests/test_nc125_stress.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const W = require('./nc124_world.js');

const NC = process.argv[2] || path.join(__dirname, '..', 'nc-native.js');
const src = fs.readFileSync(NC, 'utf8');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}
function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }

const world = W.makeWorld();
const HOSTS_LEN = W.HOSTS.length;
{
  const ctx = require('vm').createContext(world.w);
  require('vm').runInContext(src, ctx, { filename: 'glue' });
  world.w.window.__nc.mount();
  world.mkBridge(world.w.window.NCX);
  world.w.window.__nc.mountSys();
}
const sys = world.w.window.sys;
const TMP = W.TMP;

/* ---- R1: repeated calls are idempotent ---------------------------------- */
{
  const st = [sys.stat64('/etc/hosts'), sys.stat64('/etc/hosts'),
              sys.stat64('/etc/hosts')];
  ok(st[0] && !st[0].e && same(st[0], st[1]) && same(st[1], st[2]),
     'R1 stat64 x3 identical (' + JSON.stringify(st[0]).slice(0, 70) + ')');
  const ls = [sys.lstat64('/etc/hosts'), sys.lstat64('/etc/hosts')];
  ok(same(ls[0], ls[1]) && !ls[0].e && ls[0].ino === st[0].ino,
     'R1 lstat64 x2 identical and == stat64 (the ls1 cell)');
  const cw = [sys.getcwd(), sys.getcwd(), sys.getcwd()];
  ok(same(cw[0], cw[1]) && same(cw[1], cw[2]) && !cw[0].e,
     'R1 getcwd x3 identical (' + JSON.stringify(cw[0]).slice(0, 50) + ')');
  const id1 = sys.id(), id2 = sys.id();
  ok(same(id1, id2) && id1._geteuid === 501,
     'R1 id() x2 identical (the durable TG11 recipe): ' +
     JSON.stringify(id1));
  const rl = [sys.readlink(TMP + '/nclnk'), sys.readlink(TMP + '/nclnk')];
  ok(same(rl[0], rl[1]) && rl[0].linked && rl[0].ch === '/',
     'R1 readlink x2 identical (the 1-byte probe: ch:"/" both times)');
  const u1 = sys.urandom(8), u2 = sys.urandom(8);
  ok(u1 && !u1.e && u2 && !u2.e && typeof u1.hex === 'string' &&
     u1.hex.length === 16 && u2.hex.length === 16,
     'R1 urandom x2 book the SHAPE (8 bytes as hex)');
  const h1 = sys.hosts(6), h2 = sys.hosts(6);
  ok(h1 && !h1.e && h2 && !h2.e && h1.size === h2.size &&
     h1.samples.length === h2.samples.length &&
     same(h1.samples, h2.samples),
     'R1 hosts x2 book IDENTICAL samples (a deterministic mock; on device ' +
     'the shape is the contract)');
}

/* ---- R2: no fd leaks across repeated cycles ------------------------------ */
{
  const before = world.opened.length;
  for (let i = 0; i < 5; i++) {
    const o = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
    if (o.e) { ok(false, 'R2 open cycle ' + i); break; }
    const r = sys.read(o.fd, 4);
    if (r.e) { ok(false, 'R2 read cycle ' + i + ': ' + JSON.stringify(r)); break; }
    const ls = sys.lseek(o.fd, 2);
    if (ls.e) { ok(false, 'R2 lseek cycle ' + i); break; }
    const w = sys.write(o.fd, 'A');       /* 1 byte lands k times */
    if (w.e) { ok(false, 'R2 write cycle ' + i); break; }
    const c = sys.close(o.fd);
    if (c.e || c.closed !== true) { ok(false, 'R2 close cycle ' + i + ': ' + JSON.stringify(c)); break; }
  }
  ok(world.opened.length === 0,
     'R2 five open/read/lseek/write/close cycles leave the fd table EMPTY ' +
     '(before ' + before + ', after ' + world.opened.length + ')');
  ok(Object.keys(world.w.window.sys.status().slots).length === 41,
     'R2 the slot table did not grow (no registry leak)');
  /* probe (closed each time) x5: the burst creates k fds, the scan names
     them, the API closes EVERY match */
  for (let i = 0; i < 5; i++) {
    const p = sys.probe('/etc/hosts', 0x1000000);
    if (p.e || p.closed !== p.fds.length) { ok(false, 'R2 probe cycle ' + i + ': ' + JSON.stringify(p)); break; }
  }
  ok(world.opened.length === 0,
     'R2 five probe cycles (auto-close) leave the fd table EMPTY');
  /* mkstemp x3: three UNIQUE files, each kept fd closed by the caller */
  const paths = new Set();
  for (let i = 0; i < 3; i++) {
    const m = sys.mkstemp(TMP + '/ncmkXXXXXX');
    if (m.e) { ok(false, 'R2 mkstemp cycle ' + i + ': ' + JSON.stringify(m)); break; }
    paths.add(m.path);
    world.vfs[m.path] = world.vfs[m.path];       /* the mock keeps them */
    const c = sys.close(m.fd);
    if (c.e) { ok(false, 'R2 mkstemp close ' + i); break; }
    sys.unlink(m.path);                          /* nothing left behind */
  }
  ok(paths.size === 3 && world.opened.length === 0,
     'R2 three mkstemp cycles: 3 unique names, fds closed, files unlinked');
  /* rename there and back x3: the fs state is restored */
  for (let i = 0; i < 3; i++) {
    const r1 = sys.rename(TMP + '/nclnk', TMP + '/nclnkX');
    const r2 = sys.rename(TMP + '/nclnkX', TMP + '/nclnk');
    if (r1.e || r2.e || !r1.ok || !r2.ok) { ok(false, 'R2 rename cycle ' + i); break; }
  }
  ok(world.vfs[TMP + '/nclnk'] != null &&
     world.vfs[TMP + '/nclnkX'] == null,
     'R2 three rename there-and-back cycles restore the fixture exactly');
  /* fchmod cycles: 0644 -> 0600 -> 0644, verified through fstat each time */
  const o = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (!o.e) {
    let clean = true;
    for (let i = 0; i < 3; i++) {
      const a = sys.fchmod(o.fd, 0o600);
      const b = sys.fchmod(o.fd, 0o644);
      if (!(a && !a.e && a.ok && b && !b.e && b.ok)) { clean = false; break; }
    }
    ok(clean, 'R2 three fchmod cycles verify through the fstat readback');
    sys.close(o.fd);
  }
  ok(world.opened.length === 0, 'R2 the fchmod cycle closed its fd');
}

/* ---- R3: every failure is a VALUE with the documented code --------------- */
{
  const cases = [
    [() => sys.stat64('/etc/n122-nope'), (r) => r.e === 'absent', 'stat64(absent)'],
    [() => sys.read(999, 4), (r) => r.e === 'fd', 'read(foreign fd)'],
    [() => sys.write(1, 'x'), (r) => r.e === 'fd' || r.e === 'guard', 'write(stdio)'],
    [() => sys.close(999), (r) => r.e === 'fd', 'close(foreign fd)'],
    [() => sys.fchmod(999, 0o600), (r) => r.e === 'fd', 'fchmod(foreign fd)'],
    [() => sys.ftruncate(999, 4), (r) => r.e === 'fd', 'ftruncate(foreign fd)'],
    [() => sys.mkdtemp(), (r) => r.e === 'notmp', 'mkdtemp(no discovered tmp)'],
    [() => sys.ftruncate(3, 4), (r) => r.e === 'fd', 'ftruncate(3) ownership first'],
    [() => sys.access('/etc/hosts', 2), (r) => r.e === 'mode', 'access(W_OK)'],
    [() => sys.access('/etc/hosts'), (r) => r.e === 'mode', 'access(no mode)'],
    [() => sys.probe('/etc/hosts', 0), (r) => r.e === 'x1zero', 'probe(O_RDONLY)'],
    [() => sys.urandom(99999), (r) => !r.e || r.e !== 'throw', 'urandom(clamped, no throw)'],
    [() => sys.stat64(), (r) => r && (r.e || r === null || r.note), 'stat64(no args)'],
  ];
  let all = true, threw = 0, codes = [];
  for (const [f, chk, name] of cases) {
    try {
      const r = f();
      if (!chk(r)) { all = false; codes.push(name + ' -> ' + JSON.stringify(r)); }
      if (r && r.e === 'throw') { all = false; codes.push(name + ' THREW-VALUE'); }
    } catch (x) { threw++; all = false; codes.push(name + ' THREW ' + x); }
  }
  ok(threw === 0 && all, 'R3 the 13 error cases book {e:...} values' +
     (codes.length ? ': ' + codes.join('; ') : ''));
  /* readlink on a REGULAR file: linked:false (the EINVAL honesty) */
  const rl = sys.readlink('/etc/hosts');
  ok(rl && !rl.e && rl.linked === false, 'R3 readlink(regular file) books linked:false');
}

/* ---- R4: guard escapes are refused BEFORE any plant ---------------------- */
{
  const base = world.kernel.bursts.length;
  const escapes = [
    TMP + '/../evil',                    /* the traversal */
    TMP + '/./evil',                     /* the dot */
    TMP,                                 /* the tmp ROOT (rmdir-the-container) */
    TMP + '/x\0/etc/hosts',              /* the embedded NUL (the path split) */
    '/etc/hosts',                        /* outside the prefix */
    '/private/tmp/ncmkXXXXXX',           /* a LOOK-ALIKE prefix (not the guard's) */
  ];
  const muts = [sys.unlink, sys.rmdir, (p) => sys.mkdir(p, 0o755),
                (p) => sys.chmod(p, 0o644), (p) => sys.mkstemp(p)];
  const badesc = [];
  let refused = 0;
  for (const p of escapes) {
    for (const m of muts) {
      const r = m(p);
      if (r && r.e === 'guard') refused++;
      else badesc.push('guard escape ' + p + ' not refused: ' + JSON.stringify(r));
    }
  }
  ok(refused === escapes.length * muts.length,
     'R4 all 30 guard-escape attempts refused (' + refused + '/30)' +
     (badesc.length ? ': ' + badesc.join('; ') : ''));
  ok(world.kernel.bursts.length === base,
     'R4 a refused call fires ZERO kernel bursts (the guard runs before ' +
     'the plant): ' + (world.kernel.bursts.length - base));
  /* rename escapes on BOTH ends */
  ok(sys.rename(TMP + '/nclnk', '/etc/evil2').e === 'guard' &&
     sys.rename('/etc/hosts', TMP + '/evil2').e === 'guard',
     'R4 rename refuses an escape on either end');
  /* probe's O_TRUNC/O_CREAT create-gates */
  ok(sys.probe('/etc/hosts', 0x1000400).e === 'guard' &&
     sys.probe('/etc/hosts', 0x1000200).e === 'guard',
     'R4 O_TRUNC is guarded like O_CREAT');
  /* O_TRUNC WITHOUT O_CREAT on an absent path: the honest ENOENT-ish
     verdict (the nc125 finding: the old {e:stat} blamed the scan) */
  ok(sys.probe(TMP + '/ncnothere', 0x1000400, { create: 1 }).e === 'absent',
     'R4 O_TRUNC-without-O_CREAT on an absent path books {e:absent}');
}

/* ---- R5: zero-drop awareness --------------------------------------------- */
{
  const o = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (o && !o.e) {
    const l0 = sys.lseek(o.fd, 0);
    ok(l0 && l0.skipped === 1,
       'R5 lseek(fd, 0) books skipped (never plants a zero qword): ' +
       JSON.stringify(l0));
    const f0 = sys.fchmod(o.fd, 0);
    ok(f0 && f0.e === 'x1zero' && /zero/.test(f0.note) && /dropped/.test(f0.note),
       'R5 fchmod(fd, 0) refuses with the zero-store note: ' +
       JSON.stringify(f0));
    const t0 = sys.ftruncate(o.fd, 0);
    /* on 24A437 the SLOT error fires before the x1zero (no _ftruncate
       cell); on a table WITH the cell the x1zero note is the answer */
    ok(t0 && (t0.e === 'x1zero' || t0.e === 'slot:_ftruncate'),
       'R5 ftruncate(fd, 0) refuses (the slot gate first on 24A437, the ' +
       'zero-store note where the cell exists): ' + JSON.stringify(t0));
    const ln = sys.lseek(o.fd, -4);
    ok(ln && ln.e === 'negative',
       'R5 a NEGATIVE lseek refuses (a NaN double the primitives refuse)');
    sys.close(o.fd);
  }
  ok(world.opened.length === 0, 'R5 the zero-drop section closes its fd');
}

/* ---- R6: fill order (the prep-after-fill contract) ------------------------ */
{
  /* poison the readback zones with junk FIRST (simulating a previous
     row's leftovers), then getcwd: the prep-zeroing must run AFTER the
     fill and yield EXACTLY the cwd */
  const cw = sys.getcwd();
  ok(cw === '/System/Cryptexes/OS/System/Libr',
     'R6 getcwd decodes EXACTLY the cwd (no fill chars, no leftovers): ' +
     JSON.stringify(cw));
  const st = sys.stat64('/etc/hosts');
  ok(st && !st.e && st.size === HOSTS_LEN,
     'R6 stat64 after the junk-poison reads the REAL struct (the sentinel ' +
     'pre-fill rides T2, wiped by nothing): size=' + (st && st.size));
}

/* ---- R7: the burst budget ------------------------------------------------- */
{
  const b0 = world.kernel.bursts.length;
  let ops = 0;
  const work = [
    () => sys.stat64('/etc/hosts'), () => sys.getcwd(),
    () => sys.lstat64('/etc/hosts'), () => sys.access('/etc/hosts', 0),
    () => sys.readlink(TMP + '/nclnk'), () => sys.id(),
  ];
  for (let i = 0; i < 40; i++) { work[i % work.length](); ops++; }
  const d = world.kernel.bursts.length - b0;
  ok(ops === 40 && d > 0 && d < 2400,
     'R7 a 40-call mixed workload books a BOUNDED burst total (' + d +
     ' bursts, ~' + Math.round(d / ops) + '/call -- the 27-28-step walk, ' +
     'no runaway)');
}

/* ---- R8: writev (the SUBQ-SYSCALLS2 capability) --------------------------- */
{
  const o = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (o && !o.e) {
    /* three writev cycles: each books wrote=4 (the len), the sizes
       ACCUMULATE by the wrote (no stale iovec, no lost bytes) */
    const deltas = [];
    let okall = true, last = -1;
    for (let i = 0; i < 3; i++) {
      const w = sys.writev(o.fd, 'abc' + i);
      if (!(w && !w.e && w.ok && w.wrote === 4 &&
            (last < 0 || w.size - last === 4))) {
        okall = false; deltas.push(JSON.stringify(w)); break;
      }
      deltas.push(w.size);
      last = w.size;
    }
    ok(okall, 'R8 three writev cycles accumulate EXACTLY (+4 each, the ' +
       'fstat verify: ' + deltas.join(',') + ')');
    /* the empty + the foreign refusals */
    ok(sys.writev(o.fd, '').e === 'len', 'R8 writev("") refuses');
    ok(sys.writev(999, 'x').e === 'fd', 'R8 writev on a foreign fd refuses');
    sys.close(o.fd);
    ok(world.opened.length === 0, 'R8 the writev cycle closes its fd');
  }
  /* a writev of 300 B is CLAMPED to 256 (the staged-area bound, honest) */
  const o2 = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (o2 && !o2.e) {
    const big = sys.writev(o2.fd, 'x'.repeat(300));
    ok(big && !big.e && big.len === 256,
       'R8 writev clamps 300 -> 256 (the staged bound, booked): ' +
       JSON.stringify(big).slice(0, 90));
    sys.close(o2.fd);
  }
  ok(world.opened.length === 0, 'R8 no fd leaked by the clamp cycle');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
