/* nc124 offline test: the interactive syscall API (window.sys / NCSYS).

   The design (airpage.py's mountSys, mounted after __pg.g=1 + NCX):

     * every call plants the PROVEN row shape on a fresh Segmenter iterator
       (the R2-safe tfill + the base UText plant), fires ONE bounded site-N
       burst (the a! fill measured 27-28 on both machines), and reads back
       through JS ELEMENTS (C[k]/T2[k] ARE the qwords at h+8k/B+8k -- the
       same no-header fix as the stat rows);
     * NO heal: the API runs on the held page post-restore, where the ROWS'
       heal would destroy Barr (runRow's refusal).  write64Any's P2
       retarget is coherent post-restore and nothing here touches XA-8;
     * every public call is fail-safe ({e:...}), nothing spins; destructive
       ops are GUARDED to the PluginKit container tmp; O_CREAT is refused
       without opts.create+tmp; write refuses fd<3; lseek refuses negatives
       (a NaN double the primitives refuse);
     * identity = the TG11 site-A recipe (the seed on the REAL pFuncs
       BEFORE the plant, the pd+0x18 convergence plant, containing(0)
       twice) -- the euid row verbatim, callee swapped;
     * access(path, 0) = the clone-first first() row (the ONLY no-tail
       site-A entry -- the containing shape's every store is washed by
       ucstrTextAccess's 0-store, SUBQ-ACCESS 3); mode != 0 is refused
       (first() pins x1=0) with a pointer to the capability probes;
     * the capability probes = pivot _open + the bounded fd scan (the fd
       is the durable answer; the flags are fully controlled).

   The mock world models the device faithfully enough to run the GENERATED
   glue end to end: RAM is the butterfly memory of the C/T2 JS arrays (the
   two-sidedness), the slot gates pass (slot+S = the masked target), the
   shadow Segmenter emulates site N (the pivot ldp dispatch + the direct
   header shape + the 27-step burst accounting), containing/first sink the
   callee's w0, and the fake kernel answers stat64/fstat64/open/read/
   write/close/lseek/access/getcwd/unlink/mkdir/rmdir/chmod against a fake
   VFS (/etc/hosts 213 B uid 0; /private/tmp writable; the container tmp).

   Run: node tests/test_nc124_sys.js [path/to/nc-native.js]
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
const W = require('./nc124_world.js');
const TMP = W.TMP;
const HOSTS = W.HOSTS;

/* ---- A. the glue mounts window.sys on the gated page -------------------- */
const world = W.makeWorld();
W.runGlue(world, src, ok);

ok(world.w.window.sys != null, 'A window.sys is mounted');
ok(world.w.window.NCSYS === world.w.window.sys, 'A window.NCSYS aliases sys');
ok(typeof world.w.window.sys.help === 'function', 'A sys.help() exists');

/* ---- B. status/help ------------------------------------------------------ */
{
  const st = world.w.window.sys.status();
  ok(st && !st.e && st.slots.length === 41,
     'B status books all 41 gated slots for 24A437 (the SR6 batch + the ' +
     'SUBQ-SYSCALLS2 confirmed cells _mkdtemp/_ftruncate/_writev + the ' +
     'nc126 forged-DIR _readdir cell + nc127 _statfs/_fstatfs/_dup/_mkpath_np ' +
     'and the four live-measured _notify_* cells + nc128 _umask/_symlink + ' +
     'nc129 _fcntl/_fsync/_fsctl)');
  ok(st.bad.length === 0, 'B no slot failed its gate');
  const hp = world.w.window.sys.help();
  ok(hp && hp.doc && hp.identity && hp.stat && hp.access && hp.probe &&
     hp.open && hp.close && hp.read && hp.write && hp.lseek && hp.mutate &&
     hp.urandom && hp.hosts && hp.status && hp.opendir && hp.readdir &&
     hp.closedir && hp.listdir && hp.gate && hp.readdirFd &&
     hp.statfs && hp.fstatfs && hp.dup && hp.mkpath && hp.notifyPost &&
     hp.notifyRegisterCheck && hp.notifyGetState && hp.notifySetState,
     'B help() lists every call family');
}

/* ---- C. identity: the four returns are 501 ------------------------------ */
{
  const sys = world.w.window.sys;
  ok(sys.geteuid() === 501, 'C geteuid() === 501 (' + JSON.stringify(sys.geteuid()) + ')');
  ok(sys.getuid() === 501, 'C getuid() === 501');
  ok(sys.getgid() === 501, 'C getgid() === 501');
  ok(sys.getegid() === 501, 'C getegid() === 501');
  const id = sys.id();
  ok(id && id._geteuid === 501 && id._getuid === 501 && id._getgid === 501 &&
     id._getegid === 501, 'C id() books all four');
  ok(world.kernel.bursts.length >= 4, 'C the walks ran');
}

/* ---- D. stat64: direct + the owner context ------------------------------ */
{
  const sys = world.w.window.sys;
  const st = sys.stat64('/etc/hosts');
  ok(st && !st.e, 'D stat64(/etc/hosts) returns a verdict (' + JSON.stringify(st) + ')');
  ok(st.mode === '0o100644' && st.modeHex === '0x81a4', 'D mode is 0o100644/81a4');
  ok(st.uid === 0 && st.gid === 0, 'D uid/gid are the owner context (root-owned)');
  ok(st.size === HOSTS.length, 'D size is ' + HOSTS.length);
  ok(st.birth === 1789016700 && st.mtime === 1789016705, 'D birth/mtime decode');
  ok(typeof st.birthIso === 'string' && /Z$/.test(st.birthIso), 'D the ISO stamps decode');
  const st2 = sys.stat64('/etc/n122-nope');
  ok(st2 && st2.e === 'absent', 'D a missing path books {e:absent}');
  /* a LONG path (> 15 B) goes through the pivot */
  const longPath = '/etc/hosts-with-a-very-long-name';
  world.w.__vfs[longPath] = { mode: 0o100644, uid: 501, gid: 501, size: 5, ino: 0x99n };
  const st3 = sys.stat64(longPath);
  ok(st3 && !st3.e && st3.uid === 501 && st3.size === 5,
     'D a >15B path stages through the pivot (' + JSON.stringify(st3).slice(0, 80) + ')');
}

/* ---- E. getcwd ----------------------------------------------------------- */
{
  const c = world.w.window.sys.getcwd();
  ok(c === '/System/Cryptexes/OS/System/Libr',
     'E getcwd() returns the string (' + JSON.stringify(c) + ')');
}

/* ---- F. access: the clone-first channel --------------------------------- */
{
  const sys = world.w.window.sys;
  const a1 = sys.access('/etc/hosts', 0);
  ok(a1 && !a1.e && a1.of === 0 && a1.decoded === 'UNPROVEN',
     'F access(F_OK) of=0 books UNPROVEN (F5: the first() sink is also ' +
     'washed -- of=0 is NOT an allow): ' + JSON.stringify(a1));
  const a2 = sys.access('/etc/n122-nope', 0);
  ok(a2 && !a2.e && a2.of === 4294967295 && a2.decoded === 'DENIED',
     'F access(absent) books of=0xffffffff DENIED (the durable first() ' +
     'sink: ENOENT -- this IS the F3 channel proof; the DEVICE of=0 at ' +
     'F5 is the wash the ac_cfd row exists to test): ' + JSON.stringify(a2));
  const a3 = sys.access('/etc/hosts', 2);
  ok(a3 && a3.e === 'mode' && /first\(\) pins/.test(a3.note),
     'F access(path, W_OK) refuses: first() pins x1=0 (the containing ' +
     'shape\u2019s wash is gone, and the modes move to the probes)');
}

/* ---- G. the capability probes: W/X denied, create guarded ---------------- */
{
  const sys = world.w.window.sys;
  const w1 = sys.probe('/etc/hosts', 0x1000001);      /* W_OK|O_CLOEXEC */
  /* the mock's VFS allows the open (no sandbox) -> the fd is the answer;
     on AIR the same call books {e:'nofd'} (the sandbox) -- the report's
     discriminator.  Both are verdicts; assert the shape. */
  ok(w1 && (w1.e === 'nofd' || typeof w1.fd === 'number'),
     'G probe(W_OK) books a verdict (' + JSON.stringify(w1) + ')');
  const x1 = sys.probe('/etc/hosts', 0x41000000);     /* O_EXEC|O_CLOEXEC */
  ok(x1 && (x1.e === 'nofd' || typeof x1.fd === 'number'),
     'G probe(O_EXEC) books a verdict (' + JSON.stringify(x1) + ')');
  /* create outside the tmp: refused by the guard BEFORE any call */
  const g1 = sys.probe('/etc/evil', 0x1000601, { create: 1 });
  ok(g1 && g1.e === 'guard', 'G a create outside the container tmp is guarded');
  const g2 = sys.probe('/private/var/mobile/Containers/Data/PluginKitPlugin/8C0E8E7C-02D7-4D5F-B611-9D3BB4A9091B/tmp/x', 0x1000601, { create: 1 });
  ok(g2 && !g2.e && g2.denied === false && typeof g2.fd === 'number',
     'G a create INSIDE the container tmp passes the guard and books an ' +
     'fd (the Guava-like outcome; Air would book {e:nofd} = the sandbox): ' +
     JSON.stringify(g2));
}

/* ---- H. open/close/read/lseek -------------------------------------------- */
{
  const sys = world.w.window.sys;
  const o = sys.open('/etc/hosts', 0x1000000);         /* O_CLOEXEC (rdonly) */
  ok(o && !o.e && typeof o.fd === 'number', 'H open(O_CLOEXEC) returns an fd: ' + JSON.stringify(o));
  const fd = o.fd;
  const r1 = sys.read(fd, 8);
  ok(r1 && !r1.e && r1.bytes.length > 0, 'H read(fd,8) returns bytes: ' + JSON.stringify(r1).slice(0, 90));
  ok(typeof r1.hex === 'string' && /^[0-9a-f]*$/.test(r1.hex), 'H read returns hex');
  const ls = sys.lseek(fd, 0);
  ok(ls && !ls.e, 'H lseek(fd,0) books a burst');
  const neg = sys.lseek(fd, -4);
  ok(neg && neg.e === 'negative', 'H a NEGATIVE lseek is refused (the NaN-double rule)');
  const c = sys.close(fd);
  ok(c && !c.e && c.closed === true, 'H close(fd) verifies via fstat: ' + JSON.stringify(c));
  const w = sys.write(fd, 'x');
  ok(w && w.e === 'fd',
     'H write on the CLOSED fd is refused by the ownership guard (the fd ' +
     'was unregistered on close): ' + JSON.stringify(w));
  const wStd = sys.write(1, 'x');
  ok(wStd && (wStd.e === 'guard' || wStd.e === 'fd'),
     'H write(1, ...) is refused (the stdio/ownership guard): ' +
     JSON.stringify(wStd));
  const o2 = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (o2 && !o2.e) {
    const w2 = sys.write(o2.fd, 'A');
    ok(w2 && !w2.e && typeof w2.n === 'number',
       'H write(owned fd) books a verdict (' + JSON.stringify(w2) + ')');
    sys.close(o2.fd);
  }
}

/* ---- I. the guarded mutations -------------------------------------------- */
{
  const sys = world.w.window.sys;
  const m1 = sys.mkdir(TMP + '/n122', 0o755);
  ok(m1 && !m1.e && m1.ok === true, 'I mkdir in the container tmp books ok (' + JSON.stringify(m1).slice(0, 90) + ')');
  const m2 = sys.mkdir('/etc/evil', 0o755);
  ok(m2 && m2.e === 'guard', 'I mkdir OUTSIDE the container tmp is guarded');
  const u1 = sys.unlink(TMP + '/n122/f');
  ok(u1 && !u1.e && u1.ok === false,
     'I unlink of an absent tmp file books ok=false (no guard trip: the ' +
     'path IS in the tmp; the kernel answers ENOENT and the stat pair ' +
     'says nothing changed): ' + JSON.stringify(u1));
  const r1 = sys.rmdir('/etc');
  ok(r1 && r1.e === 'guard', 'I rmdir outside the tmp is guarded');
  const c1 = sys.chmod(TMP + '/n122/f', 0o644);
  ok(c1 && (c1.e === 'guard' || 'ok' in c1), 'I chmod in the tmp books a verdict');
}

/* ---- J. urandom + hosts --------------------------------------------------- */
{
  const sys = world.w.window.sys;
  const u = sys.urandom(8);
  ok(u && !u.e && typeof u.hex === 'string' && u.hex.length === 16,
     'J urandom(8) returns 8 bytes as hex: ' + JSON.stringify(u));
  const h = sys.hosts(8);
  ok(h && !h.e && h.size === HOSTS.length && h.samples.length > 0,
     'J hosts() books size + sampled bytes (' + JSON.stringify(h).slice(0, 110) + ')');
  ok(h.samples.every((s) => typeof s.off === 'number' && typeof s.ch === 'string'),
     'J the samples carry their file offsets + the sampled char (the x2=1 ' +
     'rule: one captured byte per ~27-byte burst at off=cum(K)-1)');
}

/* ---- K. fail-safety: no throw escapes, the busy guard --------------------- */
{
  const sys = world.w.window.sys;
  let threw = 0;
  const bad = [() => sys.stat64(), () => sys.access(), () => sys.probe(),
               () => sys.read(999999, 4), () => sys.urandom(99999),
               () => sys.stat64('/etc/' + 'x'.repeat(400))];
  for (const f of bad) {
    try { const r = f(); if (r && r.e) continue; threw += (r == null) ? 0 : 0; }
    catch (e) { threw++; }
  }
  ok(threw === 0, 'K no call throws out of the API (every failure is {e:...})');
}

/* ---- L. the SR6 calls (readlink/mkstemp/mkdtemp/rename/fchmod/lstat64) ---- */
{
  const sys = world.w.window.sys;
  const TMP = '/private/var/mobile/Containers/Data/PluginKitPlugin/8C0E8E7C-02D7-4D5F-B611-9D3BB4A9091B/tmp';
  /* lstat64 == stat64 on a non-link (the SAME ino), the ls1 cell proof */
  const st = sys.stat64('/etc/hosts');
  const ls = sys.lstat64('/etc/hosts');
  ok(ls && !ls.e && ls.ino === st.ino && ls.mode === st.mode,
     'L lstat64 == stat64 on a non-link (the same ino/mode -- the ls1 cell): ' +
     JSON.stringify(ls).slice(0, 90));
  /* readlink: the 1-BYTE probe (the x2=1 pin): ONE target byte, ch:'/' */
  const rl = sys.readlink(TMP + '/nclnk');
  ok(rl && !rl.e && rl.linked === true && rl.ch === '/' && rl.byte === 47,
     'L readlink(symlink) -> {linked, ch:"/"} (the x2=1 pin: ONE byte, ' +
     'the full target is NOT readable): ' + JSON.stringify(rl));
  const rl2 = sys.readlink('/etc/hosts');
  ok(rl2 && !rl2.e && rl2.linked === false,
     'L readlink(regular file) -> {linked:false} (the sentinel survived -- ' +
     'the EINVAL honesty): ' + JSON.stringify(rl2));
  /* mkstemp: the rendered name, the kept OWNED fd, the closed rest.  The
     DEFAULT (no template) needs a DISCOVERED container tmp -- the mock's
     getcwd returns the cryptex path, so tmpRoot stays null: {e:notmp}. */
  ok(sys.mkstemp() && sys.mkstemp().e === 'notmp',
     'L mkstemp without a discovered container tmp is honest ({e:notmp})');
  const ms = sys.mkstemp(TMP + '/ncmkXXXXXX');
  ok(ms && !ms.e && new RegExp('^' + TMP + '/ncmk[0-9a-z]{6}$').test(ms.path) &&
     typeof ms.fd === 'number' && ms.fds.length >= 1,
     'L mkstemp(tmp template) renders the suffix and keeps ONE OWNED fd: ' +
     JSON.stringify(ms).slice(0, 130));
  const fse = sys.fstat64(ms.fd);
  ok(fse && !fse.e && fse.ino === ms.ino,
     'L the mkstemp fd fstats back (it exists, the ino matches)');
  sys.close(ms.fd);
  /* mkstemp with a template OUTSIDE the tmp is guarded; a non-XX template
     is refused; an Air-shaped denial reads as unrendered */
  ok(sys.mkstemp('/etc/ncmkXXXXXX').e === 'guard', 'L mkstemp outside the tmp is guarded');
  ok(sys.mkstemp(TMP + '/nosuffix').e === 'tmpl',
     'L mkstemp without XXXXXX is refused (the guard passes first, then ' +
     'the template check)');
  /* mkdtemp: the SUBQ-SYSCALLS2 cell is MEASURED on 24A437 -- it RENDERS.
     No arg needs a DISCOVERED tmp (the mock's cwd is the cryptex path:
     {e:notmp} is the honest answer); pass the tmp template. */
  ok(sys.mkdtemp() && sys.mkdtemp().e === 'notmp',
     'L mkdtemp(no arg, no discovered tmp) is honest ({e:notmp})');
  const md = sys.mkdtemp(TMP + '/ncdXXXXXX');
  ok(md && !md.e && md.path.indexOf(TMP) === 0 && !/X{6}$/.test(md.path),
     'L mkdtemp(tmp template) renders a UNIQUE directory name: ' +
     JSON.stringify(md));
  /* rename: guarded both ends, the EEXIST refusal, the verified move */
  ok(sys.rename('/etc/hosts', '/private/tmp/x1').e === 'guard',
     'L rename with an outside source is guarded');
  const rn = sys.rename(TMP + '/nclnk', TMP + '/nclnk2');
  ok(rn && !rn.e && rn.ok === true,
     'L rename inside the tmp books ok (the stat pair proves it): ' +
     JSON.stringify(rn).slice(0, 100));
  ok(sys.rename(TMP + '/nclnk2', TMP + '/nclnk3').ok &&
     sys.rename(TMP + '/nclnk3', TMP + '/nclnk2').ok &&
     sys.rename(TMP + '/nclnk2', TMP + '/nclnk').ok,
     'L rename is reversible (the test restores the fixture)');
  /* fchmod: verified through the CURRENT fstat mode (the mock fix) */
  const o = sys.open('/etc/hosts', 0x1000000, { keep: 1 });
  if (o && !o.e) {
    const fc = sys.fchmod(o.fd, 0o600);
    ok(fc && !fc.e && fc.ok === true && fc.mode === '0o100600',
       'L fchmod(0o600) verifies through the fstat readback: ' +
       JSON.stringify(fc));
    ok(sys.fchmod(o.fd, 0).e === 'x1zero',
       'L fchmod(mode 0) is refused (a zero store is dropped -- the note)');
    sys.fchmod(o.fd, 0o644);
    /* ftruncate: NO slot on 24A437 -- graceful, but the OWNED gate fires
       first on a foreign fd: use the OWNED one for the slot error */
    ok(sys.ftruncate(3, 10).e === 'fd',
       'L ftruncate on a non-OWNED fd is refused by the ownership gate');
    /* the SUBQ-SYSCALLS2 cell is MEASURED -- a REAL truncate + the verify */
    const wt = sys.write(o.fd, 'ABCDEFGHIJ');   /* 10 bytes: k bursts x 1B */
    const ft = sys.ftruncate(o.fd, 4);
    ok(ft && !ft.e && ft.ok === true && ft.size === 4,
       'L ftruncate(fd, 4) verifies through the fstat size: ' +
       JSON.stringify(ft));
    sys.close(o.fd);
  }
  ok(sys.fchmod(1, 0o600).e === 'fd', 'L fchmod on a non-OWNED fd is refused');
}

/* ---- M. nc126: native dir enumeration via forged _dirdesc + _readdir ---- */
{
  const sys = world.w.window.sys;
  /* fixtures: a 4-entry dir with file/dir/link + a 255-byte name, a 200-entry
     dir that needs multiple 0x1000 batches, and an absent/notdir path */
  const longName = 'L'.repeat(255);
  const D = '/ncrd', MANY = '/ncrd/many';
  world.vfs[D] = { mode: 0o040755, uid: 0, gid: 0, size: 0, ino: 0x900n,
                   children: ['a.txt', 'sub', 'link', longName] };
  world.vfs[D + '/a.txt'] = { mode: 0o100644, uid: 0, gid: 0, size: 3,
                              ino: 0x901n, data: 'abc' };
  world.vfs[D + '/sub'] = { mode: 0o040755, uid: 0, gid: 0, size: 0,
                            ino: 0x902n };
  world.vfs[D + '/link'] = { mode: 0o120777, uid: 0, gid: 0, size: 10,
                             ino: 0x903n, symlink: '/etc/hosts' };
  world.vfs[D + '/' + longName] = { mode: 0o100600, uid: 501, gid: 501,
                                    size: 0, ino: 0x904n, data: '' };
  const many = [];
  world.vfs['/ncmany'] = { mode: 0o040755, uid: 0, gid: 0, size: 0,
                           ino: 0x910n, children: many };
  for (let i = 0; i < 200; i++) {
    const n = 'f' + String(i).padStart(3, '0');
    many.push(n);
    world.vfs['/ncmany/' + n] = { mode: 0o100644, uid: 0, gid: 0, size: 0,
                                  ino: 0xa00n + BigInt(i), data: '' };
  }
  /* the gate: sys.gate('_readdir') books the live slot qword/mask */
  const g = sys.gate('_readdir');
  ok(g && g.ok === true && g.inSys === true &&
     g.slot === '0x271422100' && g.target === '0x187f04880' &&
     /^0x[0-9a-f]+$/.test(g.qword),
     'M gate(_readdir) passes slot 0x271422100 -> 0x187f04880: ' +
     JSON.stringify(g));
  /* opendir: stat64 dir check, open, one kept fd, handle registered */
  const beforeOpen = world.opened.length;
  const od = sys.opendir(D);
  ok(od && !od.e && typeof od.id === 'number' && od.dir === od.id &&
     typeof od.fd === 'number' && od.path === D,
     'M opendir(/ncrd) returns a handle: ' + JSON.stringify(od));
  ok(world.opened.length === beforeOpen + 1 &&
     world.opened.some((o) => o.p === D && Number(o.fd) === od.fd),
     'M opendir keeps exactly ONE directory fd open');
  ok(sys.close(od.fd).e === 'fd',
     'M the directory fd is owned by the DIR handle (sys.close refuses it)');
  /* batched readdir: 4 entries fit one batch, dot/dotdot skipped */
  const b1 = sys.readdir(od.id);
  const names1 = b1.entries.map((e) => e.name);
  ok(b1 && !b1.e && b1.count === 4 && b1.raw === 6 && b1.done === false &&
     b1.gap === 0 &&
     names1.indexOf('.') < 0 && names1.indexOf('..') < 0 &&
     names1.indexOf('a.txt') >= 0 && names1.indexOf('sub') >= 0 &&
     names1.indexOf('link') >= 0 && names1.indexOf(longName) >= 0,
     'M readdir lists the 4 fixture entries (. / .. skipped, raw=6): ' +
     JSON.stringify(names1.map((n) => n.length > 12 ? n.slice(0, 8) + '...' + n.length : n)));
  const b1eof = sys.readdir(od.id);
  ok(b1eof && !b1eof.e && b1eof.count === 0 && b1eof.raw === 0 &&
     b1eof.done === true && b1eof.size === 0,
     'M the next readdir after the batch hits EOF (size 0, done)');
  const byName = {};
  for (const e of b1.entries) byName[e.name] = e;
  ok(byName['a.txt'].type === 'file' && byName['a.txt'].typeNum === 8 &&
     byName['a.txt'].ino === '0x901' &&
     byName.sub.type === 'dir' && byName.sub.ino === '0x902' &&
     byName.link.type === 'link' && byName.link.ino === '0x903' &&
     byName[longName].namlen === 255 && byName[longName].reclen === 280,
     'M d_type/d_ino/d_namlen/d_reclen decode (file/dir/link, 255-byte name)');
  ok(sys.readdir(od.id).done === true &&
     sys.readdir(od.id).count === 0,
     'M readdir after EOF stays done (0 entries, no duplicate)');
  const cd = sys.closedir(od.id);
  /* dot inclusion opt (fresh handle: the old fd is at EOF) */
  const od2 = sys.opendir(D);
  const bd = sys.readdir(od2.id, { dot: true });
  ok(bd.raw === 6 && bd.count === 6 &&
     bd.entries.some((e) => e.name === '.') &&
     bd.entries.some((e) => e.name === '..'),
     'M readdir({dot:true}) keeps . and .. (' + bd.raw + ' raw)');
  sys.closedir(od2.id);
  ok(cd && !cd.e && cd.closed === true &&
     !world.opened.some((o) => Number(o.fd) === od.fd),
     'M closedir closes the real fd (never _closedir): ' + JSON.stringify(cd));
  ok(sys.readdir(od.id).e === 'dir',
     'M readdir after closedir returns {e:dir}');
  ok(sys.closedir(od.id).e === 'dir',
     'M closedir after closedir returns {e:dir}');
  /* second listing of the same path (stateless rebuild: fresh fd/offset) */
  const l1 = sys.listdir(D), l2 = sys.listdir(D);
  ok(l1 && !l1.e && l2 && !l2.e && l1.done && l2.done &&
     l1.batches === 2 && l1.count === 4 &&
     JSON.stringify(l1.entries.map((e) => e.name).sort()) ===
     JSON.stringify(l2.entries.map((e) => e.name).sort()),
     'M listdir is repeatable (fresh handle/offset each call)');
  ok(world.opened.length === beforeOpen,
     'M listdir cleans up its directory fd');
  /* the 200-entry dir: batched concat equals the tree exactly */
  const lm = sys.listdir('/ncmany');
  const manyNames = lm.entries.map((e) => e.name);
  ok(lm && !lm.e && lm.done === true && lm.batches >= 2 &&
     lm.gap === 0 && manyNames.length === 200 &&
     new Set(manyNames).size === 200 &&
     manyNames.every((n, i) => n === 'f' + String(i).padStart(3, '0')),
     'M 200-entry listdir concatenates all batches with no dup/loss (' +
     lm.batches + ' batches, ' + manyNames.length + ' entries)');
  /* fail-closed: not a dir, absent path, gate dry fd=-1 */
  ok(sys.opendir('/etc/hosts').e === 'notdir',
     'M opendir on a regular file is refused ({e:notdir})');
  ok(sys.opendir('/ncrd-nope').e === 'absent',
     'M opendir on an absent path is refused ({e:absent})');
  const drySeq = world.kernel.dirFdFails;
  const dry = sys.readdirFd(-1);
  ok(dry && !dry.e && dry.size === 0 && dry.count === 0 &&
     dry.done === true && dry.basep === null,
     'M readdirFd(-1) is fail-closed: size 0, basep null, done (no crash)');
  ok(world.kernel.dirFdFails === drySeq + 1,
     'M the mock kernel saw the fd=-1 getdirentries failure');
  ok(world.kernel.dirErrors === 0,
     'M no forged-DIR structural error in the whole run (mutex/lockdata/fd)');
}

/* ---- N. sys.mmap: fixed-page naming + validation (OE-SYSMEM-MMAP-FIX) -- */
{
  const sys = world.w.window.sys;
  const win = world.w.window;
  const A = 0x400030000n;
  ok(typeof sys.mmap === 'function' && sys.mmapFixed === sys.mmap,
     'N sys.mmap exists and sys.mmapFixed is the same function');
  ok(typeof sys.mapPage === 'function', 'N sys.mapPage is kept');
  const hp = sys.help();
  ok(hp.mmap && hp.mmapFixed && hp.mapPage &&
     /restore/.test(hp.mmap) && /restored/.test(hp.mmap),
     'N help lists mmap/mmapFixed/mapPage and restore semantics');
  const bad = (o, e) => {
    const r = sys.mmap(A, o);
    return !!r && r.ok === false && r.e === e;
  };
  ok(bad({ fixed: false }, 'fixed'), 'N fixed:false is refused');
  ok(bad({ len: 0x8000 }, 'len'), 'N a non-16KB len is refused');
  ok(bad({ prot: 1 }, 'prot'), 'N a non-RW prot is refused');
  ok(bad({ flags: 0x1002 }, 'flags'), 'N different flags are refused');
  ok(bad({ fd: 3 }, 'fd'), 'N a file fd is refused');
  ok(bad({ off: 0x4000 }, 'off'), 'N a nonzero offset is refused');
  ok(bad({ exec: true }, 'unsupported'), 'N exec is refused');
  ok(bad({ shared: true }, 'unsupported'), 'N shared-cache is refused');
  ok(sys.mmap(0x400030001n).e === 'align', 'N an unaligned addr is refused');
  ok(sys.mmap('nope').e === 'addr', 'N a bad addr type is refused');
  const r = sys.mmap(A);
  ok(r && r.ok === true && r.flag === 1 && r.restored === true &&
     r.len === 0x4000 && r.prot === 3 && r.flags === 0x1012 &&
     r.fixed === true && r.mapped === true,
     'N sys.mmap maps one fixed page and tracks it (' + JSON.stringify(r) + ')');
  ok(world.kernel.mapCalls.length === 1 &&
     world.kernel.mappedPages.has(A),
     'N the mock Spotlight wrapper saw one MAP_FIXED call');
  const mp = sys.mapPage(A, { fixed: false });
  ok(mp && mp.ok === true && mp.fixed === true && mp.mapped === true,
     'N mapPage forces fixed true (compatibility) and keeps it tracked');
  world.kernel.mapDeny = true;
  const rd = sys.mmap(0x400048000n);
  world.kernel.mapDeny = false;
  ok(rd && rd.ok === false && rd.e === 'map' && rd.flag === 0 &&
     rd.restored === true && rd.len === 0x4000 &&
     rd.prot === 3 && rd.flags === 0x1012 && rd.fixed === true &&
     rd.mapped === false,
     'N a fail-safe refusal (flag=0 restored=true) still carries the fixed semantics (' + rd.e + ')');

  /* OE-SYSMEM-SAFETY: flag=1 + registry restore failure must be a fatal
     restore error, never ok:true, and must not enter MAPPED/state. */
  const C = 0x4000a0000n;
  const pagesBefore = sys.status().mappedPages.slice();
  const callsBefore = world.kernel.mapCalls.length;
  world.kernel.mapRestoreCorrupt = true;
  const rc = sys.mmap(C);
  world.kernel.mapRestoreCorrupt = false;
  ok(rc && rc.ok === false && rc.e === 'restore' && rc.flag === 1 &&
     rc.restored === false && typeof rc.restoreErr === 'string' &&
     rc.restoreErr.length > 0 && rc.len === 0x4000 && rc.prot === 3 &&
     rc.flags === 0x1012 && rc.fixed === true && rc.mapped === false,
     'N flag=1 + registry restore failure -> e:restore, not ok/tracked (' +
     JSON.stringify(rc) + ')');
  ok(world.kernel.mapCalls.length === callsBefore + 1 &&
     world.kernel.mappedPages.has(C),
     'N the mock wrapper still performed the mapping call before restore failed');
  ok(JSON.stringify(sys.status().mappedPages) === JSON.stringify(pagesBefore) &&
     !Object.prototype.hasOwnProperty.call(win.__ncMappedPages, '0x4000a0000'),
     'N mapped list/state unchanged after restore failure');
  world.kernel.mappedPages.delete(C);

  /* registry mismatch through mapPage alias: same fatal restore semantics */
  const D = 0x4000b0000n;
  world.kernel.mapRestoreCorrupt = true;
  const rcd = sys.mapPage(D);
  world.kernel.mapRestoreCorrupt = false;
  ok(rcd && rcd.ok === false && rcd.e === 'restore' && rcd.flag === 1 &&
     rcd.restored === false && rcd.restoreErr === 'mismatch' &&
     rcd.mapped === false &&
     !Object.prototype.hasOwnProperty.call(win.__ncMappedPages, '0x4000b0000'),
     'N mapPage restore mismatch -> e:restore and no tracking');
  world.kernel.mappedPages.delete(D);

  /* snapshotTaken === false path: refusal before any snapshot/restore still
     reports restored:false and preserves the fixed fields without tracking */
  const E = 0x4000c0000n;
  const pgSave = win.__pg.g;
  win.__pg.g = 0;
  const rno = sys.mmap(E);
  win.__pg.g = pgSave;
  ok(rno && rno.ok === false && rno.e === 'no-pg' && rno.restored === false &&
     rno.len === 0x4000 && rno.prot === 3 && rno.flags === 0x1012 &&
     rno.fixed === true && rno.mapped === false &&
     !Object.prototype.hasOwnProperty.call(win.__ncMappedPages, '0x4000c0000'),
     'N snapshotTaken=false refusal reports restored:false, fixed fields, no tracking');
}

/* ---- O. sys.munmap: tracked-only unmap + gates (OE-SYSMUNMAP-API) ------- */
{
  const sys = world.w.window.sys;
  const win = world.w.window;
  const hp = sys.help();
  const st0 = sys.status();
  ok(typeof sys.munmap === 'function' && sys.munmapFixed === sys.munmap,
     'O sys.munmap exists and sys.munmapFixed is the same function');
  ok(typeof sys.munmapGate === 'function' &&
     hp.munmap && hp.munmapFixed && hp.munmapGate &&
     /unverified/i.test(hp.munmap) && /CALL COMPLETION/.test(hp.munmap),
     'O help lists munmap/munmapFixed/munmapGate and unverified semantics');
  ok(Array.isArray(st0.mappedPages) &&
     st0.mappedPages.indexOf('0x400030000') >= 0 &&
     st0.munmap && st0.munmap.ok === true,
     'O status exposes mappedPages and the _munmap gate');
  const mg = sys.munmapGate();
  ok(mg && mg.ok === true && mg.slot === '0x1e84fc4d0' &&
     mg.target === '0x237efe344' && mg.align === 4 &&
     mg.code === '0xa9be4ff4d503237f' && mg.codeWant === mg.code,
     'O munmapGate reads the 4-mod-8 _munmap code prefix via rdQ');

  const A = 0x400050000n, B = 0x400060000n;
  const mA = sys.mmap(A, { keep: 1 });
  ok(mA && mA.ok === true && mA.mapped === true &&
     mA.mappedPages.indexOf('0x400050000') >= 0,
     'O sys.mmap(...,{keep:1}) success is tracked and listed');
  const mB = sys.mapPage(B, { keep: 1 });
  ok(mB && mB.ok === true && mB.mapped === true &&
     sys.status().mappedPages.indexOf('0x400060000') >= 0,
     'O sys.mapPage(...,{keep:1}) success is tracked');
  const mapCalls0 = world.kernel.mapCalls.length;
  const calls0 = world.kernel.munmapCalls.length;

  /* dry + validation never call _munmap */
  const dry = sys.munmap(A, { dry: true });
  ok(dry && dry.ok === true && dry.dry === true &&
     dry.addr === '0x400050000' && dry.len === 0x4000 &&
     dry.mapped === true && dry.removed === false &&
     dry.verified === false && dry.verification === 'dry' &&
     dry.attempted === false && dry.called === false &&
     dry.plan && dry.plan.x0 === '0x400050000' &&
     dry.plan.x1 === '0x4000' && dry.plan.x2 === '0x0' &&
     dry.plan.slot === '0x1e84fc4d0' &&
     dry.plan.target === '0x237efe344',
     'O munmap dry plan carries x0=addr, x1=0x4000, x2=0 and the gates');
  ok(world.kernel.munmapCalls.length === calls0,
     'O munmap dry does not call _munmap');
  ok(sys.munmap(A, { len: 0x8000 }).e === 'len',
     'O munmap refuses a non-16KB len');
  ok(sys.munmap(A, { force: true }).e === 'unsupported',
     'O munmap refuses unknown/force options');
  ok(sys.munmap(0x400050001n).e === 'align',
     'O munmap refuses an unaligned address');
  ok(sys.munmap('nope').e === 'addr',
     'O munmap refuses a bad address type');
  ok(sys.munmap(0x400070000n).e === 'untracked',
     'O munmap refuses an untracked page');
  ok(sys.munmap(0x1ffe4c000n).e === 'untracked',
     'O munmap refuses an untracked shared-cache-like address');
  ok(world.kernel.munmapCalls.length === calls0 &&
     world.kernel.mapCalls.length === mapCalls0,
     'O no refused munmap reached the kernel');

  /* a critical/TPRO-like address even if injected into the allow-list */
  win.__ncMappedPages['0x1ffe4c000'] = { addr: '0x1ffe4c000', len: 0x4000 };
  const pc = sys.munmap(0x1ffe4c000n);
  ok(pc && pc.ok === false && pc.e === 'protected' &&
     pc.range === 'shared-cache-or-low' && pc.mapped === true &&
     pc.removed === false && pc.verified === false &&
     pc.attempted === false && pc.called === false,
     'O a tracked shared-cache/TPRO-like address is refused as protected');
  win.__ncMappedPages['0x7000100000'] = { addr: '0x7000100000', len: 0x4000 };
  const pg = sys.munmap(0x7000100000n);
  ok(pg && pg.ok === false && pg.e === 'protected' &&
     pg.range === 'gigacage-or-jit' && pg.verified === false &&
     pg.attempted === false,
     'O a tracked gigacage/JIT-like address is refused as protected');
  delete win.__ncMappedPages['0x1ffe4c000'];
  delete win.__ncMappedPages['0x7000100000'];
  ok(world.kernel.munmapCalls.length === calls0,
     'O protected refusals never call _munmap');

  /* gate failures fail closed and keep tracking */
  const slotQ = world.RAM.get(0x1e84fc4d0n);
  world.RAM.set(0x1e84fc4d0n, 0n);
  const badSlot = sys.munmap(A);
  ok(badSlot && badSlot.ok === false && badSlot.e === 'gate' &&
     badSlot.at === '_munmap' && badSlot.mapped === true &&
     badSlot.removed === false && badSlot.verified === false &&
     badSlot.attempted === false && badSlot.called === false &&
     sys.status().mappedPages.indexOf('0x400050000') >= 0,
     'O a wrong _munmap slot qword refuses and keeps tracking');
  world.RAM.set(0x1e84fc4d0n, slotQ);
  const codeQ0 = world.RAM.get(0x237efe340n);
  world.RAM.set(0x237efe340n, 0n);
  const badCode = sys.munmap(A);
  ok(badCode && badCode.ok === false && badCode.e === 'gate' &&
     badCode.at === '_munmap' && badCode.verified === false &&
     badCode.removed === false,
     'O a wrong _munmap code prefix refuses');
  world.RAM.set(0x237efe340n, codeQ0);
  const daQ = world.RAM.get(0x184191238n);
  world.RAM.set(0x184191238n, 0n);
  const badDA = sys.munmap(A);
  ok(badDA && badDA.ok === false && badDA.e === 'gate' &&
     badDA.at === 'DA' && badDA.verified === false &&
     badDA.removed === false,
     'O a wrong D-A code prefix refuses');
  world.RAM.set(0x184191238n, daQ);
  ok(world.kernel.munmapCalls.length === calls0,
     'O gate refusals never call _munmap');

  /* OE-SYSMEM-SAFETY: clean walk proves call completion, NOT unmapping.
     Even when the mock kernel actually unmaps A, the API must not claim
     removed:true; it keeps tracking and marks the attempt unverified. */
  const uA = sys.munmap(A);
  ok(uA && uA.ok === false && uA.called === true &&
     uA.attempted === true && uA.xe === '' &&
     uA.addr === '0x400050000' && uA.len === 0x4000 &&
     uA.mapped === true && uA.removed === false &&
     uA.verified === false && uA.verification === 'unverified' &&
     uA.wasMapped === true &&
     uA.gates.munmap && uA.gates.invoke && uA.gates.DA,
     'O munmap call completion is unverified, never removed:true (' +
     JSON.stringify(uA) + ')');
  ok(world.kernel.munmapCalls.length === calls0 + 1 &&
     world.kernel.munmapCalls[calls0].addr === A &&
     world.kernel.munmapCalls[calls0].len === 0x4000n &&
     !world.kernel.mappedPages.has(A),
     'O _munmap saw x0=addr, x1=0x4000 and the mock kernel unmapped A');
  ok(sys.status().mappedPages.indexOf('0x400050000') >= 0 &&
     sys.status().mappedPages.indexOf('0x400060000') >= 0 &&
     win.__ncMappedPages['0x400050000'].munmap === 'unverified',
     'O A stays tracked (marked unverified) while B stays tracked');
  const again = sys.munmap(A);
  ok(again && again.ok === false && again.e === 'unverified' &&
     again.mapped === true && again.removed === false &&
     again.verified === false && again.verification === 'unverified' &&
     again.attempted === false && again.called === false,
     'O repeated munmap on an unverified page fails closed as unverified');
  ok(world.kernel.munmapCalls.length === calls0 + 1,
     'O repeated munmap does not call _munmap again');

  /* denied kernel call yields the same unverified result (no oracle) */
  world.kernel.munmapDeny = true;
  const uB = sys.munmapFixed(B);
  world.kernel.munmapDeny = false;
  ok(uB && uB.ok === false && uB.called === true &&
     uB.attempted === true && uB.addr === '0x400060000' &&
     uB.mapped === true && uB.removed === false &&
     uB.verified === false && uB.verification === 'unverified' &&
     world.kernel.munmapCalls.length === calls0 + 2 &&
     world.kernel.mappedPages.has(B),
     'O sys.munmapFixed denied by the mock kernel is also unverified (no oracle)');
  const againB = sys.munmap(B);
  ok(againB && againB.ok === false && againB.e === 'unverified' &&
     againB.mapped === true && againB.removed === false &&
     world.kernel.munmapCalls.length === calls0 + 2,
     'O repeated munmap on denied/unverified B fails closed without a call');

  /* tracking is conservative: no page was deleted from the allow-list */
  const uN = sys.munmap(0x400030000n);
  ok(uN && uN.ok === false && uN.called === true &&
     uN.addr === '0x400030000' && uN.mapped === true &&
     uN.removed === false && uN.verified === false &&
     uN.verification === 'unverified' &&
     sys.status().mappedPages.indexOf('0x400030000') >= 0 &&
     sys.status().mappedPages.indexOf('0x400050000') >= 0 &&
     sys.status().mappedPages.indexOf('0x400060000') >= 0,
     'O section-N mapping is unverified and all tracked pages remain listed');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
