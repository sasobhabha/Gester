/* test_nc127_ext: offline checks for nc127 native-call extensions
   (OE-01 _statfs/_fstatfs, OE-02 _dup, OE-03 _mkpath_np, OE-04 _notify_*).

   Pure JS / no device, against the generated nc-native.js and the mock
   world (tests/nc124_world.js):
     1. struct statfs (2168 B, little-endian) synthetic buffer decode:
        every field offset, fsid, flags list, UTF-8 path, rawHex, short fail;
     2. mock kernel statfs/fstatfs decode + mount helper + fail-closed;
     3. dup scan-diff/ownership/extras-close/leaks/shared-description +
        readdir on a dup'd directory fd;
     4. mkpath guard/mode/x0-x1 call shape/nested levels/modes;
     5. notify measured-target gate, register_check out-param, state
        roundtrip, post, denial fail-closed, tampered-slot fail-closed;
     6. offsets.json add-only rows (Air + Guava) and generated TBL.sys.

   Run: node tests/test_nc127_ext.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const W = require('./nc124_world.js');

const ROOT = path.join(__dirname, '..');
const NC = process.argv[2] || path.join(ROOT, 'nc-native.js');
const src = fs.readFileSync(NC, 'utf8');
const TMP = W.TMP;

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

function makeStatfsBytes(spec) {
  const b = new Array(2168).fill(0);
  const dv = new DataView(new ArrayBuffer(2168));
  const setU32 = (off, v) => dv.setUint32(off, v >>> 0, true);
  const setI32 = (off, v) => dv.setInt32(off, v | 0, true);
  const setU64 = (off, v) => dv.setBigUint64(off, BigInt(v), true);
  const putStr = (off, max, s) => {
    const utf = Buffer.from(String(s), 'utf8');
    for (let i = 0; i < max && i < utf.length; i++) dv.setUint8(off + i, utf[i]);
  };
  setU32(0, spec.bsize);
  setI32(4, spec.iosize);
  setU64(8, spec.blocks);
  setU64(16, spec.bfree);
  setU64(24, spec.bavail);
  setU64(32, spec.files);
  setU64(40, spec.ffree);
  setI32(48, spec.fsid[0]);
  setI32(52, spec.fsid[1]);
  setU32(56, spec.owner);
  setU32(60, spec.type);
  setU32(64, spec.flags);
  setU32(68, spec.fssubtype);
  putStr(72, 16, spec.fstypename);
  putStr(88, 1024, spec.mntonname);
  putStr(1112, 1024, spec.mntfromname);
  setU32(2136, spec.flagsExt);
  for (let i = 0; i < 7; i++) setU32(2140 + 4 * i, spec.reserved[i]);
  const u8 = new Uint8Array(dv.buffer);
  for (let i = 0; i < 2168; i++) b[i] = u8[i];
  return b;
}

/* ---- A. synthetic struct statfs decode -------------------------------- */
const world = W.makeWorld();
W.runGlue(world, src, ok);
const sys = world.w.window.sys;

{
  const spec = {
    bsize: 4096, iosize: -1048576, blocks: 0x123456789n, bfree: 0x100n,
    bavail: 0x80n, files: 0x2000n, ffree: 0x1000n,
    fsid: [0x01000002, -3], owner: 501, type: 0x1a,
    flags: 0x1 | 0x8 | 0x10 | 0x1000 | 0x800000 | 0x40000000,
    fssubtype: 7, fstypename: 'apfs',
    mntonname: '/mnt/caf\u00e9', mntfromname: '/dev/disk0s1s2',
    flagsExt: 0x55, reserved: [1, 2, 3, 4, 5, 6, 7]
  };
  const bytes = makeStatfsBytes(spec);
  const d = sys.parseStatfs(bytes);
  ok(d && d.ok === true && d.size === 2168,
     'A parseStatfs decodes a synthetic 2168-byte struct statfs');
  ok(d.bsize === 4096 && d.iosize === -1048576,
     'A f_bsize @0 and signed f_iosize @4 (little-endian) decode');
  ok(d.blocks === 0x123456789 && d.bfree === 0x100 && d.bavail === 0x80 &&
     d.files === 0x2000 && d.ffree === 0x1000,
     'A 64-bit f_blocks/f_bfree/f_bavail/f_files/f_ffree @8..40 decode');
  ok(d.fsid && d.fsid[0] === 0x01000002 && d.fsid[1] === -3,
     'A fsid_t f_fsid @48 (two signed i32) decodes: ' + JSON.stringify(d.fsid));
  ok(d.owner === 501 && d.type === 0x1a && d.fssubtype === 7,
     'A f_owner @56, f_type @60, f_fssubtype @68 decode');
  ok(d.flags === spec.flags && d.flagsHex === '0x' + (spec.flags >>> 0).toString(16),
     'A f_flags @64 and flagsHex decode');
  ok(d.flagsList.indexOf('RDONLY') >= 0 && d.flagsList.indexOf('NOSUID') >= 0 &&
     d.flagsList.indexOf('LOCAL') >= 0 && d.flagsList.indexOf('JOURNALED') >= 0 &&
     d.flagsList.indexOf('SNAPSHOT') >= 0,
     'A flagsList decodes the Darwin mount flags: ' + d.flagsList.join(','));
  ok(d.fstypename === 'apfs', 'A f_fstypename @72 (16 B NUL-trim) decodes');
  ok(d.mntonname === '/mnt/caf\u00e9',
     'A f_mntonname @88 (1024 B, UTF-8) decodes: ' + JSON.stringify(d.mntonname));
  ok(d.mntfromname === '/dev/disk0s1s2',
     'A f_mntfromname @1112 (1024 B) decodes');
  ok(d.flagsExt === 0x55 && d.reserved.length === 7 &&
     d.reserved.join(',') === '1,2,3,4,5,6,7',
     'A f_flags_ext @2136 and f_reserved[7] @2140 decode');
  const dr = sys.parseStatfs(bytes, { raw: true });
  ok(dr.rawHex && dr.rawHex.length === 2168 * 2 &&
     dr.rawHex.slice(0, 16) === '00100000' + '0000f0ff',
     'A opts.raw returns the full rawHex little-endian bytes');
  const sh = sys.parseStatfs(bytes.slice(0, 2167));
  ok(sh && sh.e === 'short' && sh.need === 2168,
     'A a short statfs buffer fails closed {e:short}');
  ok(sys.parseStatfs({}).e === 'bytes',
     'A a non-array statfs input fails closed {e:bytes}');
}

/* ---- B. mock kernel statfs/fstatfs + mounts --------------------------- */
{
  const g = sys.gate('_statfs');
  ok(g && g.ok === true && g.inSys === true &&
     g.slot === '0x271422170' && g.target === '0x237efcb78' &&
     g.mode === 'static',
     'B gate(_statfs) passes the static Air cell: ' + JSON.stringify(g));
  const gf = sys.gate('_fstatfs');
  ok(gf && gf.ok === true && gf.slot === '0x271422028' &&
     gf.target === '0x237efdc28',
     'B gate(_fstatfs) passes the static Air cell');
  const sRoot = sys.statfs('/');
  ok(sRoot && !sRoot.e && sRoot.path === '/' && sRoot.fstypename === 'apfs' &&
     sRoot.mntonname === '/' && sRoot.mntfromname === '/dev/disk0s1s1' &&
     sRoot.bsize === 4096 && sRoot.iosize === 1048576 &&
     sRoot.blocks === 1000 && sRoot.bfree === 500 && sRoot.bavail === 400 &&
     sRoot.files === 100 && sRoot.ffree === 50 &&
     sRoot.owner === 501 && sRoot.type === 0x1a &&
     sRoot.flags === (0x1000 | 0x800000) &&
     sRoot.fsidHex === '0x1a01000001' &&
     sRoot.flagsExt === 2 && sRoot.reserved.join(',') === '1,2,3,4,5,6,7',
     'B statfs("/") decodes the mock root mount end to end: ' +
     JSON.stringify(sRoot).slice(0, 140));
  const sEtc = sys.statfs('/etc/hosts');
  ok(sEtc && !sEtc.e && sEtc.mntonname === '/System/Cryptexes/OS' &&
     sEtc.mntfromname === '/dev/disk2s1' && sEtc.fsid[0] === 0x1000004 &&
     sEtc.flagsList.indexOf('RDONLY') >= 0,
     'B statfs("/etc/hosts") picks the longest mount prefix (/etc)');
  const sMiss = sys.statfs('/nc127-absent-path');
  ok(sMiss && sMiss.e === 'failed',
     'B statfs on an absent path fails closed {e:failed} (zero buffer)');
  const sBad = sys.statfs(null);
  ok(sBad && sBad.e === 'path', 'B statfs(null) fails closed {e:path}');
  /* fstatfs on a real opened fd */
  const op = sys.open('/etc/hosts', 0x1000000);
  const sf = sys.fstatfs(op.fd);
  ok(sf && !sf.e && sf.fd === op.fd && sf.fstypename === 'apfs' &&
     sf.mntonname === '/System/Cryptexes/OS' && sf.bfree === 900 &&
     sf.mntfromname === '/dev/disk2s1',
     'B fstatfs(open fd) decodes the same mount as statfs: ' +
     JSON.stringify(sf).slice(0, 120));
  sys.close(op.fd);
  const sBadFd = sys.fstatfs(999);
  ok(sBadFd && sBadFd.e === 'failed',
     'B fstatfs(bad fd) fails closed {e:failed}');
  const mo = sys.mounts();
  ok(mo && !mo.e && mo.count === 4 &&
     mo.mounts.map((x) => x.mntonname).sort().join(',') ===
       '/,/System/Cryptexes/OS,/dev,/private/var' &&
     mo.errors.length === 0,
     'B sys.mounts() dedups by f_mntonname: ' + JSON.stringify(
       mo.mounts.map((x) => x.mntonname)));
}

/* ---- C. dup: diff/ownership/shared-description/no leaks ---------------- */
{
  const baseOpened = world.opened.length;
  const op = sys.open('/etc/hosts', 0x1000000);
  ok(op && !op.e && typeof op.fd === 'number', 'C open source fd for dup');
  const beforeOpened = world.opened.length;
  const beforeClosed = world.kernel.closed.length;
  const beforeDupCalls = world.kernel.dupCalls;
  const du = sys.dup(op.fd);
  ok(world.kernel.dupCalls === beforeDupCalls + 1,
     'C sys.dup fired the _dup pivot once');
  ok(du && !du.e && du.fd !== op.fd && du.src === op.fd &&
     du.nm === 3 && du.fds.length === 3 && du.closed === 2 &&
     du.closedFds.length === 2 && typeof du.ino === 'string' &&
     du.ino.length > 2,
     'C dup keeps ONE new fd and closes the burst extras: ' +
     JSON.stringify({ fd: du.fd, nm: du.nm, closed: du.closed, fds: du.fds }));
  ok(world.opened.length === beforeOpened + 1,
     'C only the kept dup fd remains open (no fd leak from the burst)');
  ok(world.kernel.closed.length === beforeClosed + 2,
     'C the two extras were closed with _close');
  const a = sys.fstat64(op.fd), b = sys.fstat64(du.fd);
  ok(a && !a.e && b && !b.e && a.ino === b.ino && a.size === b.size,
     'C source and dup stat the same inode/size');
  const c1 = sys.close(du.fd);
  ok(c1 && c1.closed === true, 'C sys.close closes the owned dup fd');
  const a2 = sys.fstat64(op.fd);
  ok(a2 && !a2.e && a2.ino === a.ino,
     'C the source fd stays open after the dup is closed');
  ok(sys.close(op.fd).closed === true, 'C source close verified'); 
  ok(world.opened.length === baseOpened,
     'C no descriptors leaked after close (opened=' + world.opened.length + ')');

  /* invalid source -> fail closed before any dup call */
  const dc0 = world.kernel.dupCalls;
  const dbad = sys.dup(999);
  ok(dbad && dbad.e === 'fd' && world.kernel.dupCalls === dc0,
     'C dup(bad fd) fails closed {e:fd}, never calls _dup');

  /* write through one / read through the other, shared description */
  const fp = TMP + '/ncsfdupfile';
  const of = sys.open(fp, 0x1000601, { create: 1 });
  ok(of && !of.e && typeof of.fd === 'number',
     'C create a tmp file for the dup write/read test: ' + JSON.stringify(of));
  const w1 = sys.writev(of.fd, 'AB');
  const df = sys.dup(of.fd);
  ok(w1 && !w1.e && w1.wrote === 2 && df && !df.e,
     'C write 2 bytes then dup the fd');
  const w2 = sys.writev(df.fd, 'CD');
  ok(w2 && !w2.e && w2.wrote === 2, 'C write through the dup fd');
  const f0 = sys.fstat64(of.fd), f1 = sys.fstat64(df.fd);
  ok(f0 && !f0.e && f1 && !f1.e && f0.ino === f1.ino &&
     f0.size === 4 && f1.size === 4,
     'C both descriptions observe size 4 after writes through each');
  const rd = sys.read(of.fd, 4);
  ok(rd && !rd.e && rd.hex === '41424344',
     'C read through the source returns what was written through the dup ' +
     '(shared offset/description): ' + JSON.stringify(rd));
  sys.close(df.fd);
  sys.close(of.fd);
  ok(world.opened.length === baseOpened,
     'C tmp dup file cycle leaves no open fds');

  /* dup a directory fd + one readdir batch on the duplicate */
  const D = '/ncrd-dup';
  world.vfs[D] = { mode: 0o040755, uid: 0, gid: 0, size: 0, ino: 0x9a0n,
                   children: ['x.txt', 'y.txt', 'z.txt'] };
  world.vfs[D + '/x.txt'] = { mode: 0o100644, uid: 0, gid: 0, size: 1, ino: 0x9a1n };
  world.vfs[D + '/y.txt'] = { mode: 0o100644, uid: 0, gid: 0, size: 1, ino: 0x9a2n };
  world.vfs[D + '/z.txt'] = { mode: 0o100644, uid: 0, gid: 0, size: 1, ino: 0x9a3n };
  const od = sys.opendir(D);
  ok(od && !od.e && typeof od.fd === 'number', 'C opendir fixture for dup-dir');
  const dd = sys.dup(od.fd);
  ok(dd && !dd.e && dd.fd !== od.fd,
     'C sys.dup(dir fd) returns a new fd: ' + JSON.stringify(dd));
  const rb = sys.readdirFd(dd.fd);
  ok(rb && !rb.e && rb.count === 3 && rb.done === false &&
     rb.entries.map((e) => e.name).sort().join(',') === 'x.txt,y.txt,z.txt',
     'C readdir batch on the dup\'d dir fd lists the fixture: ' +
     JSON.stringify(rb && rb.entries && rb.entries.map((e) => e.name)));
  ok(sys.close(dd.fd).closed === true, 'C close dup dir fd');
  sys.closedir(od.id);
  ok(world.opened.length === baseOpened,
     'C dup-dir cycle leaves no fds (opened=' + world.opened.length + ')');
}

/* ---- C2. ownership bridge: shared OWNED across mountSys closures ------- */
{
  const baseOpened = world.opened.length;
  const win = world.w.window;
  const sys1 = win.sys;
  const op = sys1.open('/etc/hosts', 0x1000000);
  ok(op && !op.e && typeof op.fd === 'number',
     'C2 open source fd on sys1 for cross-closure dup');
  let sys2 = null;
  try {
    win.sys = null; win.NCSYS = null;
    const mounted2 = win.__nc.mountSys();
    sys2 = win.sys;
    ok(mounted2 === true && sys2 && sys2 !== sys1,
       'C2 a second mountSys closure mounts a distinct sys object');
    ok(win.__ncOwnedFds && typeof win.__ncOwnedFds === 'object',
       'C2 OWNED is the shared window.__ncOwnedFds registry');
    const du = sys2.dup(op.fd);
    ok(du && !du.e && du.fd !== op.fd,
       'C2 dup through the second closure returns a kept fd: ' + JSON.stringify(du));
    const cl = sys1.close(du.fd);
    ok(cl && cl.closed === true,
       'C2 the first closure closes the dup fd owned by the second (no leak)');
    const cl2 = sys2.close(op.fd);
    ok(cl2 && cl2.closed === true,
       'C2 the second closure closes the source fd owned by the first');
    /* adoptFd: explicit ownership claim + inode verification */
    const op2 = sys1.open('/etc/hosts', 0x1000000);
    const st2 = sys1.fstat64(op2.fd);
    const badIno = sys1.adoptFd(op2.fd, { ino: '0xdeadbeef' });
    ok(badIno && badIno.e === 'verify' && badIno.fd === op2.fd,
       'C2 adoptFd refuses an inode mismatch: ' + JSON.stringify(badIno));
    const ad = sys1.adoptFd(op2.fd, { ino: st2.ino });
    ok(ad && ad.adopted === true && ad.fd === op2.fd && ad.ino === st2.ino,
       'C2 adoptFd claims an existing verified fd: ' + JSON.stringify(ad));
    ok(sys1.close(op2.fd).closed === true, 'C2 adopted fd closes cleanly');
    ok(sys1.adoptFd(999).e === 'fd',
       'C2 adoptFd on a bad fd fails closed');
    /* repair readOnly: no defuse pass, no beacon, counter unchanged */
    let defuseCalls = 0;
    win.defuseResolvers = function () { defuseCalls++; return { armed: 1, healed: 1 }; };
    const ro = sys1.repair({ readOnly: true });
    ok(ro && ro.readOnly === true && ro.healed === 0 && defuseCalls === 0,
       'C2 repair({readOnly:true}) returns a status probe without calling defuseResolvers');
    const real = sys1.repair();
    ok(real && real.healed === 1 && defuseCalls === 1,
       'C2 repair() without readOnly still runs the defuse pass');
    delete win.defuseResolvers;
  } finally {
    win.sys = sys1;
    win.NCSYS = sys1;
  }
  ok(world.opened.length === baseOpened,
     'C2 cross-closure dup/adopt cycles leave no open fds (opened=' +
     world.opened.length + ')');
}

/* ---- D. mkpath: guard / call shape / nested levels / modes ------------- */
{
  const mk0 = world.kernel.mkpathCalls.length;
  const g1 = sys.mkpath('/etc/evil', 0o755);
  ok(g1 && g1.e === 'guard' && world.kernel.mkpathCalls.length === mk0,
     'D mkpath outside the PluginKit tmp is refused before any call');
  const z1 = sys.mkpath(TMP + '/ncz', 0);
  ok(z1 && z1.e === 'x1zero' && world.kernel.mkpathCalls.length === mk0,
     'D mkpath(mode 0) is refused (a zero x1 store is dropped)');
  const p = TMP + '/nca/ncb/ncc';
  const mk = sys.mkpath(p, 0o750);
  ok(mk && !mk.e && mk.ok === true && mk.kind === 'mkpath' &&
     mk.path === p && mk.mode === '0o750',
     'D mkpath creates nested tmp dirs and verifies final stat: ' +
     JSON.stringify(mk).slice(0, 140));
  const call = world.kernel.mkpathCalls[world.kernel.mkpathCalls.length - 1];
  ok(call && call.path === p && call.mode === 0o750,
     'D mkpath call shape is x0=path, x1=mode (0o750): ' + JSON.stringify(call));
  ok(mk.levels && mk.levels.length === 3 &&
     mk.levels.every((x) => x.ok === true && x.mode === '0o40750'),
     'D every created level (nca/ncb/ncc) stats as dir mode 0o40750: ' +
     JSON.stringify(mk.levels && mk.levels.map((x) => x.mode)));
  ok(mk.after && mk.after.mode === '0o40750' &&
     String(mk.after.mode).indexOf('0o40') === 0,
     'D final after stat is a directory with the requested mode');
  const mk2 = sys.mkpath(TMP + '/nca/ncb/ncc2');
  ok(mk2 && !mk2.e && mk2.ok === true && mk2.mode === '0o755',
     'D mkpath default mode is 0o755');
}

/* ---- E. notify: measured gate / out-param / roundtrip / post ---------- */
{
  const ntgt = { _notify_post: '0x2c349a6b8',
    _notify_register_check: '0x2c349bfdc',
    _notify_get_state: '0x2c349b7d0',
    _notify_set_state: '0x2c349aeac' };
  for (const [sym, slot] of [
    ['_notify_post', '0x271421ea0'], ['_notify_register_check', '0x271421ea8'],
    ['_notify_get_state', '0x271421eb8'], ['_notify_set_state', '0x271421ec0']]) {
    const g = sys.gate(sym);
    ok(g && g.ok === true && g.inSys === true && g.slot === slot &&
       g.target === ntgt[sym] && g.mode === 'static',
       'E gate(' + sym + ') passes the measured static target ' + ntgt[sym] +
       ': ' + JSON.stringify(g));
  }
  const r = sys.notifyRegisterCheck('AppleLanguagePreferencesChangedNotification');
  ok(r && r.ok === true && typeof r.token === 'number' && r.token >= 4 &&
     world.kernel.notify.tokens.has(r.token) &&
     world.kernel.notify.tokens.get(r.token) ===
       'AppleLanguagePreferencesChangedNotification',
     'E notifyRegisterCheck writes the token out-param into our chunk: ' +
     JSON.stringify(r));
  const g0 = sys.notifyGetState(r.token);
  ok(g0 && g0.ok === true && g0.state === 0,
     'E notifyGetState initially reads state 0: ' + JSON.stringify(g0));
  const s1 = sys.notifySetState(r.token, 1);
  ok(s1 && s1.ok === true && s1.attempted === true && s1.state === 1,
     'E notifySetState(token, 1) books the call: ' + JSON.stringify(s1));
  const g1 = sys.notifyGetState(r.token);
  ok(g1 && g1.ok === true && g1.state === 1 && g1.stateHex === '0x1',
     'E notifyGetState round-trips state 1: ' + JSON.stringify(g1));
  const s2 = sys.notifySetState(r.token, 0x1234);
  const g2 = sys.notifyGetState(r.token);
  ok(s2 && s2.ok === true && g2 && g2.ok === true && g2.state === 0x1234 &&
     g2.stateHex === '0x1234',
     'E notify state 0x1234 round-trips: ' + JSON.stringify(g2));
  const z = sys.notifySetState(r.token, 0);
  ok(z && z.e === 'x1zero',
     'E notifySetState(token, 0) is refused (zero x1 store dropped)');
  const gb = sys.notifyGetState(999);
  ok(gb && gb.ok === false && gb.e === 'failed',
     'E notifyGetState(unregistered token) fails closed on surviving sentinel');
  const dn = sys.notifyRegisterCheck('DenyTestName');
  ok(dn && dn.ok === false && dn.e === 'failed',
     'E a denied register_check (no token written) fails closed: ' +
     JSON.stringify(dn));
  const p = sys.notifyPost('AppleLanguagePreferencesChangedNotification');
  ok(p && p.ok === true &&
     p.posted === 'AppleLanguagePreferencesChangedNotification' &&
     world.kernel.notify.posted.indexOf(
       'AppleLanguagePreferencesChangedNotification') >= 0,
     'E notifyPost stages the name and calls _notify_post: ' + JSON.stringify(p));
  ok(sys.notify && typeof sys.notify.post === 'function' &&
     typeof sys.notify.registerCheck === 'function' &&
     typeof sys.notify.getState === 'function' &&
     typeof sys.notify.setState === 'function',
     'E sys.notify namespace aliases the four notify methods');
}

/* ---- E2. target:null live-measured gate fallback (unmeasured builds) --- */
{
  let srcNull = src;
  const pairs = [
    ['"_notify_post": {slot: 0x271421ea0n, target: 0x2c349a6b8n}',
     '"_notify_post": {slot: 0x271421ea0n, target: null}'],
    ['"_notify_register_check": {slot: 0x271421ea8n, target: 0x2c349bfdcn}',
     '"_notify_register_check": {slot: 0x271421ea8n, target: null}'],
    ['"_notify_get_state": {slot: 0x271421eb8n, target: 0x2c349b7d0n}',
     '"_notify_get_state": {slot: 0x271421eb8n, target: null}'],
    ['"_notify_set_state": {slot: 0x271421ec0n, target: 0x2c349aeacn}',
     '"_notify_set_state": {slot: 0x271421ec0n, target: null}']];
  let replaced = 0;
  for (const [a, b] of pairs) if (srcNull.indexOf(a) >= 0) { srcNull = srcNull.replace(a, b); replaced++; }
  ok(replaced === 4, 'E2 the generated TBL.sys carries all four notify targets');
  const wn = W.makeWorld();
  W.runGlue(wn, srcNull);
  const sn = wn.w.window.sys;
  const gn = sn.gate('_notify_post');
  ok(gn && gn.ok === true && gn.mode === 'measured' && gn.target === null &&
     gn.measured === '0x2c349a6b8' && gn.inSys === true,
     'E2 a target:null cell is live-gated on the exact slot + canonical ' +
     'shared-cache target: ' + JSON.stringify(gn));
  const rn = sn.notifyRegisterCheck('AppleLanguagePreferencesChangedNotification');
  ok(rn && rn.ok === true && typeof rn.token === 'number',
     'E2 the runtime-gated notify call works end to end');
}

/* ---- F. tampered slots fail closed (never call) ----------------------- */
{
  function tampered(patch, checks) {
    const w = W.makeWorld();
    patch(w);
    const ctx = vm.createContext(w.w);
    vm.runInContext(src, ctx, { filename: 'glue' });
    w.w.window.__nc.mount();
    w.mkBridge(w.w.window.NCX);
    const mounted = w.w.window.__nc.mountSys();
    const s = w.w.window.sys;
    ok(mounted === true && s && !s.e, 'F tampered world still mounts (BAD entries)');
    checks(s, w);
  }
  tampered((w) => {
    w.RAM.set(0x271422170n, 0x8000000000000000n | 0x1234n);
    w.RAM.set(0x271422028n, 0x8000000000000000n | 0x5678n);
  }, (s, w) => {
    const st = s.status();
    ok(st.bad.indexOf('_statfs') >= 0 && st.bad.indexOf('_fstatfs') >= 0,
       'F tampered statfs cells are booked BAD');
    const r = s.statfs('/');
    ok(r && r.e === 'slot:_statfs', 'F statfs fails closed {e:slot:_statfs}');
    const rf = s.fstatfs(3);
    ok(rf && rf.e === 'slot:_fstatfs', 'F fstatfs fails closed {e:slot:_fstatfs}');
  });
  tampered((w) => {
    w.RAM.set(0x271421f88n, 0x8000000000000000n | 0x1234n);
    w.RAM.set(0x2714220b0n, 0x8000000000000000n | 0x2345n);
  }, (s, w) => {
    const d0 = w.kernel.dupCalls;
    const m0 = w.kernel.mkpathCalls.length;
    const r = s.dup(3);
    ok(r && r.e === 'slot:_dup' && w.kernel.dupCalls === d0,
       'F dup fails closed {e:slot:_dup}, never calls the slot');
    const m = s.mkpath(TMP + '/ncz');
    ok(m && m.e === 'slot:_mkpath_np' && w.kernel.mkpathCalls.length === m0,
       'F mkpath fails closed {e:slot:_mkpath_np}, never calls the slot');
    ok(s.status().bad.indexOf('_dup') >= 0 &&
       s.status().bad.indexOf('_mkpath_np') >= 0,
       'F tampered _dup/_mkpath_np booked BAD');
  });
  tampered((w) => {
    /* null-target gates: zero / out-of-range masked target must fail closed */
    w.RAM.set(0x271421ea0n, 0n);
    w.RAM.set(0x271421ea8n, 0x8000000000000000n | 0x1000n);
    w.RAM.set(0x271421eb8n, 0x8000000000000000n | 0x3n);  /* unaligned */
    /* leave _notify_set_state valid to prove per-slot gating */
  }, (s, w) => {
    const st = s.status();
    ok(st.bad.indexOf('_notify_post') >= 0 &&
       st.bad.indexOf('_notify_register_check') >= 0 &&
       st.bad.indexOf('_notify_get_state') >= 0 &&
       st.bad.indexOf('_notify_set_state') < 0,
       'F null-target notify slots fail the measured gate per slot: ' +
       JSON.stringify(st.bad));
    const c0 = w.kernel.notify.calls;
    const p = s.notifyPost('AppleLanguagePreferencesChangedNotification');
    const rc = s.notifyRegisterCheck('AppleLanguagePreferencesChangedNotification');
    const gs = s.notifyGetState(4);
    ok(p.e === 'slot:_notify_post' && rc.e === 'slot:_notify_register_check' &&
       gs.e === 'slot:_notify_get_state' && w.kernel.notify.calls === c0,
       'F bad notify slots fail closed and never call');
  });
}

/* ---- G. offsets.json add-only rows + generated TBL.sys ----------------- */
{
  const oj = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'native-call', 'offsets.json'), 'utf8'));
  const air = oj.tables['A19 Pro|24A437'];
  const guava = oj.tables['vPhone Guava|24A437'];
  ok(air.slots._statfs === '0x271422170' &&
     air.targets._statfs === '0x237efcb78' &&
     air.slots._fstatfs === '0x271422028' &&
     air.targets._fstatfs === '0x237efdc28' &&
     air.slots._dup === '0x271421f88' &&
     air.targets._dup === '0x237efe238',
     'G offsets.json Air table carries _statfs/_fstatfs/_dup');
  ok(air.slots._mkpath_np === '0x2714220b0' &&
     air.targets._mkpath_np === '0x187f1c9f0' &&
     /^DERIVED/.test(air.provenance._mkpath_np),
     'G offsets.json Air _mkpath_np = DERIVED 0x2714220b0 -> 0x187f0d9f0');
  ok(BigInt(air.slots._mkpath_np) - 0x2714260a0n === -0x3ff0n &&
     BigInt(air.targets._mkpath_np) - 0x187f1d9f0n === -0x1000n,
     'G _mkpath_np derivation rule: 24A446 census 0x2714260a0/0x187f1d9f0 ' +
     '-0x3FF0 / -0x1000');
  ok(guava.slots._mkpath_np === air.slots._mkpath_np &&
     guava.targets._mkpath_np === air.targets._mkpath_np &&
     guava.slots._statfs === air.slots._statfs &&
     guava.slots._fstatfs === air.slots._fstatfs &&
     guava.slots._dup === air.slots._dup,
     'G Guava table carries the same Air cells');
  const nslots = { _notify_post: '0x271421ea0',
    _notify_register_check: '0x271421ea8', _notify_get_state: '0x271421eb8',
    _notify_set_state: '0x271421ec0' };
  const ntargets = { _notify_post: '0x2c349a6b8',
    _notify_register_check: '0x2c349bfdc', _notify_get_state: '0x2c349b7d0',
    _notify_set_state: '0x2c349aeac' };
  ok(Object.keys(nslots).every((s) =>
       air.slots[s] === nslots[s] && air.targets[s] === ntargets[s] &&
       guava.slots[s] === nslots[s] && guava.targets[s] === ntargets[s] &&
       BigInt(nslots[s]) - BigInt({ _notify_post: '0x271425e90',
         _notify_register_check: '0x271425e98', _notify_get_state: '0x271425ea8',
         _notify_set_state: '0x271425eb0' }[s]) === -0x3ff0n),
     'G notify slots are the -0x3FF0 census cells with the live-measured ' +
     'Guava targets (24A446 target -0x45000)');
  ok(src.indexOf('"_statfs": {slot: 0x271422170n, target: 0x237efcb78n}') >= 0 &&
     src.indexOf('"_fstatfs": {slot: 0x271422028n, target: 0x237efdc28n}') >= 0 &&
     src.indexOf('"_dup": {slot: 0x271421f88n, target: 0x237efe238n}') >= 0 &&
     src.indexOf('"_mkpath_np": {slot: 0x2714220b0n, target: 0x187f1c9f0n}') >= 0 &&
     src.indexOf('"_notify_post": {slot: 0x271421ea0n, target: 0x2c349a6b8n}') >= 0 &&
     src.indexOf('"_notify_register_check": {slot: 0x271421ea8n, target: 0x2c349bfdcn}') >= 0 &&
     src.indexOf('"_notify_get_state": {slot: 0x271421eb8n, target: 0x2c349b7d0n}') >= 0 &&
     src.indexOf('"_notify_set_state": {slot: 0x271421ec0n, target: 0x2c349aeacn}') >= 0,
     'G generated nc-native.js TBL.sys carries all eight nc127 cells');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
