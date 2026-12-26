/* test_nc129_fdctrl: offline checks for the nc129 (OE-14) fd-control wrap
   (_fcntl, _fsync, _fsctl) in window.sys.

   Pure JS / no device, against the generated nc-native.js and the mock
   world (tests/nc124_world.js):
     A. API surface + help coverage;
     B. fcntl: OWNED-only, command cap (F_SETFD 2 / F_RDAHEAD 45 /
        F_NOCACHE 48), arg pinned to 1, call shape x0=fd x1=cmd;
     C. fsync: OWNED-only, call shape x0=fd, mock kernel sees the fd;
     D. fsctl: tmp guard, request cap (45/48/51), staged path x0, x1=req;
     E. tampered _fcntl/_fsync/_fsctl slots fail closed and never call;
     F. offsets.json add-only _fsctl row (Air table) + generated TBL.sys.

   Run: node tests/test_nc129_fdctrl.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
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

const world = W.makeWorld();
W.runGlue(world, src, ok);
const sys = world.w.window.sys;

/* ---- A. API surface ---------------------------------------------------- */
{
  ok(typeof sys.fcntl === 'function' && typeof sys.fsync === 'function' &&
     typeof sys.fsctl === 'function',
     'A sys.fcntl/fsync/fsctl are mounted on window.sys');
  const hp = sys.help();
  ok(hp && typeof hp.fcntl === 'string' && typeof hp.fsync === 'string' &&
     typeof hp.fsctl === 'string',
     'A help() documents fcntl, fsync and fsctl');
  ok(hp.fcntl.indexOf('F_SETFD') >= 0 && hp.fcntl.indexOf('F_NOCACHE') >= 0 &&
     hp.fcntl.indexOf('F_RDAHEAD') >= 0,
     'A fcntl help names the expressible command set');
  ok(hp.fsctl.indexOf('F_FULLFSYNC') >= 0 && hp.fsctl.indexOf('path') >= 0,
     'A fsctl help is honest about the path-based shape and F_FULLFSYNC');
  const g = sys.gate('_fcntl'), g2 = sys.gate('_fsync'), g3 = sys.gate('_fsctl');
  ok(g && g.ok === true && g.inSys === true && g.slot === '0x1e84fc350' &&
     g.target === '0x237efcbd0',
     'A gate(_fcntl) passes: ' + JSON.stringify(g));
  ok(g2 && g2.ok === true && g2.inSys === true && g2.slot === '0x271422038' &&
     g2.target === '0x237eff264',
     'A gate(_fsync) passes: ' + JSON.stringify(g2));
  ok(g3 && g3.ok === true && g3.inSys === true && g3.slot === '0x271422000' &&
     g3.target === '0x237f00358',
     'A gate(_fsctl) passes: ' + JSON.stringify(g3));
}

/* ---- B. fcntl: owned fd / command cap / arg pin / call shape ----------- */
{
  const op = sys.open('/etc/hosts', 0x1000000);
  ok(op && !op.e && op.fd != null, 'B open(/etc/hosts) gives an OWNED fd');
  const fd = op.fd, n0 = world.kernel.fcntlCalls.length;
  const r = sys.fcntl(fd, 2);
  const call = world.kernel.fcntlCalls[world.kernel.fcntlCalls.length - 1];
  ok(r && !r.e && r.kind === 'fcntl' && r.attempted === true &&
     r.cmd === 2 && r.cmdName === 'F_SETFD' && r.arg === 1 &&
     r.fd === fd && typeof r.n === 'number',
     'B fcntl(fd, F_SETFD) books the call (arg pinned to 1): ' +
     JSON.stringify(r));
  ok(world.kernel.fcntlCalls.length === n0 + 1 && call && call.fd === fd &&
     call.cmd === 2 && call.arg === 1,
     'B call shape is x0=fd, x1=cmd, x2=1: ' + JSON.stringify(call));
  const e = world.opened.find((o) => o.fd === BigInt(fd));
  ok(e && e.cloexec === 1, 'B F_SETFD reached the mock kernel (close-on-exec set)');

  const r45 = sys.fcntl(fd, 45), r48 = sys.fcntl(fd, 48);
  ok(r45 && !r45.e && r45.cmdName === 'F_RDAHEAD' &&
     r48 && !r48.e && r48.cmdName === 'F_NOCACHE',
     'B F_RDAHEAD and F_NOCACHE are allowed (x2 ignored / readahead size 1)');

  const n1 = world.kernel.fcntlCalls.length;
  const bad = sys.fcntl(fd, 1);
  ok(bad && bad.e === 'cmd' && Array.isArray(bad.supported) &&
     bad.supported.join(',') === '2,45,48' &&
     world.kernel.fcntlCalls.length === n1,
     'B F_GETFD (cmd 1) is refused before any call (no return channel)');
  const bad0 = sys.fcntl(fd, 0);
  ok(bad0 && bad0.e === 'cmd' && world.kernel.fcntlCalls.length === n1,
     'B F_DUPFD (cmd 0) is refused (a zero x1 store is dropped)');
  const badArg = sys.fcntl(fd, 2, 0);
  ok(badArg && badArg.e === 'arg' && world.kernel.fcntlCalls.length === n1,
     'B F_SETFD arg 0 is refused: x2 is the rung pin 1');
  const unowned = sys.fcntl(0, 2);
  ok(unowned && unowned.e === 'fd' && world.kernel.fcntlCalls.length === n1,
     'B fcntl refuses unowned descriptors (never touches renderer fds)');
  const badFd = sys.fcntl(-1, 2);
  ok(badFd && badFd.e === 'fd', 'B fcntl(-1) is refused');
  sys.close(fd);
}

/* ---- C. fsync: owned fd / call shape ----------------------------------- */
{
  const p = TMP + '/nc129a';
  const op = sys.open(p, 0x1000000 | 0x200, { create: true });
  ok(op && !op.e && op.fd != null, 'C open(O_CREAT) in the tmp gives an fd');
  const fd = op.fd, n0 = world.kernel.fsyncCalls.length;
  const r = sys.fsync(fd);
  const call = world.kernel.fsyncCalls[world.kernel.fsyncCalls.length - 1];
  ok(r && !r.e && r.kind === 'fsync' && r.attempted === true && r.fd === fd &&
     typeof r.n === 'number', 'C fsync(fd) books the call: ' + JSON.stringify(r));
  ok(world.kernel.fsyncCalls.length === n0 + 1 && call && call.fd === fd &&
     call.open === true, 'C call shape is x0=fd (x1 dummy): ' + JSON.stringify(call));
  const u = sys.fsync(0);
  ok(u && u.e === 'fd' && world.kernel.fsyncCalls.length === n0 + 1,
     'C fsync refuses unowned descriptors');
  sys.close(fd);
}

/* ---- D. fsctl: tmp guard / request cap / staged path ------------------- */
{
  const p = TMP + '/nc129a';
  const op = sys.open(p, 0x1000000 | 0x200, { create: true, keep: 1 });
  if (op && op.fd != null) sys.close(op.fd);
  const n0 = world.kernel.fsctlCalls.length;
  const g = sys.fsctl('/etc/hosts', 51);
  ok(g && g.e === 'guard' && world.kernel.fsctlCalls.length === n0,
     'D fsctl outside the PluginKit tmp is refused (never called)');
  const rq = sys.fsctl(p, 50);
  ok(rq && rq.e === 'req' && Array.isArray(rq.supported) &&
     rq.supported.join(',') === '45,48,51' &&
     world.kernel.fsctlCalls.length === n0,
     'D F_GETPATH (50) is refused: x2 is the rung pin, not a buffer');
  const r = sys.fsctl(p, 51);
  const call = world.kernel.fsctlCalls[world.kernel.fsctlCalls.length - 1];
  ok(r && !r.e && r.kind === 'fsctl' && r.attempted === true &&
     r.req === 51 && r.reqName === 'F_FULLFSYNC' && r.path === p,
     'D fsctl(tmp path, F_FULLFSYNC) books the call: ' + JSON.stringify(r));
  ok(call && call.path === p && call.req === 51,
     'D call shape is x0=staged path, x1=request: ' + JSON.stringify(call));
  const r48 = sys.fsctl(p, 48), r45 = sys.fsctl(p, 45);
  ok(r48 && !r48.e && r48.reqName === 'F_NOCACHE' &&
     r45 && !r45.e && r45.reqName === 'F_RDAHEAD',
     'D F_NOCACHE and F_RDAHEAD are allowed requests');
  ok(sys.fsctl(null, 51).e === 'path', 'D fsctl(null) is refused');
}

/* ---- E. tampered slots fail closed (never call) ------------------------ */
{
  const w2 = W.makeWorld();
  w2.RAM.set(0x1e84fc350n, 0x8000000000000000n);   /* _fcntl wrong target */
  w2.RAM.set(0x271422038n, 0x8000000000000000n);   /* _fsync wrong target */
  w2.RAM.set(0x271422000n, 0x8000000000000000n);   /* _fsctl wrong target */
  W.runGlue(w2, src);
  const s2 = w2.w.window.sys, st = s2.status();
  ok(['_fcntl', '_fsync', '_fsctl'].every((k) => st.bad.indexOf(k) >= 0),
     'E tampered _fcntl/_fsync/_fsctl are booked BAD: ' + st.bad.join(','));
  const op = s2.open('/etc/hosts', 0x1000000);
  const fd = op && op.fd;
  const c0 = w2.kernel.fcntlCalls.length + w2.kernel.fsyncCalls.length +
             w2.kernel.fsctlCalls.length;
  const a = s2.fcntl(fd, 2), b = s2.fsync(fd), c = s2.fsctl(TMP + '/x', 51);
  ok(a.e === 'slot:_fcntl' && b.e === 'slot:_fsync' && c.e === 'slot:_fsctl',
     'E the methods refuse with slot errors: ' +
     JSON.stringify([a.e, b.e, c.e]));
  ok(w2.kernel.fcntlCalls.length + w2.kernel.fsyncCalls.length +
     w2.kernel.fsctlCalls.length === c0,
     'E no tampered slot was ever called');
  if (fd != null) s2.close(fd);
}

/* ---- F. offsets.json add-only row + generated TBL.sys ------------------ */
{
  const oj = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'native-call', 'offsets.json'), 'utf8'));
  const air = oj.tables['A19 Pro|24A437'];
  ok(air.slots._fcntl === '0x1e84fc350' && air.targets._fcntl === '0x237efcbd0' &&
     air.slots._fsync === '0x271422038' && air.targets._fsync === '0x237eff264',
     'F offsets.json Air table already carries _fcntl/_fsync');
  ok(air.slots._fsctl === '0x271422000' &&
     air.targets._fsctl === '0x237f00358' &&
     air.qwords._fsctl === '0x80100000b7f00358' &&
     /^DERIVED/.test(air.provenance._fsctl) && air.labels._fsctl === 'DERIVED',
     'F offsets.json Air _fsctl = DERIVED 0x271422000 -> 0x237f00358');
  ok(BigInt(air.slots._fsctl) - 0x271425ff0n === -0x3ff0n &&
     BigInt(air.targets._fsctl) - 0x237f01358n === -0x1000n,
     'F _fsctl derivation rule: 24A446 census 0x271425ff0/0x237f01358 ' +
     '-0x3FF0 / -0x1000');
  ok(src.indexOf('"_fcntl": {slot: 0x1e84fc350n, target: 0x237efcbd0n}') >= 0 &&
     src.indexOf('"_fsync": {slot: 0x271422038n, target: 0x237eff264n}') >= 0 &&
     src.indexOf('"_fsctl": {slot: 0x271422000n, target: 0x237f00358n}') >= 0,
     'F generated nc-native.js TBL.sys carries all three nc129 cells');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
