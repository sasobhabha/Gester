/* test_nc128_umask_symlink: offline checks for nc128 native-call extensions
   (OE-16 _umask + mkdir mode, OE-17 _symlink).

   Pure JS / no device, against the generated nc-native.js, offsets.json and
   the mock world (tests/nc124_world.js):
     A. offsets.json rows (Lemon _mkpath_np add-only + the Lemon/Air _umask
        and _symlink rows) and the generated TBL.sys cells;
     B. sys.umask set-only semantics + umask(0) zero-store refusal + the
        mkdir/mkpath mode matrix in the mock kernel (which HONORS the mask);
     C. sys.symlink guard/exists/arg checks, argument order (x0 = target,
        x1 = link), lstat64/stat64/readlink verification, denial path;
     D. oe16Live probe stages + fd hygiene + final mask;
     E. tampered _umask/_symlink cells fail closed (never call the slot).

   Run: node tests/test_nc128_umask_symlink.js [path/to/nc-native.js]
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

/* ---- A. static rows + generated cells ---------------------------------- */
{
  const j = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'native-call', 'offsets.json'), 'utf8'));
  const lemon = j.tables['vPhone Lemon|24A446'];
  const air = j.tables['A19 Pro|24A437'];
  ok(lemon.slots._mkpath_np === '0x27143cb10' &&
     lemon.targets._mkpath_np === '0x187f1d9f0' &&
     lemon.qwords._mkpath_np === '0x8010000007f1d9f0' &&
     (BigInt(lemon.slots._mkpath_np) - 92784n) === 0x2714260a0n,
     'A Lemon _mkpath_np row = census 0x2714260a0 + 92784 -> 0x187f1d9f0 (libsystem_c text, delta 0)');
  ok(lemon.labels._mkpath_np === 'DERIVED' &&
     lemon.provenance._mkpath_np.indexOf('census slot 0x2714260a0') >= 0,
     'A Lemon _mkpath_np row provenance/label recorded (DERIVED, add-only)');
  ok(lemon.slots._umask === '0x27143cbe0' && lemon.targets._umask === '0x237f02764' &&
     lemon.slots._symlink === '0x27143cbd8' && lemon.targets._symlink === '0x237f069c4',
     'A Lemon _umask/_symlink rows present (census + 92784 slots, census targets)');
  ok(air.slots._umask === '0x271422180' && air.targets._umask === '0x237f01764' &&
     air.slots._symlink === '0x271422178' && air.targets._symlink === '0x237f059c4',
     'A Air _umask 0x271422180->0x237f01764, _symlink 0x271422178->0x237f059c4');
  ok(src.indexOf('"_umask": {slot: 0x271422180n, target: 0x237f01764n}') >= 0 &&
     src.indexOf('"_symlink": {slot: 0x271422178n, target: 0x237f059c4n}') >= 0,
     'A generated TBL.sys carries _umask and _symlink');
  ok(src.indexOf('oe16Live') >= 0 && src.indexOf('oe16=1') >= 0 &&
     src.indexOf('umask: safe(') >= 0 && src.indexOf('symlink: safe(') >= 0,
     'A generated glue exposes oe16Live + ?oe16=1 + the two sys methods');
}

/* ---- B/C/D. mock world API ---------------------------------------------- */
const world = W.makeWorld();
W.runGlue(world, src, ok);
const sys = world.w.window.sys;
const kernel = world.kernel;

{
  const st = sys.status();
  ok(st.slots.indexOf('_umask') >= 0 && st.slots.indexOf('_symlink') >= 0 &&
     st.slots.indexOf('_mkpath_np') >= 0 && st.bad.length === 0,
     'B mount gates _umask/_symlink/_mkpath_np live (bad empty)');
  const gu = sys.gate('_umask'), gs = sys.gate('_symlink');
  ok(gu.ok === true && gu.want === '0x237f01764' &&
     gs.ok === true && gs.want === '0x237f059c4',
     'B sys.gate reports both cells ok (masked qword == target + S)');

  /* umask is set-only; mask 0 is a dropped zero store -> refused */
  const c0 = kernel.umaskCalls.length;
  const u0 = sys.umask(0);
  ok(u0 && u0.e === 'x0zero' && kernel.umaskCalls.length === c0,
     'B umask(0) refused {e:x0zero} and never calls the slot');
  const un = sys.umask();
  ok(un && un.e === 'mask', 'B umask() with no mask returns {e:mask} (unreadable)');
  const ub = sys.umask('bogus');
  ok(ub && ub.e === 'mask' && kernel.umaskCalls.length === c0,
     'B umask("bogus") refused {e:mask}, no call');

  /* baseline (mock default mask 0o022) */
  const mb = sys.mkdir(TMP + '/oe16tb', 0o777);
  ok(mb && !mb.e && mb.after && mb.after.mode === '0o40755',
     'B baseline mkdir(0o777) under mask 0o022 -> 0o40755 (' +
     (mb && mb.after && mb.after.mode) + ')');

  const u7 = sys.umask(0o077);
  ok(u7 && !u7.e && u7.kind === 'umask' && u7.mask === '0o77' &&
     kernel.umask === 0o077 && kernel.umaskCalls[kernel.umaskCalls.length - 1] === 0o077,
     'B umask(0o077) lands x0=0o77 on _umask (mock mask now 0o077)');
  const m7 = sys.mkdir(TMP + '/oe16tc', 0o777);
  ok(m7 && !m7.e && m7.after && m7.after.mode === '0o40700',
     'B mkdir(0o777) after umask(0o077) -> 0o40700 (' +
     (m7 && m7.after && m7.after.mode) + ')');
  const mp = sys.mkpath(TMP + '/oe16tm/a/b', 0o755);
  ok(mp && !mp.e && mp.levels.length === 3 &&
     mp.levels[0].mode === '0o40700' && mp.levels[2].mode === '0o40700',
     'B mkpath(0o755) under mask 0o077 -> per-level 0o40700 (mask honored)');
  const u22 = sys.umask(0o022);
  ok(u22 && !u22.e && kernel.umask === 0o022, 'B umask(0o022) restores the mock mask');

  /* symlink: guard, exists, arg checks, success + verification */
  const s0 = kernel.symlinkCalls.length;
  const g1 = sys.symlink('/etc/hosts', '/private/tmp/oe16l');
  ok(g1 && g1.e === 'guard' && kernel.symlinkCalls.length === s0,
     'C symlink link path outside the tmp -> {e:guard}, no call');
  const g2 = sys.symlink('', TMP + '/oe16l');
  ok(g2 && g2.e === 'target', 'C empty target -> {e:target}');
  const g3 = sys.symlink('a\0b', TMP + '/oe16l');
  ok(g3 && g3.e === 'target', 'C NUL target -> {e:target}');
  const g4 = sys.symlink(null, TMP + '/oe16l');
  ok(g4 && g4.e === 'arg', 'C null args -> {e:arg}');
  const sl = sys.symlink('/etc/hosts', TMP + '/oe16l');
  ok(sl && !sl.e && sl.created === true &&
     sl.link && sl.link.mode === '0o120777' &&
     sl.follow && sl.follow.mode === '0o100644' &&
     sl.readlink && sl.readlink.linked === true && sl.readlink.ch === '/',
     'C symlink("/etc/hosts", tmp/oe16l) created: lstat S_IFLNK, stat follows to 0o100644, readlink byte "/"');
  const call = kernel.symlinkCalls[kernel.symlinkCalls.length - 1];
  ok(kernel.symlinkCalls.length === s0 + 1 && call.target === '/etc/hosts' &&
     call.path === TMP + '/oe16l',
     'C argument order: x0 = target string, x1 = link path string (staged)');
  const ex = sys.symlink('/etc/hosts', TMP + '/oe16l');
  ok(ex && ex.e === 'exists' && kernel.symlinkCalls.length === s0 + 1,
     'C existing link name -> {e:exists}, refused before any call');
  kernel.symlinkDeny = true;
  const dn = sys.symlink('/etc/hosts', TMP + '/oe16ld');
  kernel.symlinkDeny = false;
  ok(dn && !dn.e && dn.created === false && dn.link === null &&
     dn.follow === null && /denied|failed/.test(dn.note || ''),
     'C sandbox denial -> created:false (no node; errno unobservable), never throws');
  ok(kernel.symlinkCalls.length === s0 + 2,
     'C the denial attempt DID call the slot once (one call, no retry)');
}

/* ---- D. oe16Live probe -------------------------------------------------- */
{
  const logs = [];
  const out = world.w.window.__nc.oe16Live(function (t, v) { logs.push([t, v]); },
                                           { tmp: TMP });
  const tags = logs.map((x) => x[0]);
  ok(out && !out.e && out.tmp === TMP, 'D probe discovers the tmp');
  ok(out.p0._umask.ok === true && out.p0._symlink.ok === true &&
     out.p0._mkpath_np.ok === true && out.p0._mkdir.ok === true,
     'D P0 gate block ok for _umask/_symlink/_mkpath_np/_mkdir');
  ok(out.base.dir && out.base.dir.after === '0o755' &&
     out.base.mkpath && out.base.mkpath.ok === true,
     'D base stage: mkdir 0o755 / mkpath ok under default mask');
  ok(out.base.file && out.base.file.mode === '0o0',
     'D base stage: O_CREAT fstat mode is the mock 0o100000 -> "0o0"');
  ok(out.u077.set && out.u077.set.mask === '0o77' &&
     out.u077.dir.after === '0o700' &&
     out.u077.mkpath.levels[0].mode === '0o40700',
     'D umask 0o077 stage: dir 0o700, mkpath child 0o700');
  ok(out.umaskZero && out.umaskZero.e === 'x0zero' &&
     out.umaskRestore && out.umaskRestore.mask === '0o22',
     'D umask(0) refusal recorded, mask left at 0o022');
  ok(out.symlink && out.symlink.created === true &&
     out.symlink.link.mode === '0o120777' &&
     out.symlinkGuard && out.symlinkGuard.e === 'guard',
     'D symlink stage: created + guard refusal recorded');
  for (const t of ['p0', 'tmp', 'mkdir_base', 'creat_base', 'mkpath_base',
                   'umask_077', 'mkdir_077', 'creat_077', 'mkpath_077',
                   'umask_0', 'umask_022', 'symlink', 'symlink_guard', 'done']) {
    ok(tags.indexOf(t) >= 0, 'D beacon stage ' + t + ' emitted');
  }
  ok(world.opened.length === 0, 'D no leaked fds after the probe (' +
     world.opened.length + ')');
  ok(kernel.umask === 0o022, 'D probe leaves the process mask at 0o022');
}

/* ---- E. tampered cells fail closed ------------------------------------- */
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
    ok(mounted === true && s && !s.e, 'E tampered world still mounts (BAD entries)');
    checks(s, w);
  }
  tampered((w) => {
    w.RAM.set(0x271422180n, 0x8000000000000000n | 0x1234n);  /* _umask */
    w.RAM.set(0x271422178n, 0x8000000000000000n | 0x2345n);  /* _symlink */
  }, (s, w) => {
    const st = s.status();
    ok(st.bad.indexOf('_umask') >= 0 && st.bad.indexOf('_symlink') >= 0,
       'E tampered _umask/_symlink booked BAD');
    const u = s.umask(0o077), l = s.symlink('/etc/hosts', TMP + '/oe16tx');
    ok(u && u.e === 'slot:_umask' && l && l.e === 'slot:_symlink' &&
       w.kernel.umaskCalls.length === 0 && w.kernel.symlinkCalls.length === 0,
       'E fail closed {e:slot:_umask}/{e:slot:_symlink}: the kernel is never called');
    const logs = [];
    const out = w.w.window.__nc.oe16Live(function (t, v) { logs.push(t); },
                                         { tmp: TMP });
    ok(out.p0._umask.ok === false && out.p0._symlink.ok === false &&
       out.umaskZero && out.umaskZero.e === 'slot:_umask' &&
       out.symlink && out.symlink.e === 'slot:_symlink' &&
       w.kernel.umaskCalls.length === 0 && w.kernel.symlinkCalls.length === 0,
       'E oe16Live gates first and calls neither tampered slot');
  });
}

console.log('\ntest_nc128_umask_symlink: ' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
