/* test_nc_readdir: offline checks for nc126 native directory enumeration
   (forged _dirdesc + pivot _readdir + Darwin dirent64 parser).

   Pure JS / no device:
     1. synthetic Darwin dirent64 buffers: reclen-0 terminator, truncated
        final record, . / .. skip/default and dot opt-in, odd namlen,
        DT_UNKNOWN + all d_type mappings, 255-byte name, malformed records
        fail closed (reclen < 24 / misaligned / namlen > reclen-21);
     2. slot-cell derivation: offsets.json A19 Pro|24A437 carries the
        DERIVED _readdir cell slot 0x271422100 -> target 0x187f04880 (and
        the 24A446 anchor 0x2714260f0 -> 0x187f05880: -0x3FF0 / -0x1000);
     3. gate/mask: the live gate is (q & 0x7fffffffff) === target + S; the
        generated glue carries the cell, sys.gate() books it, and a tampered
        slot fails closed (status().bad + {e:'slot:_readdir'} on readdirFd
        and opendir, never a call);
     4. forged-DIR mock sanity: kernel.dirErrors stays 0 across a listing
        (mutex word 0x32aaaba7, [lockdata]==0, valid dir fd).

   Run: node tests/test_nc_readdir.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const W = require('./nc124_world.js');

const ROOT = path.join(__dirname, '..');
const NC = process.argv[2] || path.join(ROOT, 'nc-native.js');
const src = fs.readFileSync(NC, 'utf8');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

/* ---- synthetic Darwin dirent64 record builder --------------------------- */
function putQ(b, o, q) {
  for (let i = 0; i < 8; i++) b[o + i] = Number((q >> BigInt(8 * i)) & 0xffn);
}
function rec(name, ino, seek, type, opts) {
  opts = opts || {};
  const namlen = opts.namlen != null ? opts.namlen : name.length;
  const reclen = opts.reclen != null ? opts.reclen
    : ((21 + namlen + 1 + 7) & ~7);
  const b = new Array(reclen).fill(0);
  if (reclen >= 24) {
    putQ(b, 0, BigInt(ino));
    putQ(b, 8, BigInt(seek));
    b[16] = reclen & 0xff; b[17] = (reclen >> 8) & 0xff;
    b[18] = namlen & 0xff; b[19] = (namlen >> 8) & 0xff;
    b[20] = type & 0xff;
    for (let i = 0; i < namlen && 21 + i < reclen; i++)
      b[21 + i] = name.charCodeAt(i) & 0xff;
  }
  return b;
}
function concat(parts) {
  const out = [];
  for (const p of parts) for (const b of p) out.push(b);
  return out;
}

/* ---- 1. parser (via the mounted sys.parseDirents) ----------------------- */
const world = W.makeWorld();
W.runGlue(world, src);
const sys = world.w.window.sys;

{
  const b = concat([
    rec('.', 0x10, 24, 4),
    rec('..', 0x11, 48, 4),
    rec('abcde', 0x123456789abcdefn, 80, 8),
    rec('oddname', 0x20, 112, 0),
    [0, 0, 0, 0, 0, 0, 0, 0],              /* reclen 0 terminator */
    rec('after-zero', 0x30, 200, 8),
  ]);
  const r = sys.parseDirents(b);
  const names = r.entries.map((e) => e.name);
  ok(r && !r.e && r.count === 2 && r.raw === 4 &&
     names[0] === 'abcde' && names[1] === 'oddname',
     'P synthetic buffer: . / .. skipped by default, reclen-0 terminator stops (' +
     JSON.stringify(names) + ')');
  const e0 = r.entries[0], e1 = r.entries[1];
  ok(e0.type === 'file' && e0.typeNum === 8 &&
     e0.ino === '0x123456789abcdef' && e0.seekoff === 80 &&
     e0.namlen === 5 && e0.reclen === 32,
     'P d_ino (64-bit > 2^53) / d_seekoff / d_reclen / d_namlen decode: ' +
     JSON.stringify(e0));
  ok(e1.type === 'unknown' && e1.typeNum === 0 && e1.namlen === 7,
     'P DT_UNKNOWN (0) maps to unknown; odd namlen accepted');

  const rdot = sys.parseDirents(b, undefined, { dot: true });
  ok(rdot.raw === 4 && rdot.count === 4 &&
     rdot.entries[0].name === '.' && rdot.entries[1].name === '..',
     'P {dot:true} keeps . and .. (count=' + rdot.count + ')');

  /* a record whose declared size extends past the supplied length */
  const full = rec('truncated', 0x55, 48, 8);
  const tr = sys.parseDirents(full.slice(0, full.length - 3), full.length - 3);
  ok(tr.count === 0 && tr.raw === 0 && tr.used === 0,
     'P a truncated final record is not parsed (stop, no throw)');
  const tr2 = sys.parseDirents(concat([rec('ok', 1, 24, 8),
                                       full.slice(0, 20)]));
  ok(tr2.count === 1 && tr2.entries[0].name === 'ok',
     'P a good record before a truncated tail still parses');

  /* malformed records fail closed */
  const bad1 = new Array(24).fill(0);       /* reclen 0 */
  bad1[16] = 24; bad1[18] = 0;              /* reclen 24, namlen 0 -> valid? */
  const badRec = rec('x'.repeat(10), 1, 32, 8);
  badRec[16] = 20; badRec[17] = 0;          /* reclen < 24 */
  ok(sys.parseDirents(badRec).count === 0, 'P reclen < 24 stops the walk');
  const mis = rec('mis', 1, 32, 8); mis[16] = 33;  /* not 8-aligned */
  ok(sys.parseDirents(mis).count === 0, 'P misaligned reclen (& 7) stops');
  const nam = rec('abc', 1, 32, 8, { namlen: 100, reclen: 32 });
  ok(sys.parseDirents(nam).count === 0,
     'P namlen > reclen-21 stops (no out-of-record read)');

  /* all d_type mappings + 255-byte name */
  const types = [[4, 'dir'], [8, 'file'], [10, 'link'], [2, 'chr'],
                 [6, 'blk'], [12, 'sock'], [1, 'fifo'], [0, 'unknown'],
                 [99, 'unknown']];
  let off = 0, parts = [], want = [];
  for (const [t, nm] of types) {
    parts.push(rec('t' + t, 0x100 + off, 24, t));
    want.push(nm); off += 24;
  }
  const rt = sys.parseDirents(concat(parts));
  ok(rt.count === types.length &&
     rt.entries.every((e, i) => e.type === want[i]),
     'P every d_type maps: ' + rt.entries.map((e) => e.type).join(','));
  const longName = 'z'.repeat(255);
  const rl = sys.parseDirents(rec(longName, 0x77, 280, 8));
  ok(rl.count === 1 && rl.entries[0].name.length === 255 &&
     rl.entries[0].namlen === 255 && rl.entries[0].reclen === 280,
     'P a 255-byte name parses with reclen 280');

  /* size limit is respected */
  const two = concat([rec('one', 1, 32, 8), rec('two', 2, 64, 8)]);
  const lim = sys.parseDirents(two, 32);
  ok(lim.count === 1 && lim.entries[0].name === 'one',
     'P explicit size limit bounds the walk');
}

/* ---- 2. slot-cell derivation (offsets.json + generated glue) ------------ */
{
  const oj = JSON.parse(fs.readFileSync(path.join(ROOT, 'native-call', 'offsets.json'), 'utf8'));
  const air = oj.tables['A19 Pro|24A437'];
  const o446 = oj.tables['A19 Pro|24A446'];
  ok(air.slots._readdir === '0x271422100' &&
     air.targets._readdir === '0x187f04880' &&
     /^DERIVED/.test(air.provenance._readdir),
     'D offsets.json A19 Pro|24A437 _readdir = DERIVED slot 0x271422100 -> ' +
     '0x187f04880');
  ok(o446.slots._readdir === '0x2714260f0' &&
     o446.targets._readdir === '0x187f05880',
     'D 24A446 anchor 0x2714260f0 -> 0x187f05880');
  const dSlot = BigInt(air.slots._readdir) - BigInt(o446.slots._readdir);
  const dTgt = BigInt(air.targets._readdir) - BigInt(o446.targets._readdir);
  ok(dSlot === -0x3ff0n && dTgt === -0x1000n,
     'D derivation rule: slot -0x3FF0 (containermanager __AUTH slab), ' +
     'target -0x1000 (libsystem_c __TEXT): ' + dSlot.toString(16) + '/' +
     dTgt.toString(16));
  ok(src.indexOf('"_readdir": {slot: 0x271422100n, target: 0x187f04880n}') >= 0,
     'D generated nc-native.js TBL.sys carries the _readdir cell');
  const M = 0x7fffffffffn;
  const q = 0x8000000187f04880n;             /* signed pointer + PAC bits */
  ok((q & M) === 0x187f04880n,
     'D mask test: (0x8000000187f04880 & 0x7fffffffff) === 0x187f04880');
  ok(((q & M) !== (0x187f05880n)) && ((q & M) === (0x187f04880n)) &&
     ((q & M) !== (0x237efd834n)),
     'D the Air libsystem_c target differs from 24A446 by -0x1000 and from ' +
     'a kernel cell (a wrong cell fails)');
}

/* ---- 3. live gate shape + fail-closed on a tampered slot ---------------- */
{
  const g = sys.gate('_readdir');
  ok(g && g.ok === true && g.inSys === true &&
     g.slot === '0x271422100' && g.target === '0x187f04880' &&
     g.masked === '0x187f04880' && g.want === '0x187f04880' &&
     g.qword === '0x8000000187f04880',
     'G sys.gate(_readdir) on the mocked slot books qword/masked/want: ' +
     JSON.stringify(g));

  /* tamper the live slot qword -> mountSys records it BAD, no call happens */
  const w2 = W.makeWorld();
  w2.RAM.set(0x271422100n, 0x800000000187f0000n);  /* wrong target */
  let mounted = null;
  w2.w.window.__nc = null;
  const ctx = vm.createContext(w2.w);
  vm.runInContext(src, ctx, { filename: 'glue' });
  w2.w.window.__nc.mount();
  w2.mkBridge(w2.w.window.NCX);
  mounted = w2.w.window.__nc.mountSys();
  const sys2 = w2.w.window.sys;
  ok(mounted === true && sys2 && !sys2.e, 'G mountSys still mounts with a bad slot');
  const st = sys2.status();
  ok(st.bad.indexOf('_readdir') >= 0 && !st.slots._readdir,
     'G a tampered _readdir slot is booked BAD/absent from SQ');
  const g2 = sys2.gate('_readdir');
  ok(g2.ok === false && g2.inSys === false,
     'G gate(_readdir) reports ok:false on the tampered slot: ' + JSON.stringify(g2));
  const before = w2.kernel.readdirCalls;
  const d = sys2.readdirFd(3);
  ok(d && d.e === 'slot:_readdir',
     'G readdirFd fails closed {e:slot:_readdir}, never calls the slot');
  const od = sys2.opendir('/etc');
  ok(od && od.e === 'slot:_readdir',
     'G opendir also refuses when the _readdir gate failed');
  ok(w2.kernel.readdirCalls === before,
     'G zero kernel _readdir calls on the failed gate');
}

/* ---- 4. forged-DIR mock structural checks ------------------------------- */
{
  const D = '/ncrd-check';
  world.vfs[D] = { mode: 0o040755, uid: 0, gid: 0, size: 0, ino: 0x990n,
                   children: ['f1', 'f2', 'f3'] };
  world.vfs[D + '/f1'] = { mode: 0o100644, uid: 0, gid: 0, size: 0, ino: 0x991n };
  world.vfs[D + '/f2'] = { mode: 0o040755, uid: 0, gid: 0, size: 0, ino: 0x992n };
  world.vfs[D + '/f3'] = { mode: 0o120777, uid: 0, gid: 0, size: 1, ino: 0x993n };
  const beforeErr = world.kernel.dirErrors;
  const l = sys.listdir(D);
  ok(l && !l.e && l.done === true && l.gap === 0 && l.count === 3,
     'S mock kernel accepted the forged _dirdesc (3 entries): ' +
     JSON.stringify(l.entries.map((e) => e.name)));
  ok(world.kernel.dirErrors === beforeErr,
     'S no forged-DIR structural error (mutex 0x32aaaba7, [lockdata]==0, ' +
     'dd_buf/dd_bsize valid)');
  const b = sys.readdirFd(-1);
  ok(b && !b.e && b.size === 0 && b.basep === null && b.done === true,
     'S dry P1 shape on the mock: fd=-1 -> size 0, basep null, done');
}

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
