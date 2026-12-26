/* nc124_world: the shared mock world for the nc124 API tests and the
   nc125 stress battery -- the RAM butterfly, the fake kernel + VFS, the
   shadow Segmenter (site N/A emulation) and the glue runner.  EXPORTS:
   makeWorld(), runGlue(world, glueSrc, ok), TMP, HOSTS, SENT.  The mock is
   Guava-like (no sandbox: the container tmp writes succeed, /private/tmp
   is OUTSIDE the guard). */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SENT = 0x5a5a5a5a5a5a5a5an;
const HOSTS = ("127.0.0.1 localhost\n").repeat(9) + "127.0.0.1 localhost";
const URANDOM = Array.from({ length: 64 }, (_, i) => (0x41 + (i * 37) % 256) & 0xff);
const TMP = '/private/var/mobile/Containers/Data/PluginKitPlugin/8C0E8E7C-02D7-4D5F-B611-9D3BB4A9091B/tmp';

function makeWorld() {
  const RAM = new Map();
  /* the real read64Any refuses an unaligned address (returns null).  The
     default stays permissive for the older qword-keyed fixtures; a test that
     pins the unaligned instruction-prefix gate turns it on. */
  let strictAlign = false;
  const F8 = new Float64Array(1), U8 = new BigUint64Array(F8.buffer);
  const NodeUint8Array = Uint8Array;
  const SCRATCH_BASE = 0x122000000n;   /* MAPS8 backing store in the mock RAM */
  let scratchProxy = null;
  const f64 = (q) => { U8[0] = BigInt(q); return F8[0]; };
  const bitsOf = (x) => { F8[0] = x; return U8[0]; };
  const pf = 0x1fc3dd820n, Tb = 0x1700100n;
  const beacons = [];
  const opened = [];                     /* the kernel fd table */
  let nextFd = 5n;
  const vfs = {
    '/etc/hosts': { mode: 0o100644, uid: 0, gid: 0, size: HOSTS.length,
                    ino: 0x10000001dn, data: HOSTS },
    '/dev/urandom': { mode: 0o020606, uid: 0, gid: 0, size: 0,
                      ino: 0x78n, rdev: 0xd000001n, data: URANDOM,
                      chardev: true },
    '/etc/n122-nope': null,
    '/etc': { mode: 0o040755, uid: 0, gid: 0, size: 187, ino: 0x2n },
    '/private/tmp': { mode: 0o041777, uid: 0, gid: 0, size: 0, ino: 0x40n },
    /* the SR6 fixture: a REAL symlink INSIDE the container tmp (the guard's
       allowed prefix -- the rename/mkstemp tests drive it there) */
    [TMP + '/nclnk']: { symlink: '/etc/hosts', mode: 0o120777,
                        uid: 0, gid: 0, size: 10, ino: 0x41n },
  };
  /* nc127 mount-point directories (statfs fixtures; no existing fixture
     path is changed) */
  for (const mp of ['/', '/private', '/private/var', '/private/preboot',
                    '/System', '/System/Cryptexes', '/System/Cryptexes/OS',
                    '/dev']) {
    if (!(mp in vfs)) vfs[mp] = { mode: 0o040755, uid: 0, gid: 0, size: 0,
                                  ino: 0x300n + BigInt(Object.keys(vfs).length) };
  }
  const kernel = { accessCalls: [], opened: [], closed: [], bursts: [],
                   readdirCalls: 0, dirErrors: 0, dirFdFails: 0,
                   dupCalls: 0, mkpathCalls: [],
                   fcntlCalls: [], fsyncCalls: [], fsctlCalls: [],
                   umask: 0o022, umaskCalls: [],
                   symlinkCalls: [], symlinkDeny: false,
                   notify: { tokens: new Map(), nextToken: 4,
                             states: new Map(), registered: [], posted: [],
                             denyName: null, calls: 0 },
                   mapCalls: [], mapDeny: false, mapDenyAddr: null,
                   mapRestoreCorrupt: false,
                   mappedPages: new Set(),
                   munmapCalls: [], munmapDeny: false,
                   mounts: {
                     '/': { fstypename: 'apfs', mntonname: '/',
                            mntfromname: '/dev/disk0s1s1',
                            bsize: 4096, iosize: 1048576,
                            blocks: 1000n, bfree: 500n, bavail: 400n,
                            files: 100n, ffree: 50n,
                            fsid: [0x1000001, 0x1a], owner: 501, type: 0x1a,
                            flags: 0x1000 | 0x800000, fssubtype: 1,
                            flagsExt: 2, reserved: [1, 2, 3, 4, 5, 6, 7] },
                     '/etc': { fstypename: 'apfs',
                               mntonname: '/System/Cryptexes/OS',
                               mntfromname: '/dev/disk2s1',
                               bsize: 4096, iosize: 1048576,
                               blocks: 2000n, bfree: 900n, bavail: 800n,
                               files: 200n, ffree: 90n,
                               fsid: [0x1000004, 0x1a], owner: 0, type: 0x1a,
                               flags: 0x1 | 0x8 | 0x10 | 0x1000 | 0x8000,
                               fssubtype: 1, flagsExt: 0,
                               reserved: [0, 0, 0, 0, 0, 0, 0] },
                     '/System/Cryptexes/OS': {
                               fstypename: 'apfs',
                               mntonname: '/System/Cryptexes/OS',
                               mntfromname: '/dev/disk2s1',
                               bsize: 4096, iosize: 1048576,
                               blocks: 2000n, bfree: 900n, bavail: 800n,
                               files: 200n, ffree: 90n,
                               fsid: [0x1000004, 0x1a], owner: 0, type: 0x1a,
                               flags: 0x1 | 0x8 | 0x10 | 0x1000 | 0x8000,
                               fssubtype: 1, flagsExt: 0,
                               reserved: [0, 0, 0, 0, 0, 0, 0] },
                     '/private/var': {
                               fstypename: 'apfs', mntonname: '/private/var',
                               mntfromname: '/dev/disk0s1s2',
                               bsize: 4096, iosize: 1048576,
                               blocks: 3000n, bfree: 1500n, bavail: 1400n,
                               files: 300n, ffree: 150n,
                               fsid: [0x1000002, 0x1a], owner: 501, type: 0x1a,
                               flags: 0x8 | 0x10 | 0x1000 | 0x8000,
                               fssubtype: 1, flagsExt: 0,
                               reserved: [0, 0, 0, 0, 0, 0, 0] },
                     '/dev': { fstypename: 'devfs', mntonname: '/dev',
                               mntfromname: 'devfs',
                               bsize: 512, iosize: 512,
                               blocks: 0n, bfree: 0n, bavail: 0n,
                               files: 10n, ffree: 5n,
                               fsid: [0x1000003, 0x13], owner: 0, type: 0x13,
                               flags: 0x1000 | 0x100000, fssubtype: 0,
                               flagsExt: 0,
                               reserved: [0, 0, 0, 0, 0, 0, 0] }
                   } };
  let mkstempCounter = 1;                /* the unique XXXXXX render counter */

  /* the slots: every sys slot holds its signed target (the gate passes) */
  const SYS_SYMS = { pivot: 0x1eb3a9308n, _stat64: 0x1e84fc308n,
    _fstat64: 0x1e84fc320n, _read: 0x1e84fc368n, _write: 0x271422190n,
    _close: 0x271421f60n, _lseek: 0x271422088n, _open: 0x2714220c8n,
    _geteuid: 0x1e84fc4a0n, _geteuid2: 0x271421db0n, _getuid: 0x271421dd8n,
    _getgid: 0x271421dc0n, _getegid: 0x271421db8n, _access: 0x1e84fc2d8n,
    _getcwd: 0x1e84fc2f0n, _unlink: 0x1e84fc428n, _mkdir: 0x1e84fc458n,
    _rmdir: 0x1e84fc470n, _chmod: 0x271421f50n, _mkstemp: 0x2714220b8n,
    _lstat64: 0x1e84fc530n, _readlink: 0x1e84fc518n, _rename: 0x271422140n,
    _fchmod: 0x1e84fc3f8n, _fchown: 0x1e84fc488n };
  /* the REAL slot/target pairs (the generated page's own TBL.sys): the
     gate compares (q & 0x7fffffffff) === target + S */
  const REAL = { pivot: [0x1eb3a9308n, 0x1a353425cn],
    _stat64: [0x1e84fc308n, 0x237efd83cn], _fstat64: [0x1e84fc320n, 0x237ef83d4n],
    _read: [0x1e84fc368n, 0x237efcee0n], _write: [0x271422190n, 0x237efc028n],
    _close: [0x271421f60n, 0x237ef82d8n], _lseek: [0x271422088n, 0x237ef83a4n],
    _open: [0x2714220c8n, 0x237efd758n], _geteuid: [0x1e84fc4a0n, 0x237efdb18n],
    _geteuid2: [0x271421db0n, 0x237efdb18n], _getuid: [0x271421dd8n, 0x237efdee8n],
    _getgid: [0x271421dc0n, 0x237f0431cn], _getegid: [0x271421db8n, 0x237efdd1cn],
    _access: [0x1e84fc2d8n, 0x237efd5c4n], _getcwd: [0x1e84fc2f0n, 0x187f15f94n],
    _unlink: [0x1e84fc428n, 0x237efd490n], _mkdir: [0x1e84fc458n, 0x237efd438n],
    _rmdir: [0x1e84fc470n, 0x237efcb20n], _chmod: [0x271421f50n, 0x237f06180n],
    _mkstemp: [0x2714220b8n, 0x187f15254n],
    /* the SR6 cells (the real 24A437 pairs, offsets.json) */
    _lstat64: [0x1e84fc530n, 0x237efd61cn], _readlink: [0x1e84fc518n, 0x237efca70n],
    _rename: [0x271422140n, 0x237efc47cn], _fchmod: [0x1e84fc3f8n, 0x237effbf4n],
    _fchown: [0x1e84fc488n, 0x237efc5c4n],
    /* nc126: the forged-_dirdesc readdir pivot cell (24A437 DERIVED, plan
       REAL-OPENDIR-READDIR §4.1): slot 0x271422100 -> 0x187f04880 */
    _readdir: [0x271422100n, 0x187f04880n],
    /* the SUBQ-SYSCALLS2 confirmed cells */
    _ftruncate: [0x1e84fc338n, 0x237eff354n], _mkdtemp: [0x2714220a8n, 0x187f2091cn],
    _fcntl: [0x1e84fc350n, 0x237efcbd0n], _pread: [0x1e84fc380n, 0x237ef81d8n],
    _fsync: [0x271422038n, 0x237eff264n],
    _fsctl: [0x271422000n, 0x237f00358n],
    _writev: [0x271422198n, 0x237efe2c0n],
    /* nc127: OE-01/02/03 cells + OE-04 notify slots (targets live-measured
       in the generated table: target:null -> canonical shared-cache check) */
    _dup: [0x271421f88n, 0x237efe238n],
    _statfs: [0x271422170n, 0x237efcb78n],
    _fstatfs: [0x271422028n, 0x237efdc28n],
    _mkpath_np: [0x2714220b0n, 0x187f1c9f0n],
    _notify_post: [0x271421ea0n, 0x2c349a6b8n],
    _notify_register_check: [0x271421ea8n, 0x2c349bfdcn],
    _notify_get_state: [0x271421eb8n, 0x2c349b7d0n],
    _notify_set_state: [0x271421ec0n, 0x2c349aeacn],
    /* nc128: OE-16 _umask + OE-17 _symlink (the real 24A437 pairs) */
    _umask: [0x271422180n, 0x237f01764n],
    _symlink: [0x271422178n, 0x237f059c4n],
    /* OE-NC-MEMOPS: the __jsc_ops/invoke cells (24A437).  These are not
       libc rung slots; they exist so siteN can emulate the invoke
       dispatcher and the memory ops for the memops test. */
    invoke: [0x1ebecba28n, 0x1abde7cd8n],
    memfill: [0x1eadc1868n, 0x19b75cf00n],
    memcopy: [0x1eadc1858n, 0x19b75cefcn],
    noop: [0x1e8fd9160n, 0x183efd978n],
    dispatch: [0x1e8fdd640n, 0x1840a68c0n],
    /* OE-SYSMUNMAP-API: REC-3 chain, Spotlight wrapper and _munmap. */
    DA: [0x1e8fe5fc8n, 0x184191238n],
    memmove: [0x1e9c0cc78n, 0x18c377fa0n],
    memset: [0x1e9c0cc88n, 0x18c377940n],
    wrapper: [0x1ef4cbd38n, 0x1d74ce2ccn],
    _munmap: [0x1e84fc4d0n, 0x237efe344n] };
  const targetOf = {};                   /* signed target qword -> sym */
  for (const [sym, [slot, tgt]] of Object.entries(REAL)) {
    const q = tgt | 0x8000000000000000n;
    RAM.set(slot, q);
    targetOf[q] = sym;
  }
  /* code prefixes checked by the map/munmap gates */
  RAM.set(0x1abde7cd8n, 0xa9bd57f6d503237fn);   /* invoke */
  RAM.set(0x184191238n, 0xb40000c8f9400008n);   /* D-A */
  /* Spotlight wrapper target 0x1d74ce2cc is 4-mod-8: q0 =
     0xa9be4ff4d503237f (rdQ reads the two covering aligned qwords). */
  RAM.set(0x1d74ce2c8n, 0xd503237f00000000n);
  RAM.set(0x1d74ce2d0n, 0x00000000a9be4ff4n);
  /* _munmap target 0x237efe344 is 4-mod-8: q0 = 0xa9be4ff4d503237f */
  RAM.set(0x237efe340n, 0xd503237f00000000n);
  RAM.set(0x237efe348n, 0x00000000a9be4ff4n);
  for (let i = 0; i < 14; i++) RAM.set(pf + 8n * BigInt(i), 0x234000000n + BigInt(i));

  function rdStr(a) {                    /* the NUL-trimmed string at a */
    let s = '';
    for (let off = 0n; off < 0x400n; off += 8n) {
      const q = RAM.get(a + off);
      if (q == null) break;
      for (let j = 0n; j < 8n; j++) {
        const b = Number((q >> (8n * j)) & 0xffn);
        if (b === 0) return s;
        s += String.fromCharCode(b);
      }
    }
    return s;
  }
  function writeStat(a, ent, sizeOverride) {
    if (!ent) return false;
    const dev = 0x1000001n, mode = BigInt(ent.mode), nlink = 1n;
    RAM.set(a + 0x00n, dev | (mode << 32n) | (nlink << 48n));
    RAM.set(a + 0x08n, ent.ino);
    RAM.set(a + 0x10n, BigInt(ent.uid) | (BigInt(ent.gid) << 32n));
    RAM.set(a + 0x18n, ent.rdev || 0n);
    RAM.set(a + 0x30n, 1789016705n); RAM.set(a + 0x38n, 0n);
    RAM.set(a + 0x50n, 1789016700n); RAM.set(a + 0x58n, 0n);
    RAM.set(a + 0x60n, BigInt(sizeOverride != null ? sizeOverride : ent.size));
    RAM.set(a + 0x68n, 8n | (4096n << 32n));
    return true;
  }
  function pathEnt(p) { return vfs[p] !== undefined ? vfs[p] : null; }
  function mountForPath(p) {
    const ms = kernel.mounts;
    let best = null, bl = -1;
    for (const k of Object.keys(ms)) {
      if (k === '/' || p === k || p.startsWith(k + '/')) {
        if (k.length > bl) { best = ms[k]; bl = k.length; }
      }
    }
    return best;
  }
  function writeStatfs(a, m) {
    if (!m) return false;
    const b = new Uint8Array(2168);
    const dv = new DataView(b.buffer);
    dv.setUint32(0, m.bsize >>> 0, true);
    dv.setInt32(4, m.iosize | 0, true);
    dv.setBigUint64(8, BigInt(m.blocks), true);
    dv.setBigUint64(16, BigInt(m.bfree), true);
    dv.setBigUint64(24, BigInt(m.bavail), true);
    dv.setBigUint64(32, BigInt(m.files), true);
    dv.setBigUint64(40, BigInt(m.ffree), true);
    dv.setInt32(48, m.fsid[0] | 0, true);
    dv.setInt32(52, m.fsid[1] | 0, true);
    dv.setUint32(56, m.owner >>> 0, true);
    dv.setUint32(60, m.type >>> 0, true);
    dv.setUint32(64, m.flags >>> 0, true);
    dv.setUint32(68, m.fssubtype >>> 0, true);
    const putStr = (off, max, str) => {
      for (let i = 0; i < max - 1 && i < str.length; i++)
        b[off + i] = str.charCodeAt(i) & 0xff;
    };
    putStr(72, 16, m.fstypename || '');
    putStr(88, 1024, m.mntonname || '');
    putStr(1112, 1024, m.mntfromname || '');
    dv.setUint32(2136, (m.flagsExt || 0) >>> 0, true);
    for (let i = 0; i < 7; i++)
      dv.setUint32(2140 + 4 * i, ((m.reserved || [])[i] || 0) >>> 0, true);
    for (let o = 0; o < 2168; o += 8) {
      let q = 0n;
      for (let j = 0; j < 8; j++) q |= BigInt(b[o + j]) << BigInt(8 * j);
      RAM.set(a + BigInt(o), q);
    }
    return true;
  }
  function bindDesc(e, d) {
    if (e.__desc === d) return;
    e.__desc = d;
    Object.defineProperty(e, 'off', {
      configurable: true, get() { return d.off; },
      set(v) { d.off = v; } });
    Object.defineProperty(e, 'data', {
      configurable: true, get() { return d.data; },
      set(v) { d.data = v; } });
  }
  function descOf(e) {
    if (!e.__desc) {
      const d = { off: e.off, data: e.data };
      bindDesc(e, d);
    }
    return e.__desc;
  }

  /* site N emulation */
  function siteN(u) {
    /* the UText's pFuncs table (+0x38) carries the site-N callee at +0x20:
       pg.Tb for normal rows, a fresh REC-3 T2 table for mapPage/munmap. */
    const pFuncs = RAM.get(u + 0x38n) || Tb;
    const fnQ = RAM.get(pFuncs + 0x20n);  /* T[4]: the site-N callee */
    const x1 = RAM.get(u + 0x10n);
    if (fnQ == null) return;
    const sym = targetOf[fnQ];
    kernel.bursts.push(sym);
    if (sym === 'invoke') {
      /* OE-NC-MEMOPS: the ANE invoke dispatcher, modelled from
         RESEARCH.md §1.2.1: x1=P, x8=[P+0x30], callee=[[x8&~7]],
         x0=[P+0x18] (bit1 clear) or P+0x18 (bit1 set), x1=[P], x2=[P+8].
         bit2 -> a second dispatch through [B+0x10]; bit1 clear would
         tail-call _free([P+0x18]) -- only COUNTED here, never modelled. */
      const P = x1;
      const x8 = RAM.get(P + 0x30n);
      if (x8 != null && x8 >= 8n) {
        const bit1 = (x8 & 2n) !== 0n, bit2 = (x8 & 4n) !== 0n;
        const bq = x8 & ~7n;
        const c1 = RAM.get(bq);
        const x1v = RAM.get(P) || 0n, x2v = RAM.get(P + 8n) || 0n;
        const x0 = bit1 ? P + 0x18n : (RAM.get(P + 0x18n) || 0n);
        if (targetOf[c1] !== 'noop') kernelCall(c1, x0, x1v, x2v);
        if (bit2) {
          const c2 = RAM.get(bq + 0x10n);
          if (targetOf[c2] === 'dispatch') {
            const x0b = RAM.get(x0 + 0x10n) || 0n;
            const c6 = RAM.get(x0b + 0x40n);
            kernelCall(c6, x0b, x1v, x2v);
          } else kernelCall(c2, x0, x1v, x2v);
        }
        if (!bit1) kernel.freeTail = (kernel.freeTail || 0) + 1;
      }
    } else if (sym === 'pivot') {
      const realQ = RAM.get(u);
      const x0 = RAM.get(u + 8n);
      kernelCall(realQ, x0, x1);
    } else {
      /* direct: x0 = &ut = the path in the header */
      kernelCall(fnQ, u, x1);
    }
    /* the walk's chunkOffset accounting (the API's burst count reads it):
       one it.next() = one 27-28-step burst (the measured a!-fill bound) */
    const cur = RAM.get(u + 0x28n) || 0n;
    RAM.set(u + 0x28n, (cur & 0xffffffff00000000n) |
                       ((cur & 0xffffffffn) + 28n));
  }
  function dirEntriesFor(p) {
    const ent = vfs[p];
    const arr = ['.', '..'];
    let names = [];
    if (ent && Array.isArray(ent.children)) names = ent.children.slice();
    else {
      const prefix = p.endsWith('/') ? p : p + '/';
      for (const k of Object.keys(vfs)) {
        if (k.startsWith(prefix)) {
          const rest = k.slice(prefix.length);
          if (rest && !rest.includes('/')) names.push(rest);
        }
      }
    }
    for (const n of names) arr.push(n);
    return arr.map((name) => {
      if (name === '.') return { name, ino: ent ? ent.ino : 1n, type: 4 };
      if (name === '..') return { name, ino: ent ? (ent.parentIno || ent.ino) : 1n, type: 4 };
      const ce = vfs[(p.endsWith('/') ? p : p + '/') + name];
      if (!ce) return { name, ino: 0n, type: 0 };
      const m = Number(ce.mode || 0), fmt = m & 0o170000;
      const type = fmt === 0o040000 ? 4 : fmt === 0o100000 ? 8 :
                   fmt === 0o120000 ? 10 : fmt === 0o020000 ? 2 :
                   fmt === 0o060000 ? 6 : fmt === 0o140000 ? 12 :
                   fmt === 0o010000 ? 1 : 0;
      return { name, ino: ce.ino != null ? ce.ino : 0n, type };
    });
  }
  /* OE-NC-MEMOPS: byte-addressed helpers over the qword RAM (memset takes the
     low byte of x1; memmove is overlap-safe, as the real one is). */
  function setByte(a, b) {
    const w = a & ~7n, sh = 8n * (a & 7n);
    const cur = RAM.get(w) || 0n;
    RAM.set(w, (cur & ~(0xffn << sh)) | (BigInt(b & 0xff) << sh));
  }
  function memBytes(dst, byte, cnt) {
    for (let i = 0n; i < BigInt(cnt); i++) setByte(BigInt(dst) + i, byte);
  }
  function memMove(dst, src, cnt) {
    const bs = [];
    for (let i = 0n; i < BigInt(cnt); i++) {
      const a = BigInt(src) + i, w = a & ~7n, sh = 8n * (a & 7n);
      bs.push(Number(((RAM.get(w) || 0n) >> sh) & 0xffn));
    }
    for (let i = 0n; i < BigInt(cnt); i++) setByte(BigInt(dst) + i, bs[Number(i)]);
  }
  /* OE-SYSMUNMAP-API: the glue's MAPS8 (Uint8Array) backing store is mirrored
     into RAM at SCRATCH_BASE so REC-3 raw memmove/memset and the wrapper see
     the same bytes. */
  function makeScratchProxy() {
    const target = new NodeUint8Array(0x400);
    const proxy = new Proxy(target, {
      get(t, k) {
        if (k === 'fill') return (v, start, end) => {
          const s = start === undefined ? 0 : Number(start) >>> 0;
          const e = end === undefined ? t.length : Number(end) >>> 0;
          t.fill(v, s, e);
          for (let i = s; i < e; i++)
            setByte(SCRATCH_BASE + BigInt(i), v);
          return proxy;
        };
        if (typeof k === 'string' && /^\d+$/.test(k)) {
          const i = Number(k);
          if (i < 0x400) {
            const a = SCRATCH_BASE + BigInt(i), w = a & ~7n,
                  sh = 8n * (a & 7n);
            return Number(((RAM.get(w) || 0n) >> sh) & 0xffn);
          }
        }
        const v = t[k];
        return typeof v === 'function' ? v.bind(t) : v;
      },
      set(t, k, v) {
        if (typeof k === 'string' && /^\d+$/.test(k)) {
          const i = Number(k);
          if (i < 0x400) {
            t[i] = Number(v) & 0xff;
            setByte(SCRATCH_BASE + BigInt(i), v);
            return true;
          }
        }
        t[k] = v;
        return true;
      },
    });
    scratchProxy = proxy;
    return proxy;
  }
  function MockUint8Array(arg) {
    if (scratchProxy == null && arg && arg.byteLength === 0x400)
      return makeScratchProxy();
    return new NodeUint8Array(arg);
  }
  function kernelCall(fnQ, x0, x1, x2) {
    const sym = targetOf[fnQ];
    if (sym === 'memfill') { memBytes(x0, Number(x1 & 0xffn), x2); return; }
    if (sym === 'memcopy') { memMove(x0, x1, x2); return; }
    if (sym === 'memset') { memBytes(x0, Number(x1 & 0xffn), x2); return; }
    if (sym === 'memmove') {
      memMove(x0, x1, x2);
      /* OE-SYSMEM-SAFETY test hook: corrupt the registry restore write so
         the glue's readback mismatch reports restored:false/restoreErr. */
      if (kernel.mapRestoreCorrupt && x0 === 0x1e66b51f0n && x2 === 0x28n)
        setByte(x0, Number((RAM.get(x0) || 0n) & 0xffn) ^ 0xff);
      return;
    }
    if (sym === 'DA') {
      /* D-A dispatcher 0x184191238: x0 -> P2; callee=[P2+0x10],
         x0=[P2+8], x2=[P2+0x30], x1 preserved. */
      const x8 = RAM.get(x0);
      if (x8 == null) return;
      const qF = RAM.get(x8 + 0x10n);
      const a0 = RAM.get(x8 + 8n) || 0n;
      const a2 = RAM.get(x8 + 0x30n) || 0n;
      if (qF != null) kernelCall(qF, a0, x1, a2);
      return;
    }
    if (sym === 'wrapper') {
      /* Spotlight wrapper 0x1d74ce2cc: x1 = page addr; flag in ctx+0x50
         (ctx is reachable through the fake registry entry in scratch). */
      kernel.mapCalls.push({ addr: x1 });
      const reg = 0x1e66b51f0n;
      const entry = RAM.get(reg + 0x10n) || 0n;
      const ctx = RAM.get(entry + 0x10n) || 0n;
      if (!kernel.mapDeny && kernel.mapDenyAddr !== x1) {
        setByte(ctx + 0x50n, 1);
        kernel.mappedPages.add(x1);
      }
      return;
    }
    if (sym === '_munmap') {
      kernel.munmapCalls.push({ addr: x0, len: x1 });
      if (!kernel.munmapDeny && x1 === 0x4000n && kernel.mappedPages.has(x0))
        kernel.mappedPages.delete(x0);
      return;
    }
    if (sym === '_readdir') {
      kernel.readdirCalls++;
      const dirA = BigInt(x0);
      const mutex = RAM.get(dirA + 0x40n);
      /* _readdir locks DIR+0x40 with the legacy signature 0x32aaaba7 */
      if (mutex !== 0x32aaaba7n) { kernel.dirErrors++; return; }
      const lockPtr = RAM.get(dirA + 0x80n);
      if (lockPtr == null || RAM.get(lockPtr) !== 0n) { kernel.dirErrors++; return; }
      const fdRaw = Number(RAM.get(dirA) & 0xffffffffn);
      const fd = fdRaw >= 0x80000000 ? fdRaw - 0x100000000 : fdRaw;
      const e = opened.find((o) => o.fd === BigInt(fd));
      if (!e) { kernel.dirFdFails++; return; }  /* fd=-1: getdirentries64 -1 */
      const dent = vfs[e.p];
      if (!dent || (Number(dent.mode || 0) & 0o170000) !== 0o040000) {
        kernel.dirErrors++; return;
      }
      const bsRaw = Number(RAM.get(dirA + 0x20n) & 0xffffffffn);
      const bsize = bsRaw >= 0x80000000 ? bsRaw - 0x100000000 : bsRaw;
      const buf = RAM.get(dirA + 0x18n);
      if (!buf || !(bsize > 0)) { kernel.dirErrors++; return; }
      const loc = RAM.get(dirA + 8n) || 0n;
      const dsize = RAM.get(dirA + 0x10n) || 0n;
      if (loc < dsize) return;                  /* already buffered */
      const all = dirEntriesFor(e.p);
      let off = 0n;
      const recs = all.map((d) => {
        const namlen = d.name.length;
        const rec = (21 + namlen + 1 + 7) & ~7;
        const r = { d, namlen, rec, off };
        off += BigInt(rec);
        return r;
      });
      const start = e.off || 0n;
      let idx = recs.findIndex((r) => r.off + BigInt(r.rec) > start);
      if (idx < 0) idx = recs.length;
      let used = 0, i = idx;
      while (i < recs.length) {
        const r = recs[i];
        if (used + r.rec > bsize) break;
        const b = new Array(r.rec).fill(0);
        const putQ = (o, q) => {
          for (let k = 0; k < 8; k++) b[o + k] = Number((q >> BigInt(8 * k)) & 0xffn);
        };
        putQ(0, BigInt(r.d.ino));
        const seek = r.off + BigInt(r.rec);
        putQ(8, seek);
        b[16] = r.rec & 0xff; b[17] = (r.rec >> 8) & 0xff;
        b[18] = r.namlen & 0xff; b[19] = (r.namlen >> 8) & 0xff;
        b[20] = r.d.type & 0xff;
        for (let k = 0; k < r.namlen; k++) b[21 + k] = r.d.name.charCodeAt(k) & 0xff;
        for (let k = 0; k < r.rec; k += 8) {
          let q = 0n;
          for (let j = 0; j < 8; j++) q |= BigInt(b[k + j] || 0) << BigInt(8 * j);
          RAM.set(buf + BigInt(used + k), q);
        }
        used += r.rec;
        e.off = seek;
        i++;
      }
      if (lockPtr != null) RAM.set(lockPtr + 0x10n, start);
      if (used > 0) RAM.set(dirA + 0x10n, BigInt(used));
      return;
    }
    if (sym === '_statfs') {
      const p = rdStr(x0);
      if (p === '/' || pathEnt(p) || (p.endsWith('/') && pathEnt(p.slice(0, -1))))
        writeStatfs(x1, mountForPath(p));
      return;
    }
    if (sym === '_fstatfs') {
      const e = opened.find((o) => o.fd === x0);
      if (e) writeStatfs(x1, mountForPath(e.p));
      return;
    }
    if (sym === '_dup') {
      kernel.dupCalls++;
      const e = opened.find((o) => o.fd === x0);
      if (!e) return;
      const d = descOf(e);
      /* the real burst calls dup K (~27) times: model a small multi-fd
         burst so the API's diff/keep-one/close-extras path is exercised */
      for (let k = 0; k < 3; k++) {
        const fd = nextFd; nextFd += 1n;
        const ne = { fd, p: e.p, ino: e.ino };
        bindDesc(ne, d);
        opened.push(ne);
        kernel.opened.push(e.p);
      }
      return;
    }
    if (sym === '_fcntl') {
      /* _fcntl(fd, cmd): x2 is the rung's pinned 1 */
      const e = opened.find((o) => o.fd === x0), cmd = Number(x1);
      kernel.fcntlCalls.push({ fd: Number(x0), cmd: cmd, arg: 1 });
      if (!e) return;
      if (cmd === 2) e.cloexec = 1;
      else if (cmd === 45) e.rdahead = 1;
      else if (cmd === 48) e.nocache = 1;
      return;
    }
    if (sym === '_fsync') {
      const e = opened.find((o) => o.fd === x0);
      kernel.fsyncCalls.push({ fd: Number(x0), open: !!e });
      if (e) e.synced = (e.synced || 0) + 1;
      return;
    }
    if (sym === '_fsctl') {
      /* _fsctl(path, request): data = x2 = 1, options = x3 (not ours) */
      kernel.fsctlCalls.push({ path: rdStr(x0), req: Number(x1) });
      return;
    }
    if (sym === '_mkpath_np') {
      const p = rdStr(x0);
      const mode = Number(x1) & 0o7777;
      kernel.mkpathCalls.push({ path: p, mode });
      const parts = p.split('/').filter(Boolean);
      let cur = '';
      for (const part of parts) {
        cur += '/' + part;
        if (vfs[cur] === undefined || vfs[cur] === null)
          vfs[cur] = { mode: 0o040000 | (mode & ~kernel.umask & 0o7777),
                       uid: 501, gid: 501, size: 0,
                       ino: 0x500n + BigInt(kernel.mkpathCalls.length * 16 +
                                            parts.indexOf(part)) };
      }
      return;
    }
    if (sym === '_notify_register_check') {
      const n = kernel.notify; n.calls++;
      const name = rdStr(x0);
      n.registered.push(name);
      if (n.denyName === name || name.indexOf('Deny') === 0) return;
      const tok = n.nextToken++;
      n.tokens.set(tok, name);
      n.states.set(tok, 0n);
      const cur = RAM.get(x1) || 0n;
      RAM.set(x1, (cur & ~0xffffffffn) | BigInt(tok));
      return;
    }
    if (sym === '_notify_set_state') {
      const n = kernel.notify; n.calls++;
      const tok = Number(x0 & 0xffffffffn);
      if (n.tokens.has(tok)) n.states.set(tok, BigInt(x1));
      return;
    }
    if (sym === '_notify_get_state') {
      const n = kernel.notify; n.calls++;
      const tok = Number(x0 & 0xffffffffn);
      if (n.tokens.has(tok)) RAM.set(x1, BigInt(n.states.get(tok)));
      return;
    }
    if (sym === '_notify_post') {
      const n = kernel.notify; n.calls++;
      n.posted.push(rdStr(x0));
      return;
    }
    if (sym === '_stat64') {
      const p = rdStr(x0);
      let ent = pathEnt(p);
      if (ent && ent.symlink) ent = pathEnt(ent.symlink);  /* stat(2) follows */
      writeStat(x1, ent);
      return;
    }
    if (sym === '_umask') {
      /* _umask(mode_t): sets the mask, returns the PREVIOUS one (dropped by
         site N).  The mock models a kernel that HONORS the mask on mkdir. */
      kernel.umaskCalls.push(Number(x0) & 0o7777);
      kernel.umask = Number(x0) & 0o7777;
      return;
    }
    if (sym === '_symlink') {
      /* symlink(target, linkpath): x0 = target string, x1 = link path */
      const target = rdStr(x0), linkp = rdStr(x1);
      kernel.symlinkCalls.push({ target: target, path: linkp });
      if (kernel.symlinkDeny) return;              /* sandbox denial: no node */
      if (vfs[linkp] !== undefined && vfs[linkp] !== null) return;  /* EEXIST */
      if (vfs[linkp.replace(/\/[^\/]*$/, '')] === null &&
          linkp.indexOf('/private/tmp') === 0) return;  /* ENOENT parent */
      vfs[linkp] = { symlink: target, mode: 0o120777, uid: 501, gid: 501,
                     size: target.length, ino: 0x7a00n +
                     BigInt(kernel.symlinkCalls.length) };
      return;
    }
    if (sym === '_open') {
      const p = rdStr(x0);
      let ent = pathEnt(p);
      if (!ent && (x1 & 0x200n)) {
        /* O_CREAT: the kernel creates the file (mode 000 | the x2 pin) --
           the MOCK is Guava-like (no sandbox): the create succeeds, which
           is exactly the discriminator vs Air's {e:'nofd'} */
        ent = { mode: 0o100000, uid: 501, gid: 501, size: 0, ino: 0x77n, data: '' };
        vfs[p] = ent;
      }
      if (!ent) return;                            /* ENOENT: no fd */
      const fd = nextFd; nextFd += 1n;
      opened.push({ fd, p, off: 0n, ino: ent.ino, data: ent.data });
      kernel.opened.push(p);
      return;
    }
    if (sym === '_fstat64') {
      const e = opened.find((o) => o.fd === x0);
      if (!e) return;                              /* closed/bad: no write */
      /* the VFS entry's CURRENT mode + the LIVE data length (the
         writev/ftruncate verifications read the size through here) */
      const ent = vfs[e.p];
      const dataLen = typeof e.data === 'string' ? e.data.length : 0;
      writeStat(x1, { mode: ent ? ent.mode : 0o100644, uid: 0, gid: 0,
                      size: dataLen, ino: e.ino });
      return;
    }
    if (sym === '_read') {
      const e = opened.find((o) => o.fd === x0);
      if (!e) return;
      const d = e.data;
      const byte = typeof d === 'string'
        ? d.charCodeAt(Number(e.off)) : d[Number(e.off)];
      if (e.off >= BigInt(d.length) || byte == null) return; /* EOF */
      /* the byte lands in the dst qword's LOW byte (aligned dst, LE) */
      const cur = RAM.get(x1) || 0n;
      RAM.set(x1, (cur & 0xffffffffffffff00n) | BigInt(byte & 0xff));
      e.off += 1n;
      return;
    }
    if (sym === '_write') {
      const e = opened.find((o) => o.fd === x0);
      if (!e) return;
      const byte = Number(RAM.get(x1) & 0xffn);
      e.data = (e.data || '') + String.fromCharCode(byte);
      e.wrote = (e.wrote || 0) + 1;
      return;
    }
    if (sym === '_close') {
      const i = opened.findIndex((o) => o.fd === x0);
      if (i >= 0) opened.splice(i, 1);
      kernel.closed.push(x0);
      return;
    }
    if (sym === '_lseek') {
      const e = opened.find((o) => o.fd === x0);
      if (e && x1 >= 0n) e.off = x1;
      return;
    }
    if (sym === '_getcwd') {
      const p = '/System/Cryptexes/OS/System/Libr';
      /* the kernel writes the path CONTIGUOUSLY: pack 8 bytes per qword
         (the element read reads whole aligned qwords, little-endian) */
      for (let i = 0; i < p.length + 1; i += 8) {
        let q = 0n;
        for (let j = 0; j < 8; j++) {
          const ch = i + j < p.length ? p.charCodeAt(i + j) : 0;
          q |= BigInt(ch) << BigInt(8 * j);
        }
        RAM.set(x0 + BigInt(i), q);
      }
      return;
    }
    if (sym === '_access') {
      /* direct: x0 = &ut (the path in the header) */
      const p = rdStr(x0);
      kernel.accessCalls.push(p);
      const r = pathEnt(p) ? 0n : 0xffffffffn;
      /* the SINK: setNativeIndex stores w0 at ut+0x28 -- and for the
         CONTAINING shape the tail's access slot stores 0 over it (the
         wash); the mock's containing emulates the DURABLE first() only */
      const cur = RAM.get(u + 0x28n);
      RAM.set(u + 0x28n, (cur & 0xffffffff00000000n) | r);
      return;
    }
    if (sym === '_getcwd') return;
    if (sym === '_unlink') { const p = rdStr(x0); kernel.closed.push('unlink:' + p); vfs[p] = null; return; }
    if (sym === '_mkdir') {
      const p = rdStr(x0);
      vfs[p] = { mode: 0o040000n | BigInt(Number(x1) & ~kernel.umask & 0o7777),
                 uid: 501, gid: 501, size: 0, ino: 0x55n };
      return;
    }
    if (sym === '_rmdir') { const p = rdStr(x0); kernel.closed.push('rmdir:' + p); vfs[p] = null; return; }
    if (sym === '_chmod') { const p = rdStr(x0); if (vfs[p]) vfs[p].mode = 0o100000n | BigInt(x1); return; }
    /* ---- the SR6 handlers (the mock is Guava-like: the tmp writes work) */
    if (sym === '_lstat64') {
      /* lstat stats the LINK ITSELF (no follow) */
      writeStat(x1, pathEnt(rdStr(x0)));
      return;
    }
    if (sym === '_readlink') {
      /* the x2=1 pin (SUBQ-SYSCALLS2): the kernel writes AT MOST ONE byte
         of the target -- no NUL -- exactly like the device rung */
      const p = rdStr(x0);
      const ent = pathEnt(p);
      if (!ent || !ent.symlink) return;            /* EINVAL: nothing written */
      RAM.set(x1, BigInt(ent.symlink.charCodeAt(0)));
      return;
    }
    if (sym === '_rename') {
      const a = rdStr(x0), b = rdStr(x1);
      const ea = pathEnt(a);
      if (!ea || vfs[b]) return;                   /* ENOENT / EEXIST */
      vfs[b] = ea; vfs[a] = null;
      return;
    }
    if (sym === '_fchmod') {
      const e = opened.find((o) => o.fd === x0);
      if (e && vfs[e.p]) vfs[e.p].mode = 0o100000n | BigInt(x1);
      return;
    }
    if (sym === '_ftruncate') {
      const e = opened.find((o) => o.fd === x0);
      if (e) {
        const ent = vfs[e.p];
        e.data = (e.data || '').slice(0, Number(x1));
        if (ent) ent.size = Number(x1);
      }
      return;
    }
    if (sym === '_writev') {
      /* x0 = fd, x1 = the iovec {base, len} (16 B), x2 = iovcnt = 1 */
      const e = opened.find((o) => o.fd === x0);
      if (!e) return;
      const base = RAM.get(x1), len = RAM.get(x1 + 8n);
      let s = '';
      for (let off = 0n; off < len; off++) {
        const q = RAM.get(base + (off / 8n) * 8n);
        if (q == null) break;
        s += String.fromCharCode(Number((q >> (8n * (off % 8n))) & 0xffn));
      }
      e.data = (e.data || '') + s;
      const ent = vfs[e.p];
      if (ent) ent.size = (ent.size || 0) + Number(len);
      e.wrote = (e.wrote || 0) + Number(len);
      return;
    }
    if (sym === '_mkdtemp') {
      /* the same render as mkstemp, no fd (a DIRECTORY: mode 0o40700) */
      const p = rdStr(x0);
      if (!/X{6}$/.test(p)) return;
      const suf = (mkstempCounter++).toString(36).padStart(6, '0');
      const nm = p.slice(0, -6) + suf;
      const wbuf = nm + '\0';
      for (let i = 0; i < wbuf.length; i += 8) {
        let q = 0n;
        for (let j = 0; j < 8; j++) {
          const ch = i + j < wbuf.length ? wbuf.charCodeAt(i + j) : 0;
          q |= BigInt(ch) << BigInt(8 * j);
        }
        RAM.set(x0 + BigInt(i), q);
      }
      vfs[nm] = { mode: 0o040700, uid: 501, gid: 501, size: 0,
                  ino: 0x61n + BigInt(mkstempCounter) };
      kernel.opened.push(nm);
      return;
    }
    if (sym === '_mkstemp') {
      const p = rdStr(x0);
      if (!/X{6}$/.test(p)) return;                /* EINVAL: no template */
      /* render a UNIQUE suffix into the template buffer (x0) AND create */
      const suf = (mkstempCounter++).toString(36).padStart(6, '0');
      const nm = p.slice(0, -6) + suf;
      const wbuf = nm + '\0';
      for (let i = 0; i < wbuf.length; i += 8) {
        let q = 0n;
        for (let j = 0; j < 8; j++) {
          const ch = i + j < wbuf.length ? wbuf.charCodeAt(i + j) : 0;
          q |= BigInt(ch) << BigInt(8 * j);
        }
        RAM.set(x0 + BigInt(i), q);
      }
      const ent = { mode: 0o100600, uid: 501, gid: 501, size: 0,
                    ino: 0x60n + BigInt(mkstempCounter), data: '' };
      vfs[nm] = ent;
      const fd = nextFd; nextFd += 1n;
      opened.push({ fd, p: nm, off: 0n, ino: ent.ino, data: ent.data });
      kernel.opened.push(nm);
      return;
    }
  }

  /* the shadow Segmenter, faithful to the measured ICU shape:
     - segment() builds the SOURCE RBBI (cell sgCell, +0x10 -> bi; the UText
       EMBEDDED at bi+0x88 with the magic, the REAL pFuncs, NIL=600,
       chunkOffset=0x100 -- the real UChar-provider fields);
     - [Symbol.iterator]() CLONES that RBBI (a new bi2/u2, the plant
       inherited bit-for-bit by the copy) and runs ubrk_first AT CREATION:
       setNativeIndex(u2, 0) -> site A fires IFF the clone is ARMED
       (u2+0x18 = NIL_ARM; the real NIL=600 skips it -- that is why the
       API's own fresh() iterator, created PRE-plant, never sinks) -- then
       first() returns; the clone's next() is a plain site-N dispatch;
     - containing(i): setNativeIndex(u, i) on the SOURCE UText -> site A
       fires IFF armed -> the callee's w0 sunk at u+0x28 (the TG11
       map_offset=callee convergence is modelled as the sink STANDING). */
  let cellCounter = 1;
  function mkUText(bi) {
    const u = bi + 0x88n;
    RAM.set(u, 0x345ad82cn);          /* the magic */
    RAM.set(u + 0x10n, 600n);         /* chunkNativeLimit */
    RAM.set(u + 0x18n, 600n);         /* NIL = the limit (real, skips A) */
    RAM.set(u + 0x20n, 0n);           /* chunkNativeStart */
    RAM.set(u + 0x28n, 0x100n);       /* chunkOffset */
    RAM.set(u + 0x30n, HB);           /* chunkContents */
    RAM.set(u + 0x38n, pf);           /* the REAL pFuncs */
    RAM.set(u + 0x70n, 600n);         /* privA / the text length */
    return u;
  }
  const FakeSegmenter = function (lang, opts) {
    return {
      segment: (xs) => {
        const bi = 0x150000000n + BigInt(cellCounter++) * 0x10000n;
        const u = mkUText(bi);
        const sgCell = 0x130000000n + BigInt(cellCounter++) * 0x100n;
        RAM.set(sgCell + 0x10n, bi);    /* addrof(sg)+0x10 -> the RBBI */
        const NIL_ARM_V = 0xC000000000000000n;   /* -2.0, the site-A arm */
        const armed = (uu) => RAM.get(uu + 0x38n) === Tb &&
                             RAM.get(uu + 0x18n) === NIL_ARM_V;
        const sink = (uu, x1) => {
          const callee = RAM.get(Tb + 0x48n);
          const sym = callee != null ? targetOf[callee] : null;
          let w0 = 0n;
          if (sym === '_access') w0 = pathEnt(rdStr(uu)) ? 0n : 0xffffffffn;
          else if (callee != null) w0 = 0x1f5n;
          kernel.bursts.push((sym || 'null') + '@x1=' + x1);
          const cur = RAM.get(uu + 0x28n) || 0n;
          RAM.set(uu + 0x28n, (cur & 0xffffffff00000000n) | (w0 & 0xffffffffn));
        };
        const sgState = { __cell: sgCell, containing: (i) => {
          if (armed(u)) sink(u, BigInt(i));   /* site A iff armed */
          return null;
        } };
        sgState[Symbol.iterator] = () => {
          const bi2 = 0x160000000n + BigInt(cellCounter++) * 0x10000n;
          const u2 = mkUText(bi2);
          for (let off = 0n; off < 0x90n; off += 8n) {
            const q = RAM.get(u + off);       /* utext_clone: the plant
                                                 inherited bit-for-bit */
            if (q != null) RAM.set(u2 + off, q);
          }
          const itCell = 0x140000000n + BigInt(cellCounter++) * 0x100n;
          RAM.set(itCell + 0x10n, bi2);       /* addrof(it2)+0x10 -> bi2 */
          const it = { __cell: itCell };
          /* ubrk_first AT CREATION (the CLONE_TAIL row reads of with NO
             next()): site A fires iff the inherited plant armed it */
          if (armed(u2)) sink(u2, 0n);
          it.next = () => { siteN(u2); return { value: undefined, done: true }; };
          return it;
        };
        return sgState;
      },
    };
  };  const C = new Proxy([], {
    get(t, k) { const i = Number(k);
      if (Number.isInteger(i)) { const q = RAM.get(HB + 8n * BigInt(i)); return q == null ? undefined : f64(q); }
      /* fill over the PROXY (the target is zero-length): write every
         element through the RAM bridge, like a real 1024-double array */
      if (k === 'fill') return (v) => { for (let i = 0; i < 1024; i++) { F8[0] = v; RAM.set(HB + 8n * BigInt(i), U8[0]); } return C; };
      return t[k]; },
    set(t, k, v) { const i = Number(k);
      if (Number.isInteger(i)) { F8[0] = v; RAM.set(HB + 8n * BigInt(i), U8[0]); return true; }
      t[k] = v; return true; },
  });
  const HB = 0x120000000n;
  const T2 = new Proxy([], {
    get(t, k) { const i = Number(k);
      if (Number.isInteger(i)) { const q = RAM.get(BUF + 8n * BigInt(i)); return q == null ? undefined : f64(q); }
      return t[k]; },
    set(t, k, v) { const i = Number(k);
      if (Number.isInteger(i)) { F8[0] = v; RAM.set(BUF + 8n * BigInt(i), U8[0]); return true; }
      t[k] = v; return true; },
  });
  const BUF = 0x121000000n;

  const T = new Proxy([], {
    get(t, k) { const i = Number(k);
      if (Number.isInteger(i) && i >= 0 && i < 14) { const q = RAM.get(Tb + 8n * BigInt(i)); return q == null ? undefined : f64(q); }
      if (k === 'length') return 14; return t[k]; },
    set(t, k, v) { const i = Number(k);
      if (Number.isInteger(i) && i >= 0 && i < 14) { F8[0] = v; RAM.set(Tb + 8n * BigInt(i), U8[0]); return true; }
      t[k] = v; return true; },
  });

  function read64Any(a) {
    a = BigInt(a);
    if (strictAlign && (a & 7n) !== 0n) return null;
    return RAM.get(a) == null ? null : RAM.get(a);
  }
  /* live Air/Guava (24A437, post-repair primitives) accept a zero qword in
     write64Any: retcap's raw start0 path and the raw REC-3 memmove both stage
     V(u+0x20, 0n) and return cleanly (OE-GUAVA-LIVE-CHECKS, OE-RETCAP-FINAL).
     A zero-dropping primitive is still modelled by tests that install their
     own wrapper (tests/test_retcap_final.js boot(false)). */
  function write64Any(a, q) {
    a = BigInt(a);
    RAM.set(a, BigInt(q));
    return true;
  }

  const cells = new Map();
  let cellN = 0;
  const win = { __pg: { g: 1, S: 0n, Tb, T, pf },
                __rr: read64Any, write64Any,
                /* the page's script-level globals ARE window properties:
                   the API's mount reads them off window */
                addrof: null,           /* set below (needs the cells) */
                beacon: (t, x) => beacons.push([t, x]),
                location: { search: '' } };
  win.window = win;
  const w = {
    Intl: { Segmenter: FakeSegmenter }, JSON, console,
    Float64Array, BigUint64Array, BigInt, Number, String, Object, Array,
    Date, Math, Symbol, Reflect,
    ArrayBuffer, Uint8Array: MockUint8Array,
    setTimeout: function () { return 0; },
    clearTimeout: function () {},
    read64Any, write64Any,
    window: win,
    __hb: HB, __buf: BUF, __vfs: vfs, __kernel: kernel, __opened: opened,
    __C: C, __T2: T2,
  };
  const addrof = (o) => {
    /* a DISTINCT cell per object: +8 reads that object's butterfly; an
       ITERATOR's +0x10 reads the CLONE's RBBI cell (set by the Segmenter) */
    if (o === C) return 0x110000000n;
    if (o === T2) return 0x111000000n;
    if (o === scratchProxy) return 0x112000000n;
    if (o && o.__cell != null) return o.__cell;
    const c = 0x130000000n + BigInt(cellN++) * 0x100n;
    if (o && typeof o === 'object') { o.__cell = c; cells.set(c, o); }
    return c;
  };
  win.addrof = addrof;            /* the page's window.addrof */
  RAM.set(0x110000008n, HB);      /* addrof(C)+8 -> h (C's butterfly) */
  RAM.set(0x111000008n, BUF);     /* addrof(T2)+8 -> B (T2's butterfly) */
  RAM.set(0x110000010n, 0x150000000n);  /* addrof(it)+0x10 -> the RBBI */
  RAM.set(0x112000010n, SCRATCH_BASE);  /* addrof(MAPS8)+0x10 -> scratch */
  /* the RBBI's UText (embedded at bi+0x88) with the magic + the REAL pf */
  const bi = 0x150000000n, u = bi + 0x88n;
  RAM.set(u, 0x345ad82cn); RAM.set(u + 0x38n, pf);
  /* and the segments cell: addrof(sg)+0x10 -> bi (the sg cell is fixed) */
  RAM.set(0x130000010n, bi);
  /* mountSys's own C/T2 come from NCX.mk -- bridge mk() to the proxies */
  const mkBridge = function (ncx) { ncx.mk = function (n) { return n === 24 ? T2 : C; }; };
  return { w, RAM, beacons, kernel, opened, vfs, C, T2, u, bi, f64, mkBridge,
           setStrictAlign(v) { strictAlign = !!v; } };
}

/* ---- harness ------------------------------------------------------------ */
function runGlue(world, src, ok) {
  /* run the ENTIRE glue IIFE (the real page does): arm() is a no-op in the
     mock (no real beacon), then __nc.mountSys() arms the API -- the same
     function runRows calls after the gate, exposed for the Inspector/eval */
  const ctx = vm.createContext(world.w);
  vm.runInContext(src, ctx, { filename: 'glue' });
  /* the NCX mount FIRST (runRows does the same: mount() then mountSys()) */
  world.w.window.__nc.mount();
  world.mkBridge(world.w.window.NCX);   /* mk() -> the RAM-backed proxies */
  const mounted = world.w.window.__nc.mountSys();
  if (ok) ok(mounted === true && world.w.window.sys != null,
             'A mountSys() armed window.sys (' + mounted + ')');
  return ctx;
}

module.exports = { makeWorld, runGlue, TMP, HOSTS, SENT };
