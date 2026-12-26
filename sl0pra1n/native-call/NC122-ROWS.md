# Native-call syscall row set (NC122-ROWS.md) — what shipped, what is expected, what is blocked

Offline row review; no device, no VM, no ssh. Sources:
`RESEARCH.md §4.4.1` Part 2 (the row review — recipes,
verdict shapes, pitfalls), `RESEARCH.md §4.4.2`, `RESEARCH.md §4.4.3`,
and the shipped offset tables.

## 0. The two fixes that came first

1. **The stat readback fix** — the kernel struct is read
   through the **T2 JS elements** (`X.bits(T2[0/6/10/12])`), not
   `read64Any(B+0x30/0x50/0x60)`: element i of T2 IS the qword at B+8i and a
   JS element read needs no IndexingHeader, while read64Any of a raw stat
   qword must retarget V onto predecessor stat data and fails the
   fake-header guard (measured on Guava gqterm001/002: mode was real, the
   other five fields `n`).  `X.bits` = the f() inverse (the F8/U8 union,
   bit-exact; no NaN canonicalisation can touch a subnormal — every stat64
   field the rows report is < 2^52); the `typeof` guard still degrades a
   NaN-hole element to `n`.  Friendly decode: `nc/sum` and the panel print
   the mode as **`0o100644(reg)`** (octal + the Darwin file-type nibble),
   the size decimal, and the timestamps as ISO-basic stamps.
2. **The 15 slot rows for both 24A437 tables** — see §2.

## 1. The page's row sequence (23 rows after the SR6 batch, ≤ 2048 B)

```
st  rc4_ls0  rc4_op  rc4_ls1  euid | id_e2 id_u id_g id_eg
| hs1 hs2 | cw | ur1 ur2 | ac_cf ac_cfd acw_hw acw_hx acw_tw
| ls1 rd1 ms1 rn1          <- the SR6 batch (RESEARCH.md §4.4.2)
```

The proven five-row prefix is untouched (payload bytes identical); every
addition gates its own slot fail-closed and flushes its beacon before the
next row runs.  The ac rows run LAST: a residual wedge there (the family
that wedged, §"the access rows") does not cost the OTHER rows -- but it
still kills the ac verdict itself, nc/sum, nc/done and the eval socket.

| row | call | expected verdict (Air 24A437, WebContent) |
|---|---|---|
| `st` | read-only slot probe | unchanged |
| `rc4_ls0/ls1` | `_stat64("/etc/hosts", B)` | `gate=2 CH=1 birth=<dec> mtime=<dec> size=213 mode=81a4 uid=<dec> gid=<dec> biso=…Z miso=…Z t8=0x7374` — NOW WITH REAL FIELDS + the OWNER CONTEXT (uid/gid = st_uid/st_gid at T2[2]; the F3 cross-check for ac_hw; Guava-validated gqcs014) |
| `rc4_op` | `_open("/tmp/afr", 0x601)` | `path=/tmp/afr cOff=0x1c t8=0x100` (unchanged) |
| `euid` | site-A `_geteuid` | `of=0x1f5` (501) |
| `id_e2` | site-A `_geteuid` via the **second** cell `0x271421db0` | `of=0x1f5` — validates the −0x3ff0 containermanager slab derivation (Guava gqsys001 4/4) |
| `id_u` / `id_g` / `id_eg` | site-A `_getuid/_getgid/_getegid` | `of=0x1f5` each; **a 0 = a root renderer (a real finding)** |
| `hs1` | stat + `_open("/etc/hosts", O_CLOEXEC)` + a bounded fd scan (3..40, ino match) | `ino` real, `nm` matches, `fs` = the first descriptor, `K` = the burst counts (the open burst MUST stay small: the a!-fill bounds it to ~28, the old dot fill measured 49111/81688 opens on Guava) |
| `hs2` | 8 `_read` bursts, then EVERY matched fd closed | `b0` = the captured bytes as hex pairs (dst i holds `file[cum(K)−1]` — the bytes DIFFERING across bursts is the offset-advanced proof); `nc` closed |
| `cw` | `_getcwd(h+0x300, 0x400)` | the cwd as ASCII (Guava: a real Libr… path, not `/`); `"/"` = the container tmp NOT discovered (the fallbacks are blocked, §4) |
| `ur1` | stat + `_open("/dev/urandom", O_CLOEXEC)` + the same bounded scan (+ `st_rdev` at +0x18) | `ino`/`rdev` real, `fs` the first descriptor |
| `ur2` | 4 `_read` bursts + close-all | 4 bytes as hex pairs; **constant across runs would disprove randomness** |
| `ls1` | `_lstat64("/etc/hosts", B)` — the sq-slab cell (24A437 MEASURED `0x1e84fc530`) | the SAME ino/mode as `rc4_ls0` (lstat == stat on a non-link); `{e:absent}` = the sentinel survived (the cell or the call failed) |
| `rd1` | `_readlink("/etc", h+0x300)` — the 1-BYTE probe (the rung pins x2=1) | `lk=1 ch=p` on a stock iOS (/etc -> private/etc…); `lk=0 ch=(none)` = a dir's EINVAL (the sentinel survived) |
| `ms1` | `_mkstemp("/private/tmp/ncmkXXXXXX")` + `_unlink` — the kernel RENDERS the name INTO the staged buffer | Guava: `ok=1` + the 6 random suffix chars (the readback IS the name); Air: `ok=0 n` (the template survives UNRENDERED — the /private/tmp write denial); the fd is leaked BY DESIGN (one per run — the cap cannot afford the close chain; `sys.mkstemp` does the full chain) |
| `rn1` | `_open(a) + _rename(a, b) + _stat64(b) + _unlink(b)` inside /private/tmp | Guava: `ino` real + `gone=1` (the rename verified by the stat pair, nothing left behind); Air: `ino=0x0 gone=0` (the rename DENIED — the sandbox has no rename allow) |
| `ac_fk/ac_hr/ac_hw` | site-A `_access` (F_OK/R_OK/W_OK on /etc/hosts) | `of=0 / 0 / <owner-dependent>` — ac_hw's W_OK is decided by st_uid vs the renderer's 501: `rc4_ls0.uid` carries the owner context (RESEARCH.md §4.4.1: Guava booked of=0 on ALL four, consistent with a VM-owned /etc/hosts) |
| `ac_tw` | `_access("/private/tmp", W_OK)` | **THE sandbox discriminator (only valid after ac_dn)**: `/private/tmp` is mode 1777, so `of=0xffffffff` = the SANDBOX denied it; `of=0` = no sandbox enforcement |
| `ac_dn` | `_access("/etc/n122-nope", F_OK)` — a GUARANTEED-ABSENT path | **THE CHANNEL proof**: access(2) answers `-1` (ENOENT) for every mode/permission (a sandbox deny is also -1), so `of=0xffffffff` PROVES the sink carries real `_access` returns; **`of=0` here would mean the row reads the ICU access-slot short-circuit 0 and EVERY ac of is VACUOUS** — do not decode any ac of as a sandbox answer |
| `ac_xv` | `_access("/etc/hosts", X_OK)` (containing(1)) | **THE MODE proof**: a 0644 file is never executable, so `of=0xffffffff` is guaranteed by MODE — separates mode-deny (ac_xv) from path-deny (ac_dn) and proves the x1 channel is mode-dependent |

### The open/flag/burst rules (RESEARCH.md §4.4.1 — all measured defects)

* **The fill IS the burst control**: the walk reads the chunk as text until
  a sentence break; the default dot fill walked ~50–80k chars → that many
  `_open` calls and a full fd table.  hs1/ur1 pass the rc4 `a!`-pattern fill
  (measured 28) and report `K` so the bound is booked on every run.
* **The open flag is nonzero O_CLOEXEC** (0x1000000): the zero-write drop
  (`prims.py 77-79`) would leave `x1` at `chunkNativeLimit`
  (O_CREAT|O_ASYNC|O_SHLOCK|O_APPEND) and the "read-only" claim unproven.
  O_CLOEXEC changes the access mode in no way and its write always lands.
* **No negative lseek**: a negative qword is a NaN double and
  `write64Any` refuses it (`d!==d`), so the old rewind moved the fd FORWARD
  and the re-read proof was structurally impossible.  The content evidence
  is the captured bytes themselves.
* **Every matched fd is closed** (hs2/ur2's post loop), and only MATCHED
  fds are ever closed — a renderer fd we did not name is never touched.
  fstat never blocks (unlike a read on a pipe fd); the scan is a runtime
  loop, so widening 3..8 → 3..40 costs no row bytes.
* The ino/rdev readbacks are ELEMENT reads (`X.bits(C[145])`, C[147]) — the
  chunk array's own elements, no IndexingHeader dependency (the same class
  of fix as the phase-1 stat readback).
* The panel's `meaning()` decodes `of` (ret32) for the euid/id/ac families —
  the shipped version read `ofq`, whose high half is chunkLength
  (0x258000001f5 = 2576980378101), so every real verdict said "501 was
  expected" (RESEARCH.md §4.4.1).
* The stat rows' `CH` includes the mtime qword (Q6) — a mtime-only change no
  longer reads as CH=0 with every field 'n' (P2-7).

## 5. What the next Guava pass confirms (RESEARCH.md)

* **The channel first**: `ac_cfd` of=**0xffffffff**
  (`ac_cfd:2:1:1:100:ffffffff:0x80000001ffffffff:c0000000:`) — proves the
  first() sink carries real `_access` returns; `of=0` there means even the
  no-tail clone is not the callee (trust only the acw_* rows).  `ac_cf`
  of=**0** (`ac_cf:2:1:1:100:0:0x8000000100000000:c0000000:`) — the allow.
* The capability rows: `acw_hw`/`acw_hx` = `{e:'nofd'}` on Air (the deny);
  `acw_tw` = `md=0` on Air vs `md=1` + a real ino on Guava (window.ACW.s) —
  THE Air-vs-Guava capability discriminator.  The F9 fix (gqsysval009): the
  pre sentinels C[145], so a denied stat reads the SENTINEL and the verdict
  books md 1/0 — never the AB fill (the old payload decoded the fill
  0x61002000210061 as st1).  Watch the NEW
  `ucstrTextClone`-over-UT_CHUNK_A combination (the failure signature is
  `ck2=0`/of0 unchanged; a crash in the clone is not excluded).
* `hs1`/`ur1` `K` bounded (the open burst ~28 with the a!-fill, vs the
  measured 49111/81688), `nm` > 0, and `hs2`/`ur2` `nc` = nm (every match
  closed).
* `hs2` `b0` bytes differing across bursts; `ur2` bytes changing across runs.
* The stat rows' NaN-hole path (one unwritten T2 element) — offline-mocked;
  a device confirmation is still open (CHECK).

### The access rows: REBUILT (RESEARCH.md §4.4.1 — the F3 resolution)

* **CONFIRMED by disassembly: the containing shape's ac rows were VACUOUS.**
  Every site-A store of `_access`'s w0 at `ut+0x28` is IMMEDIATELY
  overwritten by `_utext_getNativeIndex`'s pf+0x40 dispatch:
  `ucstrTextAccess`'s negative-index branch STORES 0 into the sink
  (`18f53d9f0: str w9,[x0,#0x28]`, x9=0).  Both `_access` results (0 and
  −1) are > NIL, so the access call ALWAYS runs and always writes 0 —
  **`of=0xffffffff` was unreachable in that shape**, the six shipped rows'
  `of=0` carried no information, `ac_hw`'s 0 was NOT anomalous, and
  `ac_dn`/`ac_xv` could never disambiguate (their −1 would be
  washed to 0 too).  The 2/2 no-wedge was a stability result, not a
  return-channel result.  (The "walk wash only raises chunkOffset" claim
  in the original review message was wrong — `18f53d9f0`.)
* **`first()` is the only no-tail site-A entry** (`0x18f54cf68: mov x1,#0;
  bl _utext_setNativeIndex; mov w0,#0; retab`): `segments[Symbol
  .iterator]()` clones the RBBI (the plant is inherited) and `ubrk_first`
  fires site A with **x1 = 0 = F_OK**, then returns — nothing overwrites
  the sink.  The clone row is F_OK-only by construction: a mode cannot be
  chosen through this channel, so W_OK/R_OK/X_OK move to the pivot `_open`
  capability rows below (the fd is durable evidence, the flags are fully
  controlled through the pivot's x1, and the sandbox applies to the open).
* **`map_offset="access"` was the right no-wedge answer but a dead
  readback**: the short-circuit (access answers FALSE=0 for the garbage
  x1) made the row complete 2/2 — a stability result, not a return-channel
  result.  Do not ship a return-value row in the containing shape.
* **The clone rows' lean verdict** (`tag,gate,ck,ck2,of0,of,ofq,nil,xe`):
  the containing rows' 22-field verdict put the clone row 2156/2080 B over
  the 2048 cap; the lean 9-field verdict fits (2000/2004 B) with the
  fields that carry the clone's evidence.  `ck2` = 1/2 names which clone
  UText form was found; `ck2=0` means `of` is meaningless this pass.  The
  clone's `hd` read is guarded (`if(u2)`) — the old form threw out of the
  row when the clone UText was not found.
* **The clone runs the REAL `ucstrTextClone` over a `UT_CHUNK_A`-armed
  UText** (the euid clone used the real chunk) — a NEW combination: run on
  Guava first; a clone failure should surface as `ck2=0`/of0 unchanged,
  but a crash in the clone is not excluded.
* **The capability rows' verdicts**: `{e:'nofd'}` = the open DENIED — a
  successful probe of the denial (the judge renders it PASS* and CHAIN
  COMPLETED still books); a found fd = ALLOWED with the descriptor named.
  `acw_tw` is the only writer: create → stat (ino ≠ sentinel) → unlink;
  the open burst's fds are leaked BY DESIGN (one run, Guava only — the
  scan+close chain cannot fit the 2048-B cap; sys.mkstemp/rename do the
  guarded full chain).  `O_EXEC = 0x40000000` is
  from XNU's fcntl.h (no local header artifact): decode `acw_hx` only as
  allowed/denied, not as an errno.

## 2. The slot rows (both 24A437 tables: A19 Pro = Air, vPhone Guava)

Added to both 24A437 tables in `native-call/offsets.json`.
All DERIVED, anchored, except `_openat` (MEASURED in the 24A437 scan, and
unusable — §4):

**REGEN FRAGILITY (RESEARCH.md §4.4.1 — do not lose this).** Development-only
`offsets.json` regeneration tooling is not shipped in this release. If you
regenerate the file with development tooling, preserve the
`vPhone Guava|24A437` table and the Air `_mkstemp`/`_writev` rows (backfilled
from the Guava table, whose 24A437 cache is byte-identical).
`test_offsets.py` pins both 24A437 tables: the 15 syscall rows + the Guava
`_geteuid` row + the Air backfills.  The Guava table also gained `_geteuid`
(the Air row verbatim, DERIVED on the same anchor) — the pre-existing gap that
made a Guava-side euid render unresolvable:

* libsqlite3 `__AUTH` (slot = the 24A446 cell, delta 0; qword family
  `0x8020…`): `_access 0x1e84fc2d8`, `_getcwd 0x1e84fc2f0`,
  `_fchmod 0x1e84fc3f8`, `_unlink 0x1e84fc428`, `_mkdir 0x1e84fc458`,
  `_rmdir 0x1e84fc470`, `_fchown 0x1e84fc488`, `_readlink 0x1e84fc518`
* libsystem_containermanager `__AUTH` (slot = 24A446 − 0x3ff0; family
  `0x8010…`): `_getuid 0x271421dd8`, `_getgid 0x271421dc0`,
  `_getegid 0x271421db8`, `_geteuid2 0x271421db0` (the second euid cell),
  `_chmod 0x271421f50`, `_rename 0x271422140`, `_openat 0x2714220d8`
  (MEASURED, recorded with the no-row caveat)

Deliberately NOT added: `_mmap/_munmap` (no usable call shape), `_opendir/
_readdir` (no passable DIR*), `_umask/_symlink/_chown/_pread/_ftruncate/
_fcntl` (no planned row; `_fcntl/_pread/_ftruncate` have MEASURED cells in
the 24A437 scan if ever needed).

## 2b. The interactive API — `window.sys`

Mounted by the glue's `mountSys()` right after the gate + NCX (`__pg.g=1`);
also exposed as `window.NCSYS` and `__nc.mountSys()` (idempotent, for the
Inspector/eval).  Every call plants the proven row shape on a FRESH
Segmenter iterator (one bounded 27-28-step site-N burst), fires, and reads
back through JS ELEMENTS — no heal, nothing touches XA-8, so it is safe on
the held page POST-RESTORE (where the ROWS' heal would destroy Barr);
write64Any's P2 retarget is coherent there.  Fail-safe: every call returns
a decoded object or `{e:...}` — never throws into the caller.

```js
window.sys.help()   // the doc object (every call family + the blocked list)
window.sys.status() // {S, tb, pf, h, b, slots[24 on 24A437], bad[], tmp}
window.sys.geteuid() / getuid() / getgid() / getegid()   // -> number (501)
window.sys.id()     // -> {_geteuid: 501, _getuid: 501, ...} in one call
window.sys.stat64(path)  // -> {mode:"0o100644", modeHex, size, uid, gid,
                         //     ino, birth, mtime, birthIso, mtimeIso, nlink}
                         //     direct <=15B / pivot-staged longer; T2 element
                         //     readback; {e:absent} when the sentinel survives
window.sys.lstat64(path) // -> the same object (the ls1 cell; == stat64 on
                         //     a non-link)
window.sys.fstat64(fd)   // -> the same object
window.sys.getcwd()      // -> "..." (pivot, buf h+0x300 size 0x400)
window.sys.access(path, 0) // -> {of, ck2, decoded} via clone-first first()
                           //     (the ONLY no-tail site-A entry; x1 pinned
                           //     to F_OK).  mode!=0 -> {e:mode}
window.sys.probe(path, flags, opts) // -> {denied, fd, fds, nm, ino} — a
                           // real open(2) capability probe (W_OK=0x1000001,
                           // O_EXEC=0x41000000); EVERY burst fd returned;
                           // closed unless opts.keep; {e:absent} when the
                           // open produced no file (honest ENOENT)
window.sys.open(path, flags)   // keep variant; O_CREAT/O_TRUNC refused
                               // without opts.create AND a container-tmp path
window.sys.close(fd)           // -> {closed} verified by fstat
window.sys.read(fd, n)         // -> {bytes, hex, offs} — n SAMPLED bytes
                               // (x2=1: one captured byte per ~27-burst at
                               // offset cum(K)-1; the contiguous content is
                               // not reachable through this rung)
window.sys.write(fd, str)      // -> {n}; fd>=3 only (the stdio guard)
window.sys.lseek(fd, delta)    // -> {n}; SEEK_CUR, delta>=0 (a negative
                               // qword is a NaN double the primitives refuse)
window.sys.readlink(path)      // -> {linked, ch, byte} — the 1-BYTE probe
                               // (the rung pins x2=1, RESEARCH.md §4.4.2): ONE
                               // target byte, not the full target; a
                               // surviving sentinel = {linked:false} (a dir
                               // answers EINVAL)
window.sys.writev(fd, str)     // -> {ok, wrote, size, n} — THE write
                               // capability (the sandbox allows writev where
                               // the plain write is DENIED on Air); the
                               // iovec {base,len} staged at h+0x400, the
                               // string at h+0x500, iovcnt=1 = the rung's x2
                               // pin exactly; OWNED fds only; <= 256 B
                               // (clamped, booked); verified through the
                               // fstat size delta
window.sys.mkstemp(tmpl?)      // -> {fd, path, fds, closed} — the kernel
                               // RENDERS the XXXXXX suffix into the staged
                               // buffer (the readback IS the name), then
                               // stat64 + fd-scan 3..40 by ino, keep m[0]
                               // (OWNED), close m[1..].  Default template
                               // <tmpRoot>/ncmkXXXXXX; {e:notmp} before a
                               // tmp is discovered; {e:unrendered, denied}
                               // = the Air refusal (the template survives)
window.sys.mkdtemp(tmpl?)      // -> {path} — the same render, no fd (the
                               // _mkdtemp cell: RESEARCH.md §4.4.2 MEASURED
                               // 0x2714220a8->0x187f2091c for 24A437 too)
window.sys.rename(from, to)    // -> {ok, before, after} — BOTH ends
                               // guarded to the container tmp; the
                               // destination must NOT exist (rename would
                               // silently replace it); verified by the
                               // stat pair; x0 = the staged from (h+0x200),
                               // x1 = the staged to (h+0x300)
window.sys.fchmod(fd, mode)    // -> {ok, mode, n} — OWNED fds only;
                               // mode 0 refused (a zero store is dropped);
                               // verified through the CURRENT fstat mode
window.sys.ftruncate(fd, len)  // -> {ok, size, n} — OWNED fds only (the
                               // _ftruncate cell: RESEARCH.md §4.4.2 MEASURED
                               // 0x1e84fc338->0x237eff354); len 0 refused
                               // (ftruncate-to-0 is unreachable in this
                               // shape); verified through fstat.size.  The
                               // sandbox DENIES ftruncate on Air: {ok:false}
                               // there is the denial reading
window.sys.urandom(n<=64)      // -> {hex, bytes, offs} — entropy samples
window.sys.hosts(maxOps<=96)   // -> {size, ino, samples:[{off,ch}]}
window.sys.unlink/rmdir(path), .mkdir(path, mode), .chmod(path, mode)
                               // GUARDED: {e:guard} outside the PluginKit
                               // container tmp; stat-verified before/after
window.sys.repair()            // -> the resolver defuse pass (the hold
                               // keeper's entry; window.defuseResolvers)
```

Reliability contract (`tests/test_nc125_stress.js` stress battery —
all repeated x2..x5): R1 idempotence (stat/lstat/cwd/readlink/id twice =
the same answer; urandom/hosts book the SHAPE), R2 clean state (five
open/read/lseek/write/close cycles + five probes + three mkstemp cycles
leave the kernel fd table EMPTY; rename there-and-back restores the fs
exactly), R3 every failure is a `{e:...}` VALUE with the documented code
(guard/fd/x1zero/slot/absent/notmp/tmpl/mode/len), R4 all 30 guard-escape
attempts (`../`, `.`, the tmp ROOT, an embedded NUL, an outside prefix, a
look-alike prefix x 5 mutators) refuse BEFORE any plant (zero kernel
bursts), R5 zero-drop awareness (lseek 0 books skipped, fchmod/ftruncate 0
refuse with the note), R6 fill order (the prep-zeroing fires AFTER fresh's
fill: a poisoned buffer still decodes the exact cwd), R7 the burst budget
(a 40-call mixed workload books ~2 kernel bursts/call — no runaway).

Blocked (not exposed; RESEARCH.md §§4.4.1, 4.4.2):
`openat` (x2 pinned O_WRONLY), `mmap/munmap` (x3..x5 uncontrolled),
`opendir/readdir` (the 32-bit DIR* sink), `pread` (the offset is x3; the
cell IS MEASURED 0x1e84fc380->0x237ef81d8 -- recorded, no capture),
`fcntl` (site N DISCARDS the callee return -- no channel for F_GETFL;
F_SETFL's arg is x2, not aimable; the cell is MEASURED and recorded),
`fchown` (the gid is x2 -- the plant cannot aim it), `getentropy/getpid`
(no IA slot -- urandom serves entropy), `dup2/dup3/pipe/socket/spawn` (no
IA cell -- RESEARCH.md §4.4.2 re-confirmed).  `dup`'s return is discarded by
the rung (no sink) -- not exposed.

The SANDBOX (RESEARCH.md §4.4.2): the allow list has writev/pread/readlink/
lstat/fcntl/openat/getdirentries64 but NOT the plain write/ftruncate/
rename/mkdir/rmdir/unlink/chmod/chown -- so on AIR the mutators and
ms1/rn1/ftruncate book DENIALS (the discriminators) while writev/readlink/
lstat SUCCEED.  That asymmetry is the finding: `sys.writev` is THE write
primitive on a stock Air, `sys.write` the Guava-only one.

The ROWS' SR6 batch is `ls1` (lstat64: the sq-slab cell proof, ino ==
rc4_ls0's), `rd1` (readlink: the 1-BYTE probe -- the rung pins x2=1, the
chunkNativeLimit claim was WRONG per RESEARCH.md §4.4.2; /etc is a symlink:
the byte 'p' expected on a stock iOS), `ms1` (mkstemp: the kernel renders
the name INTO the staged buffer -- the readback is the answer; the fd is
leaked BY DESIGN, one per run, the cap cannot afford the close chain --
`sys.mkstemp` does the full chain) and `rn1` (rename a->b inside
/private/tmp, stat/unlink/re-stat).

The F3 record: the containing-shape ac rows (ac_fk/ac_hr/ac_hw/ac_tw/
ac_dn/ac_xv) were VACUOUS — every site-A store of
`_access`'s w0 is immediately overwritten by `ucstrTextAccess`'s
negative-index branch storing 0 (`18f53d9f0`), so `of=0xffffffff` was
unreachable and the four Guava `of=0` carried no information.  They are
REMOVED; `ac_cf`/`ac_cfd` (clone-first) + the `acw_*` capability rows are
the replacement.

## 3. The rw builders — NOT in the default page

`sitea.build_rw(table, tmp)` renders three write rows (`wq1` create→stat→
unlink→stat, `wq2` mkdir 0755→stat→rmdir→stat, `wq3` create→chmod 0644→stat
mode 81a4→unlink→stat), ~1913–2026 B, all observed by the sentinel rule (a
failed stat writes nothing, so the buffer still holding RW_SENT —
`0x314131413141`, ~5e13, never a real inode — IS "absent").  They take the
appex container tmp **as an argument**, validate it (must be
`/private/var/mobile/Containers/Data/PluginKitPlugin/<UUID>/tmp` — the only
writable path, RESEARCH.md §4.4.3 Q3; anything else raises) and are wired into
nothing by default: the tmp path is only known after `cw` runs on a device,
and writes are only honest inside that proven directory.  To use: run the
page once, read `nc/cw`, then render a one-off page with
`build_rw(table, <the discovered tmp>)` appended to `build_rows`.  The two
stat buffers are non-overlapping (before h+0x480, after h+0x520 — the struct
is 0x90, so the old h+0x500 after-buffer overwrote the before-struct's tail
and INVERTED wq1's exists reading, RESEARCH.md §4.4.1).  `rename` follows
the same recipe (its slot is in the table) and was left out to keep every
row ≤ 2048.

## 4. Blocked, with reasons (RESEARCH.md §4.4.1, all CONFIRMED from the rung)

| goal | verdict | reason |
|---|---|---|
| `_openat` directory descent | **blocked** | the rung pins `x2=1` = O_WRONLY; opening a directory answers EISDIR. No O_RDONLY/O_DIRECTORY path exists |
| full `opendir`/`readdir` | **blocked** | site A sinks only 32 bits of the `DIR*` (`str w0`), so it cannot be passed to `_readdir`; PV discards it. A fake DIR in our buffer is a HYPOTHESIS (needs the `_dirdesc` layout + getdirentries) — Guava-first if ever tried |
| `_mmap` with chosen flags | **blocked** | `x3` (flags) is the pivot's loaded callee qword; `x4/x5` are walker residue. Unusable, and possibly surprising — do not arm |
| `_munmap` | **blocked** | controllable but only unmaps; a wrong address (the JS heap, the chunk) crashes the renderer. No use without mmap |
| `_readlink` full path | **blocked** | `x2=1` → exactly one byte, no NUL. (The slot is in the table if a 1-byte probe is ever wanted) |
| `_getentropy` directly | **blocked** | no IA slot (DA-key) — served by `ur1/ur2` as a capability instead |
| `_getpid` / `_getppid` | **blocked as calls** | no IA slot; the pid is readable as data (`__current_pid 0x270234008`, INFERRED) |
| raw socket / pipe / dup2 / spawn / setuid / sysctl kern.proc | **blocked** | no IA slot AND no sandbox allow (RESEARCH.md §4.4.2) |

## 4b. The defuse is WINDOW-NATIVE (the gqsysval009 nods fix)

`r39defuseOne` reads `[dp+0x5e8]` (the DocumentScope) through **r39chunk's
bulk slice** (`r39slice` = the pre-materialised `Array.prototype.slice` —
NO `off()`/LIM gate) and writes the zeros through **r39set** (the page's
`write64` — the STANDING window's direct store).  Why: the old per-qword
`r39rd` was (a) LIM-refused in-window (the Document sits ~17 MiB above XA;
`off()` only admits D+64KiB and the FARI pads) and (b) retarget-refused
out-of-window (the Document's +0x5c0..+0x5e0 are scalar fields — no rung's
header is pointer-like) — so EVERY document booked `ds:null, why:nods`
(gqsysval009, x4 docs) and NOTHING was ever zeroed by the defuse.  The
zero-double drop (RESEARCH.md §4.1.5) applies to the RETARGETED
store only — the standing window's `write64` lands zeros (measured: sh2's
48 readback-verified zero patches).  The `r39tw` temp-window dance is gone
(the defuse writes NO `ds+0x20` — the stuck-m_shadowRoot=HDR hazard is
retired with it; a static check pins that).  The keeper's `/defuse` record
now books `rbf`/`census`/`dp`/`rt` (the derivation route: 'c' = chunk,
'r' = retarget) — verify with one `sys.repair()` on the held page:
expect `cleared>=3, rbf=0, census:{res,eqR,badauth}` on Guava.

## 5. Wire/compat notes

* The proven five-row prefix is byte-identical; `nc/done` now reports the
  row count (23). Every added row flushes before the next runs, so a wedge
  in a late row never loses earlier verdicts.
* `row_fcall` rows now lead their verdict with the tag (hs/ur/cw/wq).
* `nc/sum`/panel decode (ROW_META `dec`): the stat rows print
  `mode=0o100644(reg)`, the ISO stamps verbatim, euid-family rows the
  `w0` pair, hs1 `ino` decimal.
* The vPhone harness command stays ≤ 2048 B (2015 B) — the shorthand NCX
  export + the byte-compacted helpers were verified behavior-identical.

## 6. Test surface (all offline)

`native-call/test_offsets.py` (the 15 slot rows per table, encoding + slab
relations + provenance anchors), `test_gate_analysis.py` (row order, dec
specs), `test_rows.py`, `test_ui.py` (canned verdicts for all 19 rows,
beacon order, panel meaning lines), `test_target_gate.py`, `test_v3.py`
(the element readback + the guard-modelled node run),
`tests/test_nc122_statfix.js` (43), `tests/test_nc122_rows.js` (133: page
order, per-row structure, fail-closed gates, the hs/ur/ac/cw contracts,
META), `tests/test_nc121_term.js` (50), plus the older suites.
