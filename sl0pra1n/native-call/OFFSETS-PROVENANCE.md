# OFFSETS-PROVENANCE — where every row in `offsets.json` comes from

`offsets.json` is data, and data without provenance is a rumour. This file
records, per `(chip, build)` table, **which build**, **which input**, **when**,
and **a hash** — enough to redo the measurement from scratch on a fast host.

Three rules the tables live by:

1. A table is keyed on `(chip family, BuildVersion)`, never on the model alone.
2. A model id is listed in `models` **only** when its own cache was scanned and
   the slots matched bit-for-bit. `resolve(..., strict=True)` refuses anything
   else, so a 17e on a build we did not measure cannot silently borrow one.
3. `MEASURED` = read out of an extracted dyld shared cache. `DERIVED` =
   arithmetic on measured rows. `UNAVAILABLE` = named, with the reason.

**Support surface (the policy, in one paragraph).** *Supported: iOS 27.0 and
27.0.1. Candidate: 27.1 (`24A94425`, the Duo's first and only 27.1-era release).
Reference-only: 26.6.1 (`23G83`, the frozen 17e) and 27.2.1 (`24B156`).*
The two reference builds are not targets — we do not have the bugs to reach
either — so their rows are data we can read, never a build we claim to work on.
The candidate row is the middle case: a measured table for a build outside the
series whose platform facts the advisories do not contradict (§10), which is a
hypothesis until a roll proves it — promoting it to `supported` is a product
decision, not a data one.  Each table carries
`support: "supported" | "candidate" | "reference-unreachable"`, and
`offsets.SUPPORTED` / `offsets.CANDIDATES` are derived from the real model→build
map carried in `offsets.json` (originally fetched from `api.ipsw.me` on
2026-12-14) rather than written as literals.

Everything below is **static**: no device, no page, no renderer. A cache address
is a *detection* table row, not a claim that the slot is readable from
WebContent (`RESEARCH.md §4.1.1` still governs that).

---

## 1. At a glance

| table | chip | build | support | models listed | how it was measured |
|---|---|---|---|---|---|
| `A19 Pro\|24A446` | A19 Pro | 27.0.1 / `24A446` | supported | `iPhone18,1`, `18,2`, `18,4` | existing rows (18,2 + 18,4) from `RESEARCH.md` §4.1.1; **18,1 verified 2026-12-14** by scanning its own cache |
| `A19 Pro\|24A437` | A19 Pro | 27.0 / `24A437` | supported | `iPhone18,4`, `18,2`, `18,1` | `RESEARCH.md` §4.1.1; **18,2/18,1 measured 2026-12-18** (§13: 49/51 symbols + pivot reproducible from the saved scans; `_kpersona_*` stays DERIVED/unmeasured) |
| `A19\|23G83` | A19 | 26.6.1 / `23G83` | **reference-unreachable** | `iPhone18,5` (17e) | **new**, 2026-12-14: iPhone18,5 IPSW → dyld cache → slot census |
| `A19\|24A446` | A19 | 27.0.1 / `24A446` | supported | `iPhone18,5` (17e), `18,3` | **new**, 2026-12-14: 17e's own 24A446 cache; slot-identical to `A19 Pro\|24A446`; **18,3 measured 2026-12-18** (§13) |
| `A20\|24A446` | A20 | 27.0.1 / `24A446` | supported | `iPhone19,2` (18 Pro Max), `19,3`, `19,7` | **new**, 2026-12-14: each body's own 24A446 cache, all three scanned (§5) |
| `A20\|24A94425` | A20 | 27.1 / `24A94425` | **candidate** | `iPhone19,4` (Duo) | **new**, 2026-12-14: the Duo's own 27.1 cache (§9) |
| `A20\|24B156` | A20 | 27.2.1 / `24B156` | **reference-unreachable** | `iPhone19,2`, `19,3`, `19,7` | `RESEARCH.md` §4.1.1 (shared archive); the 27 census rows re-measured 2026-12-18 (§13) |
| `A20\|24A437` | A20 | 27.0 / `24A437` | supported | `iPhone19,3`, `19,2` | **new**, 2026-12-18 (§13): the 19,3 cache + the 19,2 alias (157/157) |
| `A19\|24A437` | A19 | 27.0 / `24A437` | supported | `iPhone18,5` | **new**, 2026-12-18 (§13): the 18,5 cache; 48 rows measured, 3 by cache-identity (A19 ≡ A19 Pro, 47/47) |
| `A19 Pro\|23G83` | A19 Pro | 26.6.1 / `23G83` | **reference-unreachable** | `iPhone18,2` | **new**, 2026-12-18 (§13): reference table, pivot key IA (the log records key=0; qword high half 0x8020), `_write` at producer+0x3f8 |
| `A19\|24B156` | A19 | 27.2.1 / `24B156` | **reference-unreachable** | `iPhone18,5` | **new**, 2026-12-18 (§13): reference table, producer base `0x276d275a8` (the §4.3 correction) |
| `vPhone Lemon\|24A446` | vPhone Lemon | 27.0.1 / `24A446` | supported | `iPhone99,11` | `RESEARCH.md §4.1.8` + `RESEARCH.md §4.1.1` |
| `vPhone Guava\|24A437` | vPhone Guava | 27.0 / `24A437` | supported | `iPhone99,11` | `RESEARCH.md §4.1.6` guest `.54`/`.25` byte-identical to the Air's cache |
| `vPhone Olive\|24A446` | vPhone Olive | 27.0.1 / `24A446` | supported | `iPad17,1` | `RESEARCH.md §4.1.7` (`.25` only; 5 slots) |

`26.6.2` / `23G90` still has no table for `iPhone18,5` (see §6) —
`resolve("iPhone18,5", "26.6.2")` raises instead of reusing 23G83, and the A19
builds that *were* measured are separate tables rather than a patched delta.

### 1.1 Two rows added for the `_writev` ladder (2026-12-14)

`_opendir` (`0x27143cb48 → 0x187f05714`) and `_filesec_init`
(`0x27143ca48 → 0x187f35cb0`) were added to the `vPhone Lemon\|24A446` table for
the T8 pointer-leak rows (`RESEARCH.md §4.1.4`).  Both are **MEASURED**
from the guest's own `.54` pull (`RESEARCH.md §4.1.3` lists the same
figures), and both are plain
`auth=1, key=IA, div=0` entries in the same `__AUTH` seam slab as `_writev`.

The same pass confirmed the table on a **second** vPhone of the same model:
Grapes (`iPhone99,11`, 27.0.1 / `24A446`) pulled `.54.dylddata`
`sha256 afb697e5…feff03` and `.25.dylddata` `sha256 f0016c6f…b1e272`, both
**byte-identical** to Lemon's.  The `vPhone Lemon` key therefore covers Grapes
by measurement, not by assumption; the VM's own re-lay was re-located in its own
bytes (slab `0x27143c7f0`, `_writev` cell `0x408`) rather than inferred.

---

## 2. Rebuild and verification

The committed `native-call/offsets.json` is the canonical table set. Offset
regeneration is development-only provenance tooling and is not included in
this minimal release; the data invariants, support surface, and pinned values
are verified offline by the shipped test suite:

```sh
python3 native-call/test_offsets.py     # 179 checks; also collectable by pytest as test_suite()
```

`offsets.json` carries `support`, `build_map` and `build_versions`, so every
table has a ProductVersion and a support flag. The table generator refuses to
emit a table whose build is not in that map.

The scanner scripts used for the new tables are self-contained and tracked in
`native-call/device-offsets/` (`studio-ref/slotcensus.py`,
`studio-ref/pivotfind*.py`, `studio-ref/emittab*.py`,
`broadcensus_rmdir.py`, plus the saved scans/tables under `studio-ref/`,
`a20/`, `specs/`; see `native-call/device-offsets/README.md`). They load the
sibling `slotcensus.py` and need no external scratch paths. §7 lists what each
does.

---

## 3. iPhone18,1 — verification of an inherited family table

**Question.** The `A19 Pro|24A446` table was measured on `iPhone18,2` and
independently on `iPhone18,4`; `iPhone18,1` (17 Pro) was only assumed to be the
same silicon family.

**Input.** iPhone18,1 `27.0.1` / `24A446` restore image, `api.ipsw.me` metadata:

| field | value |
|---|---|
| URL | `https://updates.cdn-apple.com/2026FallFCS/8451c50e-8b6f-4f5c-94c2-81469528464e/iPhone18,1_27.0.1_24A446_Restore.ipsw` |
| size | 12 725 905 286 B (CDN `Content-Length` matched exactly) |
| IPSW sha256 | `7ee7aaa896ef257e26aa54edb2a4ac7f6f6e8e5c20279b124bee38b809c2a6a5` (matches `api.ipsw.me`) |
| downloaded | 2026-12-14 08:42Z |
| extracted | `ipsw extract --dyld --dyld-arch arm64e` → 82 files, 6.8 G |

**Cache identity (MEASURED).** main-cache `uuid` (`header+0x58`) =
`533efcd8-3bef-3380-9f3f-bd83bb0fe8c3`; 105 mappings, 4 696 images; subcaches
`.25/.54/.77` (the same numbering the iPhone18,2/18,4 27.x caches use).

| file | size | sha256 |
|---|---|---|
| `dyld_shared_cache_arm64e` | 786 432 | `8d1d9625c5eae26233e28d8b05d98152d7332712aff29848b9fe70949e7924c8` |
| `.25.dylddata` | 231 194 624 | `4bdc7adfba791207f186d11538366c019ebb4419abf9959ec342a166c14cf2f1` |
| `.54.dylddata` | 226 328 576 | `e60cf2f93941a4977e04d43c94811c877c787e39e26d11f7ef52c93c12a05a0f` |

**Result — bit-identical to the inherited table.** All 7 fd-consumer slots, all
18 fd-producer slots and the pivot slot agree in address, qword and target with
`A19 Pro|24A446`; segment bases agree too:

| item | iPhone18,1 | inherited table |
|---|---|---|
| `libsqlite3 __AUTH` (`/usr/lib/libsqlite3.dylib`) | `0x1e84fc280` | `0x1e84fc280` |
| `libsystem_containermanager __AUTH` (producer base) | `0x271425d80` | `0x271425d80` |
| `libsystem_kernel __TEXT` | `0x237ef8000` | `0x237ef8000` |
| pivot | slot `0x1eb3a9358` → `0x1a35342a8` | same |

So `iPhone18,1` was **added to `models`** of that table; it is now `MEASURED`,
not `UNVERIFIED`, and `resolve("iPhone18,1", "24A446")` no longer raises.

---

## 4. iPhone18,5 (17e) — the A19 tables

### 4.1 The 26.6.1 build (`23G83`) — the one the frozen 17e runs

**Why this build first.** The 17e unit in question cannot be updated, and
`RESEARCH.md §1.1.4` records **iOS 26.6.1** as the target of record for
it (the build number was unknown there; it is `23G83`). `23G83` is therefore
the build this table is for, and the only one measured.

**Input.** iPhone18,5 `26.6.1` / `23G83` restore image:

| field | value |
|---|---|
| URL | `https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-73050/DE636DB6-94E8-4B51-9925-6D7BA82DA935/iPhone18,5_26.6.1_23G83_Restore.ipsw` |
| size | 11 156 499 434 B (matched) |
| IPSW sha256 | `cd7b94a92e6e9f28f590452ebc0cb016fbf6f39394adfc48003320103f301354` (matches `api.ipsw.me`) |
| downloaded | 2026-12-14 08:42Z |
| extracted | `ipsw extract --dyld --dyld-arch arm64e` → 86 files, 5.8 G |

**Cache identity (MEASURED).** main-cache uuid =
`5e5460c0-3b32-3635-b0df-29392543cbdc`; 106 mappings, 4 313 images.
**The subcache numbering is different**: on this cache the fd-consumer slab, the
fd-producer slab *and* the pivot all live in **`.33.dylddata`**, not in the
`.25/.54` pair the 27.x caches use. Nothing may assume a subcache index — locate
data by address or by parsing each subcache's own mapping table.

| file | size | sha256 |
|---|---|---|
| `dyld_shared_cache_arm64e` | 622 592 | `79ca16185a89d7c0967ebd50efd510f95cb011c84fd789eeaff51b0a67da5b03` |
| `.33.dylddata` | 228 360 192 | `315662ee366a916a51bf281df0218fed2d87b43406e95f42a3f183147fc81d5a` |

**Result (MEASURED).** segment bases: `libsqlite3 __AUTH = 0x1edad6280`,
`libsystem_containermanager __AUTH = 0x1ee51e508`,
`libsystem_kernel __TEXT = 0x232d9b000`.

| symbol | slot | qword | target |
|---|---|---|---|
| `_stat64` | `0x1edad6308` | `0x80200000b2da182c` | `0x232da182c` |
| `_fstat64` | `0x1edad6320` | `0x80200000b2d9c3d4` | `0x232d9c3d4` |
| `_read` | `0x1edad6368` | `0x80200000b2da0ed0` | `0x232da0ed0` |
| `_lstat64` | `0x1edad6530` | `0x80200000b2da160c` | `0x232da160c` |
| `_close` | `0x1ee51e6d8` | `0x80100000b2d9c2d8` | `0x232d9c2d8` |
| `_dup` | `0x1ee51e700` | `0x80100000b2da2224` | `0x232da2224` |
| `_lseek` | `0x1ee51e800` | `0x80100000b2d9c3a4` | `0x232d9c3a4` |
| `_open` | `0x1ee51e840` | `0x80100000b2da1748` | `0x232da1748` |
| `_write` | `0x1ee51e900` | `0x80100000b2da0028` | `0x232da0028` |
| `pivot` | `0x1f0bb6b20` | `0x80200000228d78d4` | `0x1a28d78d4` |

Every slot is key IA, addrDiv 0, diversity 0, and every qword satisfies the
auth-rebase invariant `bit63=1, bit62=0, low32 == target - 0x180000000`
(`offsets.self_check`).

**Two findings that differ from the A19 Pro tables.**

* *Consumer layout:* identical — `_fstat64 +0x18`, `_read +0x60`,
  `_lstat64 +0x228` from `_stat64`; `_stat64` is `+0x88` from `__AUTH`.
* *Producer layout:* **`_write`/`_writev` sit 8 bytes earlier** —
  `_write = _close + 0x228`, not `+0x230` (everything else matches:
  `_dup +0x28`, `_fcntl +0x50`, `_fstat64 +0xb8`, `_lseek +0x128`,
  `_lstat64 +0x130`, `_open +0x168`, `_read +0x198`, `_stat64 +0x208`).
  That is measured, so the table declares it as `layout_deltas: {"_write":
  "0x228"}` and `prims.check_layout()` uses the declared value instead of the
  family default. Do not apply the A19 Pro relative layout to a `23G83` cache.

**How the pivot was identified.** The 24-byte body
`030040a9 7f081fd6 7f2303d5 fa67bba9 f85f01a9 f65702a9` (`ldp x3,x0,[x0] ;
braaz x3 ; pacibsp …`) occurs exactly once in WebCore `__TEXT`
(`/System/Library/PrivateFrameworks/WebCore.framework/WebCore`, base
`0x19ffc8000`) at `0x1a28d78d4`, and exactly one chained-fixup auth slot in a
non-executable mapping points at it: `0x1f0bb6b20`. The **symbol name is not
recoverable from this cache** — its WebCore symtab carries only 58 symbols — so
pivot identity rests on the byte-identical body plus the unique referring slot.
(On the 24A446 caches the same body is at `0x1a35342a8`/`0x1a353425c` and the
symtab names it.)

---

### 4.2 …and the same model on 27.0.1 (`24A446`)

Same recipe, iPhone18,5 `27.0.1` / `24A446`:

| field | value |
|---|---|
| URL | `https://updates.cdn-apple.com/2026FallFCS/dad095d6-083a-4ff2-a2be-29503e316461/iPhone18,5_27.0.1_24A446_Restore.ipsw` |
| size | 12 479 913 333 B (matched) |
| IPSW sha256 | `defadf7bede8ff1de677c97cad34708d17e9124e77cbb4e26d259d714f147feb` (matches `api.ipsw.me`) |
| downloaded | 2026-12-14 08:56Z |
| extracted | 80 files, 6.7 G; uuid `bca7fc78-5f5f-3312-a895-a5aa52abbe99`; 103 mappings, 4 693 images; `.25/.54/.75` numbering |
| `dyld_shared_cache_arm64e` | 786 432 B, sha256 `ad605fea82f1019f080c6ab2be9f12d1d25ec5b2d4aec631cb26f1f8beca9163` |
| `.25.dylddata` | 231 194 624 B, sha256 `ac8f8a58316c3f37f98546e5c9ba657e7ca26e8eb406ba0536dddcf03133307d` |
| `.54.dylddata` | 226 328 576 B, sha256 `01ed8dca006d04a6a136ae4fda912031080682b82e34b04a1f88757b7e8fc388` |

**Result.** At build `24A446` the A19 17e cache is **slot-, target- and
qword-identical to the A19 Pro table**: `libsqlite3 __AUTH = 0x1e84fc280`,
producer base `0x271425d80`, `libsystem_kernel __TEXT = 0x237ef8000`, pivot
`0x1eb3a9358 -> 0x1a35342a8` — all ten slots equal, and the producer layout is
the family one (`_write = _close + 0x230`). So the `-8` drift in §4.1 is a
**26.6.1 (23G83)** property, not an A19 property. The rows are still filed under
chip `A19` so a future A19 build cannot silently inherit A19 Pro numbers.

## 5. A20 on 27.0.1 (`24A446`) — the 18 Pro Max on the build we support

**Why this table exists.** `A20|24B156` is **27.2.1**, and we have no primitives
that reach 27.2.1: it is reference data, not a target. The A20 devices *do* ship
27.0 / 27.0.1, with the same build ids as the A19 phones (`24A437` / `24A446` — a
build id is per release, not per SoC), and on 27.0.1 they ship **per-model**
images (`iPhone19,2_27.0.1_24A446_Restore.ipsw`), unlike 27.2.1, which ships one
shared `iPhone19,2,iPhone19,3,iPhone19,7` image. So `iPhone19,2` was measured on
its own `24A446` cache. api.ipsw.me names `iPhone19,2` “iPhone 18 Pro”; the
brief calls the same identifier the 18 Pro Max — same body either way.

**Input.** iPhone19,2 `27.0.1` / `24A446` restore image:

| field | value |
|---|---|
| URL | `https://updates.cdn-apple.com/2026FallFCS/8cd333d4-1025-4e89-99a2-1373d2b5bfcb/iPhone19,2_27.0.1_24A446_Restore.ipsw` |
| size | 12 761 486 095 B (matched) |
| IPSW sha256 | `53310afbc73d3868f6db19a92be3ef7c8ac6150ac200143e6b4385e4aa7a9c41` (verified with `shasum -a 256`, matches `api.ipsw.me`) |
| downloaded | 2026-12-14 |
| extracted | `ipsw extract --dyld --dyld-arch arm64e` → 80 files, 6.7 G |

**Cache identity (MEASURED).** main-cache `uuid` (`header+0x58`) =
`e3efe40e-caa4-3671-a50e-e5d2abe16fa7`; 103 mappings, 4 696 images. This cache
uses the `dyld_shared_cache_arm64e_x1` / `…_x1.NN.dylddata` naming (three
`.dylddata` files), not the bare `.25/.54/.77` suffixes of the A19 Pro caches —
so locate data by address, never by subcache index.

| file | size | sha256 |
|---|---|---|
| `dyld_shared_cache_arm64e_x1` | 786 432 | `248509da4a447abeb1d2a184340a15dd7bae2984b813f1c2654f14b40b91107e` |
| `.25.dylddata` | 235 438 080 | `c3e938c71d82104c1c5ede794dae0f4e60d99e04de151e22b05fbd71064c2723` |
| `.54.dylddata` | 231 915 520 | `5404d88f9e34c77ae4619c7871cd8fa22bf5a8be8b9979cf7f58703fede92d69` |

**Result (MEASURED, `scan_1902.json`).** segment bases:
`libsqlite3 __AUTH = 0x1e8738280`, `libsystem_containermanager __AUTH = 0x271868e00`,
`libsystem_kernel __TEXT = 0x235d44000`.

| symbol | slot | qword | target |
|---|---|---|---|
| `_stat64` | `0x1e8738308` | `0x80200000b5d4a74c` | `0x235d4a74c` |
| `_fstat64` | `0x1e8738320` | `0x80200000b5d453a4` | `0x235d453a4` |
| `_read` | `0x1e8738368` | `0x80200000b5d49df0` | `0x235d49df0` |
| `_lstat64` | `0x1e8738530` | `0x80200000b5d4a52c` | `0x235d4a52c` |
| `_close` | `0x271868fd0` | `0x80100000b5d452a8` | `0x235d452a8` |
| `_dup` | `0x271868ff8` | `0x80100000b5d4b100` | `0x235d4b100` |
| `_lseek` | `0x2718690f8` | `0x80100000b5d45374` | `0x235d45374` |
| `_open` | `0x271869138` | `0x80100000b5d4a668` | `0x235d4a668` |
| `_write` | `0x271869200` | `0x80100000b5d48f4c` | `0x235d48f4c` |
| `pivot` | `0x1eb6d8da0` | `0x80300000234c6bb8` | `0x1a34c6bb8` |

Every slot is key IA, addrDiv 0, diversity 0, `_write = _close + 0x230` (family
producer layout), and every qword satisfies the auth-rebase invariant. The pivot
is the byte-identical `030040a9 7f081fd6 …` body in WebCore `__TEXT`
(`0x1a34c6bb8`), with exactly one auth slot referring to it.

**Do not reuse this for A19.** Same build id, different cache: every A20 address
differs from `A19 Pro|24A446` (producer `0x271868e00` vs `0x271425d80`, pivot
`0x1eb6d8da0` vs `0x1eb3a9358`). The A20 rows live under chip `A20` for exactly
that reason.

**The other two bodies (measured, not inherited).** `iPhone19,3` and
`iPhone19,7` also ship 27.0.1 / `24A446` (their own restore images, same build
id) and were scanned the same way, each from its own extracted cache:

| model | IPSW sha256 | scan | result |
|---|---|---|---|
| `iPhone19,3` | `1339cc2ac6a6e906…` (12 882 879 515 B) | saved 1903 scan | all 10 slots, targets, qwords, producer **identical** to `iPhone19,2` |
| `iPhone19,7` | `746192a9b7ba1271…` (12 728 434 807 B) | saved 1907 scan | all 10 slots, targets, qwords, producer **identical** to `iPhone19,2` |

All three caches share the same `.25.dylddata` bytes (sha256
`c3e938c71d82104c…`); only the main-cache header (and so its uuid) differs per
body. They are listed in `models` of `A20|24A446` on the strength of those two
separate scans — equality that was measured, not assumed. Their `24B156`
(27.2.1) rows stay reference-only.

## 6. Gaps (honest)

| model | chip | status | what is missing |
|---|---|---|---|
| `iPhone19,7` on **27.0 / `24A437`** | A20 | **expected alias, unmeasured** | its own 24A437 cache was not pulled. `iPhone19,2` was measured 157/157 identical to `iPhone19,3`, and 19,7's 24A446/24B156 scans equal 19,3's, so the alias is expected — but `A20\|24A437` lists only `iPhone19,2`/`19,3`, so `resolve("iPhone19,7", "24A437")` raises under strict. |
| `iPhone18,3` on **27.0 / `24A437`** | A19 | **expected alias, unmeasured** | the 17's 24A437 cache was not pulled. Its 24A446 cache was measured 25/25 against 18,5's, so the same argument extends to the new `A19\|24A437` — but that table lists `iPhone18,5` only, and strict refuses the sibling. |
| `iPhone18,5` on **26.6.2 / `23G90`** | A19 | **no table** | a `23G90` IPSW was not downloaded; the 23G83 numbers must not be reused (build ≠ build: 24A437 vs 24A446 already moved a slab by `-0x3FF0`). `resolve` raises for it. |
| `iPhone19,4` (Duo) | A20 | **table measured on 27.1 only** | its first release is 27.1 (`24A94425`); **27.0.x: no shipping build.** §9 added the measured row with `support: candidate` — it is *not* a supported target until a roll on 27.1 says so. Own archive builds: `24B91020` = 27.2 and `24B91034` = 27.2.1 (2026-11-09, still signed) — **no tables**, and neither is in the support series. |
| `A19 Pro\|24B156` (17 Pro Max, 27.2.1) | A19 Pro | **no table** | only the A19 24B156 table was emitted (§13). RESEARCH.md §4.4.4 records that all 9 overlapping rows match the local 18,2 24B156 cache, so extending it needs that cache's `_mkstemp`/`_writev` + the pivot (measured `0x1e4608388 -> 0x1a34c9c6c`) and the producer base `0x276d275a8`. |
| `vPhone Olive\|24A446` producer slab | vPhone Olive | **UNAVAILABLE** | Olive's `.54.dylddata` was never pulled, so `producer` and the producer slots (`_open`/`_close`/`_dup`/`_lseek`/`_write`/`_mkstemp`/`_writev`) have no address. Re-derive with `kiascan` from Olive's own `.54`; do not carry another device's slab. |
| A20 `24B156` main-cache uuid | A20 | **still UNAVAILABLE** | the cache was deleted after the 2026-12-13 census; re-extract from the 24B156 IPSW to get it. The slots themselves are unaffected (they came from the TSV). |
| on-device readability of any `.54`/producer slab on A19 | — | **UNVERIFIED** | static only; `RESEARCH.md §4.1.1` still applies (`.54` is readable-but-unproven). |

---

## 7. Method, so it can be redone

Per build: `ipsw extract --dyld --dyld-arch arm64e -o out <IPSW>` on a macOS
arm64 host (the tool handles the SystemOS cryptex/AEA). The tools below are
tracked under `native-call/device-offsets/` (with the saved scans in
`studio-ref/`, `a20/`, `specs/`; the scanner lives in
`studio-ref/slotcensus.py`). Then, against the extracted directory:

1. **`slotcensus.py <dir> <out.json>`** — parse every
   `dyld_shared_cache_arm64e*` header (`mappingOffset`@0x10, `mappingCount`@0x14,
   `imagesOffset`@0x1C0, `imagesCount`@0x1C4) → mapping table + image array;
   resolve `_stat64/_fstat64/_read/_lstat64/_close/_dup/_lseek/_open/_write/…`
   from each image's own `LC_SYMTAB`; scan every **non-executable** mapping for
   chained-fixup qwords (auth rebase `bit63=1,bit62=0`;
   plain rebase `bit63=0,bit62=0`) whose target is one of those symbols;
   attribute each hit to `(subcache, prot, owning image, owning segment)`.
2. **`pivotfind.py <dir> --image WebCore`** — find the 8-byte
   `ldp x3,x0,[x0] ; braaz x3` body in WebCore `__TEXT`, then the single
   aligned auth-rebase slot (in a non-exec mapping) whose low32 points at it.
3. **`emittab.py <dir> <scan.json> --pivot-* --chip .. --build .. --models ..`**
   — emit the `offsets.json` table, refusing unless the consumer/producer
   relative layout holds, every qword is auth-rebase with the right low32, and
   every slot is key IA / addrDiv 0 / div 0.

Validation used before trusting any of it: run 1 + 3 against the already-known
`24A446` iPhone18,4 cache and require the output to equal the committed
`A19 Pro|24A446` table exactly. It does (all 10 slots, targets, qwords,
`producer = 0x271425d80`).

---

## 8. Downloads of this pass (each hashed before extraction)

| model | version / build | bytes | sha256 | when |
|---|---|---|---|---|
| iPhone18,1 | 27.0.1 / 24A446 | 12 725 905 286 | `7ee7aaa8…c2a6a5` | 2026-12-14 |
| iPhone18,5 | 26.6.1 / 23G83 | 11 156 499 434 | `cd7b94a9…301354` | 2026-12-14 |
| iPhone18,5 | 27.0.1 / 24A446 | 12 479 913 333 | `defadf7b…f147feb` | 2026-12-14 |
| iPhone19,2 | 27.0.1 / 24A446 | 12 761 486 095 | `53310afb…7a9c41` | 2026-12-14 |
| iPhone19,3 | 27.0.1 / 24A446 | 12 882 879 515 | `1339cc2a…6a6e906` | 2026-12-14 |
| iPhone19,7 | 27.0.1 / 24A446 | 12 728 434 807 | `746192a9…7ba1271` | 2026-12-14 |
| iPhone19,4 | 27.1 / 24A94425 | 12 724 731 538 | `58fbfda8…cc0a782e` | 2026-12-14 |

The IPSWs were deleted after extraction; the hashes above and the per-cache
hashes in §3/§4 are what reproduce them (rebuild the URL from
`api.ipsw.me/v4/device/<model>?type=ipsw`, which also carries the same sha256).

---

## 9. iPhone19,4 (Duo) on 27.1 (`24A94425`) — the candidate row

**Why this row exists.** `iPhone19,4` has **no 27.0.x release at all**: its first
shipping build is 27.1. Under a policy of "supported = 27.0/27.0.1" the Duo
therefore has no supported build to measure — and no table at all, so
`resolve("iPhone19,4", ...)` raised. This section measures the only build it
actually ships within reach of the series, and labels it honestly.

**The three builds the Duo has** (`api.ipsw.me/v4/device/iPhone19,4`, fetched
2026-12-14 — the build map in `offsets.json` already carried these, and this
pass re-checked them):

| version | build | released | signed | note |
|---|---|---|---|---|
| 27.1 | `24A94425` | 2026-10-22 | no | **this section** — the Duo's first release |
| 27.2 | `24B91020` | 2026-10-26 | no | no table; outside the series |
| 27.2.1 | `24B91034` | 2026-11-09 | yes | no table; outside the series |

`24B91034` / `24B91020` are **27.2.1 / 27.2**, not 27.1.x: 27.1 has exactly one
build for this model.

**Input.** `iPhone19,4` `27.1` / `24A94425` restore image:

| field | value |
|---|---|
| URL | `https://updates.cdn-apple.com/2026FallFCS/3f41a447-d8a6-48ae-83ae-056a64f57fd4/iPhone19,4_27.1_24A94425_Restore.ipsw` |
| size | 12 724 731 538 B (matched `api.ipsw.me` exactly) |
| IPSW sha256 | `58fbfda85615e90221136d55288f64c9f41386510f8cd77feb8c9d20cc0a782e` (verified with `shasum -a 256`) |
| downloaded / extracted | 2026-12-14 |
| extracted | `ipsw extract --dyld --dyld-arch arm64e` → 80 files |

**Cache identity (MEASURED).** main-cache `uuid` (`header+0x58`) =
`9aa9efeb-a633-3cec-b98d-f4598c0dd0bf`; 103 mappings, **4 702 images**
(24A446 on iPhone19,2: 4 696). Naming is the `dyld_shared_cache_arm64e_x1` /
`…_x1.NN.dylddata` scheme, as on 24A446.

| file | sha256 |
|---|---|
| `dyld_shared_cache_arm64e_x1` | `46e7c73a1a52074e3369d993b37f3c907a552f6b9d47219d24b0e176c901a528` |
| `.25.dylddata` | `8f2680095e08042e337e716a3799b792b1233b0627f4dfb51f48a53401f72bc1` |
| `.54.dylddata` | `a91ae78d562b5eb6c78b91cd8e32b8c87a3d736566b3f5229123963075f0a687` |

Both `.dylddata` hashes differ from 24A446's (`c3e938c7…` / `5404d88f…`), so
27.1 is **not** a relocated copy of 27.0.1's cache: the data changed too. Some of
that is model-specific (19,4 vs 19,2), which is exactly why the numbers below
were measured on the Duo's own cache and not derived from the 18 Pro's row.

**Result (MEASURED, `scan_194.json`, 28 target addresses / 157 hits).** segment
bases: `libsqlite3 __AUTH = 0x1e86cfdc0`,
`libsystem_containermanager __AUTH = 0x2718e5140`,
`libsystem_kernel __TEXT = 0x236652000`.

| symbol | slot | qword | target |
|---|---|---|---|
| `_stat64` | `0x1e86cfe48` | `0x80200000b665874c` | `0x23665874c` |
| `_fstat64` | `0x1e86cfe60` | `0x80200000b66533a4` | `0x2366533a4` |
| `_read` | `0x1e86cfea8` | `0x80200000b6657df0` | `0x236657df0` |
| `_lstat64` | `0x1e86d0070` | `0x80200000b665852c` | `0x23665852c` |
| `_close` | `0x2718e5310` | `0x80100000b66532a8` | `0x2366532a8` |
| `_dup` | `0x2718e5338` | `0x80100000b6659100` | `0x236659100` |
| `_lseek` | `0x2718e5438` | `0x80100000b6653374` | `0x236653374` |
| `_open` | `0x2718e5478` | `0x80100000b6658668` | `0x236658668` |
| `_write` | `0x2718e5540` | `0x80100000b6656f4c` | `0x236656f4c` |
| `pivot` | `0x1eb654e80` | `0x80300000234d262c` | `0x1a34d262c` |

The pivot is the byte-identical `030040a9 7f081fd6 fea7c1da …` body in WebCore
`__TEXT` (`0x1a34d262c`, +0xba74 vs 24A446) with exactly one auth slot pointing
at it. Every slot is key IA / addrDiv 0 / diversity 0 and every qword is
auth-rebase with `low32 == target - 0x180000000`; `emittab.py` refused to emit
until all of that held, and the consumer/producer **relative layouts are the
family invariant, unchanged**: `_fstat64 +0x18`, `_read +0x60`, `_lstat64
+0x228`, `_dup +0x28`, `_lseek +0x128`, `_open +0x168`, `_write +0x230`.

**Slot deltas vs `A20|24A446` (27.0.1).** Not one address survived: this is a
relocation plus a real build delta, and reusing the 24A446 row would have read
the wrong memory. The deltas are uniform per slab, which is why the relative
layout above still holds:

| what | delta |
|---|---|
| all four consumer slots (`libsqlite3 __AUTH`) | `-0x684c0` |
| all five producer slots (`containermanager __AUTH`) | `+0x7c340` |
| `pivot` slot | `-0x83f20` |
| kernel `__TEXT` targets (`_stat64`…`_write`) | `+0x90e000` |
| `pivot` target (WebCore `__TEXT`) | `+0xba74` |

**The images themselves changed size** (`macho_info` on both caches): WebCore
`__TEXT` `0x3cad36c → 0x3cb82c4` (**+0xaf58**), JavaScriptCore `0x25ad900 →
0x25aece0` (**+0x13e0**), WebKit `0x17efd1c → 0x17f48d4` (**+0x55b8**). A 44 KB
growth in WebCore is not a rebuild; it is new/changed code. See §10 for what
that does and does not tell us.

**Support flag: `candidate`.** `offsets.json` records
`support: "candidate"`, `os_version: "27.1"`, and the policy block
(the build map in `offsets.json`) names `candidates: ["27.1"]`. Consequences, all
covered by `test_offsets.py`:

* `resolve("iPhone19,4", "27.1")` → the table, `table.candidate is True`,
  `table.supported is False`;
* `resolve(..., require_supported=True)` **refuses** it, like a reference row;
* `strict=True` still refuses everything without its own measured build —
  `iPhone19,4` on `24A446`, and `iPhone19,2` on `24A94425`, both raise;
* `resolve("iPhone19,4")` with no build now raises (there are two A20-family
  rows to choose from), and `builds_for("iPhone19,4", "27.1") ==
  ["24A94425"]`.

It is **not** promoted to `supported`: nothing on 27.1 has been rolled, and §10
is an argument from public advisories, not an on-device measurement.

---

## 10. Are the chain's bugs on 27.1? (advisory-first)

The honest answer to "are our bugs present on 27.1" cannot come from Apple's
release notes — they never name `TZone`, `isSafeToCollect` or a JSC cell layout.
What the advisories *can* do is bound the answer: they tell us whether 27.1
changed any of the components we depend on, and whether the bugs we lean on were
being *fixed* around then. Nothing below is an on-device measurement.

**What the platform published** (`support.apple.com/en-us/100100`, fetched
2026-12-14):

| release | date | security content |
|---|---|---|
| **iOS 27.1** (iPhone Duo) | 2026-10-23 | *"This update has no published CVE entries."* |
| iOS 27.0.1 | — | *"This update has no published CVE entries."* |
| iOS 27 (149034) | — | 6 web entries, incl. WebKit CVE-2026-84518/84635/64753/86898 |
| iOS 27.2 (149230) | 2026-10-26 | **20 WebKit-family CVEs**, e.g. `CVE-2026-112697` "Processing maliciously crafted web content may lead to arbitrary code execution … use-after-free … WebKit Bugzilla: 322916", `CVE-2026-112659` (type confusion → ADCE, 321982), `CVE-2026-112626` (WebKit JavaScript Bindings UAF → ADCE, 328141), `CVE-2026-112637` (WebKit Canvas UAF → ADCE, 323377) |
| iOS 27.2.1 (149715) | 2026-11-09 | no WebKit component entry at all |

Safari's release notes for **27.1** (`Safari 27.1 Release Notes`) are three
Duo-only items and nothing else: PDF book-pose two-up, the **Device Posture
API** and the **Viewport Segments API**, both behind feature flags. No
JavaScript, CSS, layout, text-extraction, reader or GC entry — the whole
document is ~1 KB. Safari **27.2** adds ~4 KB of resolved issues (forms,
`content` for `::picker-icon`, a `load` event fix, an `AudioContext` fix) — and
still no `content-visibility`, `TextIterator`, `innerText`, collector or article
finder item.

| dependency | what we need | 27.0.1 | 27.1 | evidence |
|---|---|---|---|---|
| **JSC cell layout / `addrof`–`fakeobj` geometry** | JSCell header 16 B, `m_butterfly` @`+8`, `ArrayWithDouble` with a controllable butterfly, a JSCell inside the fake-pointer window, a live 408 B `PointerEvent` JSCell | present | **presumed present, UNVERIFIED** | Safari 27.1 lists no JS/CSS/layout change at all; the dyld table only *relocated* (§9: relative layouts identical), so nothing in our slots moved except VAs. JSC `__TEXT` +0x13e0 says the code did change slightly — that is a retune signal, not a patch signal. Advisories cannot see cell offsets. |
| **416 B resolver / TZone reclaim** | libpas `TZone`, a 416 B `Style::Resolver` bucket, the 408 B `PointerEvent` carrier, and the per-thread deallocation log that only flushes on the 100th append (this is the `carrierSize 408 / resolver 416` beacon) | present | **unknown — the weakest link** | 27.1 published no CVEs and names no allocation change; the 27.2 WebKit CVEs are all UAF/type-confusion/OOB, none allocation-size or allocator related. `TZone` (51 hits) and `DeferredResolution` (19) string tables are still in the 27.1 cache, but size-class membership is not something an advisory — or a string grep — can answer. |
| **`m_isSafeToCollect` GC veto** (`pl/gckill` fold-in) | `Heap::isSafeToCollect()` vetoing collection while our window is open | present | **presumed present** | no GC/collector item in 27.1, 27.2 or 27.2.1. (Safari **27.0** notes do fix "premature garbage collection" bugs — those landed before our supported build, so 27.0.1 and 27.1 both carry the fixed behaviour.) |
| **`content-visibility` / `TextIterator` pruning** (our `cv=1` ballast) | `content-visibility` pruning plus the `TextIterator`/`innerText` walk that produces the ballast | present | **presumed present** | no `content-visibility`, `TextIterator` or `innerText` item in Safari 27.1/27.2/27.2.1; both string sets still in the cache (`TextIterator` 151, `ContentVisibility` 244 on 24A446). |
| **async Reader/translation sampler walk** (`ArticleFinderJSController` → `querySelector`) | article finder driving selector queries on the live DOM, off the main chain | present | **presumed present** | no Reader/article/`SelectorDataList` item in 27.1 or 27.2; `ArticleFinderJSController` (69) and `SelectorDataList` (7) strings present on 24A446. |

**Static cross-check (string census, both caches, same pattern set).** A
frequency count of the names the chain depends on is a cheap check that the
*mechanism* survived the 27.1 rebuild -- it proves presence, not layout:

| symbol / string | 24A446 (27.0.1) | 24A94425 (27.1) |
|---|---|---|
| `pas_thread_local_cache_flush_deallocation_log` | 1 | 1 |
| `TZone` | 51 | 51 |
| `DeferredResolution` | 19 | 19 |
| `Style::Resolver` | 21 | 21 |
| `PointerEvent` | 523 | 523 |
| `TextIterator` | 151 | 151 |
| `ContentVisibility` | 244 | **267** |
| `content-visibility` | 2 | 2 |
| `ArticleFinder` / `ArticleFinderJSController` | 145 / 69 | 145 / 69 |
| `SelectorDataList` | 7 | 7 |

The libpas deallocation-log entry point is still there, the 416-class
`Style::Resolver` name count is unchanged, and the JSC / WebCore / reader names
we lean on are unchanged; only `ContentVisibility` grew (+23 strings, consistent
with the +0xaf58 WebCore `__TEXT` growth). That is evidence the bugs' *code
paths* still exist on 27.1 -- it says nothing about the 416-byte bucket or the
JSC cell offsets, which is why the section ends at "one roll".

**Reading of it.** 27.1 contains **no published security fixes at all**, and the
20 WebKit CVEs Apple published four days later (27.2) were therefore still open
on 27.1. Nothing suggests our platform facts were *patched* on 27.1; if anything
27.1 carries extra 27.2-era bugs. The real 27.1 risk is not "were we fixed out"
but "did the layout move": the JSC/allocator geometry is a 27.0.1 measurement,
the 27.1 cache demonstrably differs, and only a roll can close that gap.

**Can the chain run on 27.1 as-is?**

* **Offsets: no** — every slot moved by tens of megabytes (§9); the 24A446 row
  would read the wrong cache addresses and the first masked-qword gate on
  `_stat64` would fail before anything else. §9's table fixes exactly this.
* **Page: it runs, but on a silent fallback** — `detectBuild()` in the chain
  page has profiles for `27.0.1`, `27.0` and `26.6` only; an unknown key (27.1)
  falls back to the **27.0.1 profile** (`PointerEvent` 408 / resolver 416) and
  logs `unknown build`, with `known:false`, `profileKey:null` in the beacon. So
  the page neither refuses nor verifies — it *assumes* the 27.0.1 geometry.
* **What breaks first:** with §9's table in place, the first thing that can fail
  is the **416 B TZone reclaim** — if libpas moved the size class or the dealloc
  log's flush point, `R` never returns to the bucket and the reclaim lands
  nowhere (silently, no crash: the poisoned carrier just is not ours). Offsets
  and the JSC geometry are measurable in-page; the allocator bucket is the one
  fact we cannot see statically.
* **Cheapest on-device check: one roll.** Serve the existing page to the Duo on
  27.1 (let the UA decide, or `?os=27.1`) and read three beacon fields:
  `known`/`profileKey` (expect `false`/`null` — that is the fallback, by
  design), the `_stat64` gate rung (this is the only thing §9 changes; with the
  right table it passes, with 24A446 it fails), and the reclaim line — whether
  the 416 spray actually lands on the freed `Style::Resolver`. One roll
  separates "offsets wrong" from "allocator moved" from "geometry moved".
* **Operational caveat:** 27.1 is **not signed** any more, so a Duo cannot be
  *restored* to it. This check only runs on a Duo that is already on 27.1.

---

## 11. The 12-slot surface, 2026-12-14 (post-pass)

`offsets.json` now carries the full file-I/O surface on every hardware table
(and on both vPhone rows that have a `.54` pull):

```
_stat64 _fstat64 _read _lstat64 _close _dup _lseek _mkstemp _open _write _writev pivot
```

The tables were distilled with ten; `_mkstemp` and `_writev` were added
add-only to `offsets.json`, with the per-table audit and derivation rules in
`OFFSETS-SLOT-AUDIT.md`. In short:

* **MEASURED** on `A19 Pro|24A446` (24A446 iPhone18,2 cache: qword at the seam
  cell + the cache's own `LC_SYMTAB`), `A19|24A446` (the 17e's own 24A446 cache
  is slot/target/qword-identical, §4.2) and `A20|24B156` (24B156 iPhone19,7,
  §3.3; reconfirmed on the iPhone18,2 24B156 cache). `A19 Pro|24A437` was
  already backfilled from the byte-identical Guava 24A437 cache.
* **DERIVED** `_writev` on `A19|23G83`, `A20|24A446`, `A20|24A94425`:
  `slot = _write + 0x08`, `target = _dup + 0x88`, both relations measured in
  every on-disk seat (six seats, three builds, two SoC families).
* **UNAVAILABLE target** `_mkstemp` on those same three builds: the slot is
  `_open − 0x10` (cell `0x328`) but `libsystem_c` is laid out per
  (SoC family, build) — the 24B156 pair proves it (`0x187e8c254` on A19 Pro vs
  `0x187cf8e40` on A20) — so the target is left null, with the reason in
  `unavailable`, rather than guessed. Finishing them is one cache scan each; the
  commands are in `OFFSETS-SLOT-AUDIT.md` §5 — **done 2026-12-15, see §12.**
* `vPhone Olive|24A446` is still the one table that cannot be completed: its
  `.54.dylddata` was never pulled, so the producer base and all producer slots
  (including both new ones) are unaddressable. See `OFFSETS-SLOT-AUDIT.md` §4.

`prims.PRODUCER_LAYOUT` now also checks the two new slots (`+0x158`, `+0x238`);
`A19|23G83` declares `layout_deltas: {"_write": "0x228", "_writev": "0x230"}`
for its measured −8 fs drift. `test_offsets.py` asserts the surface on every
table, the two relations on the derived rows, and that a null target always
carries an `unavailable` reason and no qword.

---

## 12. The three slot-only `_mkstemp` rows, closed (2026-12-15)

§11 left `_mkstemp`'s target/qword null on `A19|23G83`, `A20|24A446` and
`A20|24A94425`, because `libsystem_c` is laid out per (SoC family, build) and
those three caches were not on the Linux host. Each build's cache had in fact
been extracted on 2026-12-14 (`out/<BUILD>__<MODEL>`), so this pass only had
to scan them: static, read-only, no device, no new download and no new
extraction. The scanner is tracked at
`native-call/device-offsets/studio-ref/slotcensus.py`; the saved regression scan
`scan_1902_r2.json` is in `native-call/device-offsets/studio-ref/`. The
`23G83`/`24A94425` r2 scans named in the table above were not among the saved
scratch artifacts, so re-scan those caches with the commands in §7/§12 (the
`_mkstemp` rows are pinned by value in `test_offsets.py`).

**Scanner.** `slotcensus.py` exactly as in `OFFSETS-SLOT-AUDIT.md` §5, with one
bug fix in the LINKEDIT-file selection. The old heuristic took the first
subcache whose `LC_SYMTAB` offsets fit and whose string table *head* looked
printable; on the 26.6.1 layout that picked a wrong subcache and
`libsystem_c` resolved to **9** symbols instead of 1290 — which is why the
23G83 scan of 2026-12-14 had no `_mkstemp` target at all. The fix scores every
candidate subcache by how many of its symbol entries parse to a real printable
name and keeps the best. Regression: the fixed scanner reproduces
`scan_1902.json` and `scan_194.json` **hit-for-hit** (157 hits each, same
symbols, slots, qwords, targets, kinds and PAC fields).

**Inputs (each cache pinned by its main-cache `uuid`, each IPSW by the sha256
in §8).**

| build / seat | cache | main-cache `uuid` | IPSW sha256 | scan |
|---|---|---|---|---|
| `23G83` / iPhone18,5 | `out/23G83__iPhone18,5` | `5e5460c0-3b32-3635-b0df-29392543cbdc` | `cd7b94a9…301354` | not saved (re-scan per §7) |
| `24A446` / iPhone19,2 | `out/24A446__iPhone19,2/24A446__iPhone19,2` | `e3efe40e-caa4-3671-a50e-e5d2abe16fa7` | `53310afb…7a9c41` | `scan_1902_r2.json` |
| `24A94425` / iPhone19,4 | `out/24A94425__iPhone19,4/24A94425__iPhone19,4` | `9aa9efeb-a633-3cec-b98d-f4598c0dd0bf` | `58fbfda8…cc0a782e` | not saved (re-scan per §7) |

The `24A446` and `24A94425` caches re-hash to the same `.25`/`.54.dylddata`
sha256s already published in §5 and §9; the 23G83 cache's `uuid` is the one in
§4.1. So these are the same caches those sections measured, not fresh pulls.

**Result — `_mkstemp` is MEASURED on all three (slot / target / qword).**

| table | slot | target | qword |
|---|---|---|---|
| `A19|23G83` | `0x1ee51e830` | `0x18f074ccc` | `0x801000000f074ccc` |
| `A20|24A446` | `0x271869128` | `0x187d82e40` | `0x8010000007d82e40` |
| `A20|24A94425` | `0x2718e5468` | `0x187e2ce40` | `0x8010000007e2ce40` |

Every row obeys the auth-rebase encoding
(`qword = (0x8010 << 48) | (target − 0x180000000)`) and the family seam cell
(`slot = producer + 0x328`), and every target lands inside that cache's
`libsystem_c __TEXT`: `0x18f064000+0x7f600`, `0x187d6d000+0x807f4`,
`0x187e17000+0x807f4`.

**What the measurement settles.** §3's claim that the `_mkstemp` target cannot
be carried across SoC families or builds stands — these three values are three
different addresses, on the three different caches. But the *slot* relation
(`_open − 0x10`) was already right in all three seats: the derived slot equals
the measured slot to the byte, so the only thing that changed is that the
target is no longer null. `_writev` on these tables stays DERIVED (the
six-seat `libsystem_kernel` adjacency) — this pass did not touch it.

**Repo changes.** The three rows live in `native-call/offsets.json` (scan
file, cache, uuid, IPSW sha256, slot/target/qword in the saved scans); the
seam cell and auth-rebase encoding checks keep them MEASURED with no
`unavailable` entry. `test_offsets.py` asserts the three rows
by value and that `emit`/`marker.build`/`sitea.build` now gate `_mkstemp`
instead of refusing it ("no target recorded").

---

## §5. 24A437 `_geteuid` (DERIVED): the arithmetic, corrected — and what is *not* proven

*2026-12-16, offline only. Research: `RESEARCH.md §1.6.2`.*

Two things in this row's provenance string were wrong and are now fixed here
and in `offsets.json`:

1. **The delta.** `target 0x237efdb18 = 0x237ef7000 + 0x6b18`, not `+0x17b18`.
   (The 24A446 stub at `0x237efeb18` is `0x237ef8000 + 0x6b18`, i.e. the same
   in-image offset on the earlier build; the old text had lost the `0x1` of the
   24A446 *base* into the offset.) `test_gate_analysis.py` pins it.
2. **"Confirmed live on the Air ... by the RC4/euid row" was not true.** No Air
   roll has ever passed `nc/notb` (`RESEARCH.md §1.6.1`), so the
   `euid` row has never run on 24A437 and nothing about it has been confirmed
   there. The row stays `DERIVED`; what confirms it is the glue's stub gate
   (`nc/glue`: the 8 bytes at the masked slot must be
   `0xd4001001d2800330`, the `mov x16,#0x19 ; svc #0x80 ; ret` stub) and then
   the `nc/euid` row itself, both on a roll that gets past the gate.

The slot (`0x1e84fc4a0`) is unchanged: it is the libsqlite3 `__AUTH` import cell
whose seven measured neighbours on 24A437 are cell-identical to 24A446.

**The new static value the glue needs for the slide.** `airpage.PF_STATIC`
carries the UText `pFuncs` address per build so the glue can turn a live cache
pointer into the per-boot shared-cache slide `S_live`. 24A446's is MEASURED
(`0x1ea09d830`, `RESEARCH.md §4.1.5`); no 24A437 cache has
ever been dumped offline, so 24A437's is **DERIVED** as that value `-0x1000`
(the uniform build shift every anchored 24A437 row shows, including this
section's `_geteuid` neighbours). It is only ever a *proposal*: the glue
requires `(read64Any(slot + S) & 0x7fffffffffff) == target + S` before it plants
anything, and it beacons the live `pf` either way, so one roll settles the
24A437 value for good.

---

## 13. The IPSW pull pass (2026-12-18; RESEARCH.md §4.4.4) — four tables, three census sets, four aliases

The selective dyld-cache pulls and their verdicts are recorded in
`RESEARCH.md §4.4.4`; the scan JSONs and the emitted specs are tracked
in `native-call/device-offsets/` (`studio-ref/`, `a20/`, `specs/`, plus the
scanner/emitter scripts and `README.md`). This pass applied them **add-only**
to the committed `offsets.json` using development-only tooling (not included
in this release); the resulting tables are verified by `test_offsets.py`.

| addition | what was applied |
|---|---|
| aliases (`models`) | `A19 Pro\|24A437` += `iPhone18,2`, `iPhone18,1` (key-0 IA surface 25/25 vs the Air; 49/51 symbols + pivot reproducible from the saved scans -- the `_kpersona_*` pair has no saved artifact and stays DERIVED); `A19\|24A446` += `iPhone18,3` (25/25 vs 18,5); `A20\|24A437` lists `iPhone19,2` (157/157 raw hits) |
| new tables | `A20\|24A437` (39 rows, all measured), `A19\|24A437` (51 rows: 49 measured + 2 cache-identity), `A19 Pro\|23G83` (reference; 41 measured + one DERIVED slot-only `_mkstemp`, explicitly marked), `A19\|24B156` (reference; 49 rows) |
| census rows | the 27 A20 rows on `A20\|24A446`, `A20\|24A437` and `A20\|24B156` — **per-build targets**: on 24B156 the containermanager get-* block reordered *within* the slab (`_geteuid2/_getegid/_getgid/_getuid` at `0x2775697b0..d8`), so the census-cell+`d_cm` rule is wrong for exactly those four cells |
| versions | `A19 Pro`: `26.6.1 → 23G83`; `A19`: `27.2.1 → 24B156` (the reference tables stay reachable by version, then flagged `reference-unreachable`) |

No row was invented for an unmeasured pair: in particular **no A20 slot-only
row** was added (every A20 row carries a measured target). The remaining gaps
are §6's first two rows (`iPhone19,7`/`iPhone18,3` on 24A437), the Duo archives
(`24B91020`/`24B91034`), `A19 Pro|24B156` and Olive's `.54`.

---

## 14. Audit follow-up (2026-12-18): the add-only contract is now enforced

An independent audit of the IPSW pull pass (RESEARCH.md §4.4.4) commit found three regressions in
pre-existing data that the test suite did not catch: Lemon `_filesec_init` was
dropped, Lemon `_mkstemp` had been re-emitted with Guava's qword (which violates
the auth-rebase invariant), and `vPhone Guava`'s version entry was lost; several
pre-existing provenance strings had also been rewritten.  All are restored to
the pre-pass values and the rule is now mechanical:

* The add-only contract check diffs `offsets.json` against a saved baseline
  snapshot from before the IPSW pull pass (RESEARCH.md §4.4.4) and fails on
  ANY removed or changed pre-existing value; new tables/rows/keys and grown
  lists (`models`) are the only permitted differences. The checker is
  development-only tooling and is not shipped.
* `test_offsets.py` runs that check when the development-only helper is
  present, plus three generic invariants the audit showed were missing: every
  recorded qword must satisfy the auth-rebase encoding, `versions` must cover
  every emitted table, and Lemon's `_filesec_init` / `_mkstemp` row and
  Guava's version are pinned by value.

Traceability corrections in the same pass: `A19|24A437._rmdir` is MEASURED
(exact key-0 hit in `broad_24A437_1805.json`), while `_kpersona_get` /
`_kpersona_getpath` are in NO saved scan artifact -- they stay DERIVED and say
so (the report's point-read was on deleted caches).  `A19 Pro|23G83`'s
`_mkstemp` is a DERIVED slot-only row, explicitly "NOT MEASURED" (the spec has
no such row), and its pivot note now matches the log (`key=0`, key IA; the
qword high half 0x8020 is not the chained-fixup key).  The remaining gaps are
unchanged (§6).
