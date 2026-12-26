# offsets.json — 12-slot file-I/O surface audit (2026-12-14)

Every table in `offsets.json` must expose the full file-I/O surface:

```
_stat64 _fstat64 _read _lstat64 _close _dup _lseek _mkstemp _open _write _writev pivot
```

This pass adds the two slots that fell out of the original ten-symbol filter —
`_mkstemp` (the only re-openable creator) and `_writev` (the bulk read/write
rung) — to every hardware table, from the strongest source each table allows.
The edit was applied add-only to the shipped `offsets.json`; `test_offsets.py`
enforces the surface and every derivation below.

## 1. Audit

| # | table | before | after | missing before | how the two rows were obtained |
|---|---|---|---|---|---|
| 1 | `A19 Pro\|24A446` | 10 | **12** | `_mkstemp`, `_writev` | **MEASURED** — 24A446 iPhone18,2 cache: qword at the seam cell + that cache's `LC_SYMTAB` (`RESEARCH.md §4.1.1`) |
| 2 | `A19 Pro\|24A437` | 12 | 12 | — | already backfilled from Guava; byte-identical 24A437 cache |
| 3 | `A19\|23G83` | 10 | **12** | `_mkstemp`, `_writev` | `_writev` DERIVED (`_dup + 0x88`); `_mkstemp` **MEASURED** 2026-12-15 — the 23G83 cache scan (slot `0x1ee51e830` → `0x18f074ccc`), see 5.1 |
| 4 | `A19\|24A446` | 10 | **12** | `_mkstemp`, `_writev` | **MEASURED** — the 17e's 24A446 cache is slot/target/qword-identical to A19 Pro (`OFFSETS-PROVENANCE.md` §4.2) |
| 5 | `A20\|24A446` | 10 | **12** | `_mkstemp`, `_writev` | `_writev` DERIVED (`_dup + 0x88`); `_mkstemp` **MEASURED** 2026-12-15 — iPhone19,2's own 24A446 cache (slot `0x271869128` → `0x187d82e40`), see 5.1 |
| 6 | `A20\|24A94425` | 10 | **12** | `_mkstemp`, `_writev` | `_writev` DERIVED (`_dup + 0x88`); `_mkstemp` **MEASURED** 2026-12-15 — the Duo's own 27.1 cache (slot `0x2718e5468` → `0x187e2ce40`), see 5.1 |
| 7 | `A20\|24B156` | 10 | **12** | `_mkstemp`, `_writev` | **MEASURED** — 24B156 iPhone19,7 cache (`RESEARCH.md §4.1.1`), reconfirmed on the iPhone18,2 24B156 cache |
| 8 | `vPhone Lemon\|24A446` | 12 | 12 | — | already complete (+`_opendir`, `_filesec_init`) |
| 9 | `vPhone Guava\|24A437` | 12 | 12 | — | already complete |
| 10 | `vPhone Olive\|24A446` | 5 | 5 | `producer`, `_close`, `_dup`, `_lseek`, `_mkstemp`, `_open`, `_write`, `_writev` | **cannot complete** — see §4 |

All ten tables carry the full surface. Tables 3, 5 and 6 were slot-only for
`_mkstemp` on 2026-12-14 and were closed by measurement on 2026-12-15 (§5.1
below); Olive remains the documented exception.

## 2. The three relations, and why they are safe to derive

The seam table is the `libsystem_containermanager` `__AUTH.__data` producer slab;
a slot is `producer + cell`, and the cell offsets do not move with the build
(`RESEARCH.md §4.1.3` Appendix A lists all 143). For the five builds where an
on-disk cache was scanned, the two additions obey:

| build / seat | `_mkstemp` slot | `_writev` slot | `_writev` target | `_writev − _dup` |
|---|---|---|---|---|
| A19 Pro 24A446 / iPhone18,2 | `0x2714260a8` | `0x271426188` | `0x237eff2c0` | `+0x88` |
| A19 Pro 24A446 / iPhone18,4 | `0x2714260a8` | `0x271426188` | `0x237eff2c0` | `+0x88` |
| A19 Pro 24A437 / iPhone18,4 | `0x2714220b8` | `0x271422198` | `0x237efe2c0` | `+0x88` |
| A19 Pro 24B156 / iPhone18,2 | `0x276d278e8` | `0x276d279c8` | `0x23c5452c0` | `+0x88` |
| A20 24B156 / iPhone19,7 | `0x277569a48` | `0x277569b28` | `0x239aed188` | `+0x88` |
| Guava 24A437 / guest | `0x2714220b8` | `0x271422198` | `0x237efe2c0` | `+0x88` |
| Lemon 24A446 / guest | `0x27143cb18` | `0x27143cbf8` | `0x237eff2c0` | `+0x88` |

* `slot(_mkstemp) = slot(_open) − 0x10` (cell `0x328`; `_open` is cell `0x338`).
* `slot(_writev) = slot(_write) + 0x08` (cell `0x408`; `_write` is cell `0x400`).
  On `23G83` the whole `_write`/`_writev` pair sits 8 bytes earlier (measured,
  `layout_deltas`), so the slot is `producer + 0x400`, still `_write + 0x08`.
* `target(_writev) = target(_dup) + 0x88` — a `libsystem_kernel` adjacency that
  survives build *and* SoC changes (three builds, two SoC families, six seats).

Each derived qword is then generated from the target with the on-disk encoding
(`qword = (0x8010 << 48) | (target − 0x180000000)`), the same rule
`slotcensus.py` decodes and `offsets.self_check()` re-checks.

## 3. Cross-SoC and cross-build transfer is *not* allowed

The 24B156 pair settles this: the same build on A19 Pro and A20 has different
slots **and** different `libsystem_c` targets.

| symbol | A19 Pro 24B156 | A20 24B156 |
|---|---|---|
| `_close` slot | `0x276d27790` | `0x2775698f0` |
| `_mkstemp` target | `0x187e8c254` | `0x187cf8e40` |
| `_writev` target | `0x23c5452c0` | `0x239aed188` |

So `_mkstemp` cannot be carried from `A19 Pro|24A446` to `A20|24A446`, and
`libsystem_c`'s cache VA cannot be computed from the measured rows. That is why
the `_mkstemp` target was left null on builds 3, 5 and 6 on 2026-12-14 instead of
being guessed; each was then measured on its own cache on 2026-12-15 (§5.1), and
the three values really are three different addresses.
(`_writev` is a `libsystem_kernel` function, which is why its `_dup + 0x88`
adjacency does transfer.)

The one legitimate identity is the one already used for `A19 Pro|24A437`:
`A19|24A446` was measured on the 17e's own 24A446 cache and is
slot/target/qword-identical to `A19 Pro|24A446` (`OFFSETS-PROVENANCE.md` §4.2).

## 4. The table that cannot be completed: `vPhone Olive|24A446`

Olive's `.25` consumer slab was measured (`RESEARCH.md §4.1.7`), but:

* its `libsystem_containermanager` `.54` subcache was **never pulled**, so there
  is no `producer` base — every producer slot (`_close`, `_dup`, `_lseek`,
  `_open`, `_write`, and therefore `_mkstemp`/`_writev`) is unaddressable;
* the `.54` re-lay is a VM artifact that does not follow from the `.25` delta
  (`Olive .25 = Lemon .25 − 0x4000` says nothing about `.54`; Lemon's own `.54`
  moved by `+0x16A70`, a different, per-subcache shift).

The table therefore stays at the five measured rows and keeps its `unavailable`
map. Finishing it needs one static pull of the Olive guest's `.54.dylddata`
(no device: read the VM's cache files), then `kiascan`/`slotcensus.py` for the
producer base and the two cells. It is an iPad VM profile, not a hardware
target, so nothing in the hardware surface depends on it.

## 5. Finishing the three slot-only rows (static, offline)

Each needs only its own build's cache; the network URL and sha256 are already in
`OFFSETS-PROVENANCE.md` §8.

```sh
# A20 24A446 (iPhone19,2; sha256 53310afb…) -- also gives iPhone19,3 / 19,7
python3 native-call/device-offsets/studio-ref/slotcensus.py out/24A446__iPhone19,2 scan.json \
        --chip A20 --model iPhone19,2 --build 24A446
# A19 23G83 (iPhone18,5; sha256 cd7b94a9…)
python3 native-call/device-offsets/studio-ref/slotcensus.py out/23G83__iPhone18,5  scan.json \
        --chip A19 --model iPhone18,5 --build 23G83
# A20 24A94425 (iPhone19,4; sha256 58fbfda8…)
python3 native-call/device-offsets/studio-ref/slotcensus.py out/24A94425__iPhone19,4 scan.json \
        --chip A20 --model iPhone19,4 --build 24A94425
```

The scan row for `_mkstemp` in the producer slab (`owner =
/usr/lib/system/libsystem_containermanager.dylib`, `initprot = 3`) carries the
slot, target and qword; paste them in and flip the label to MEASURED. No
arithmetic changes.

### 5.1 Done — 2026-12-15 (three rows MEASURED, no arithmetic changed)

All three caches had already been extracted on 2026-12-14, so this
pass only scanned them (§12 of `OFFSETS-PROVENANCE.md` has the full record):

| table | cache scanned | slot | target | qword |
|---|---|---|---|---|
| `A19|23G83` | `out/23G83__iPhone18,5` | `0x1ee51e830` | `0x18f074ccc` | `0x801000000f074ccc` |
| `A20|24A446` | `out/24A446__iPhone19,2/24A446__iPhone19,2` | `0x271869128` | `0x187d82e40` | `0x8010000007d82e40` |
| `A20|24A94425` | `out/24A94425__iPhone19,4/24A94425__iPhone19,4` | `0x2718e5468` | `0x187e2ce40` | `0x8010000007e2ce40` |

One scanner bug had to be fixed first: `slotcensus.py`'s LINKEDIT-file choice
was first-fit on "the `LC_SYMTAB` offsets fit and the string-table head looks
printable", which on the 26.6.1 (23G83) layout picked the wrong subcache and
resolved `libsystem_c` to 9 symbols instead of 1290 — the reason the 23G83 scan
of 2026-12-14 carried no `_mkstemp` target. The fix scores every candidate by
how many of its symbol entries parse to a real printable name. The fixed
scanner reproduces `scan_1902.json` and `scan_194.json` hit-for-hit (157 hits
each), so the 27.x rows only gained the one new symbol.

Every measured slot equals the previously **derived** slot (`_open − 0x10`, cell
`0x328`) to the byte, so the relations in §2 were right and only the null
targets were filled. `_writev` on all three tables stays DERIVED.

The rows now live in the shipped `offsets.json`; the saved scan rows and the
seam-cell/auth-rebase checks keep them MEASURED with no `unavailable` entry. `emit`/`marker.build`/`sitea.build` gate
`_mkstemp` on all three tables instead of refusing with "no target recorded",
and `test_offsets.py` asserts the values and that refusal is gone.
