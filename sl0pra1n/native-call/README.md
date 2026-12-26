# native-call — device-keyed offsets + the site-N/pivot primitives

This directory is the code half of the native-call census. It answers one
question at runtime — *which dyld-cache slot do I call on this phone?* — and
builds the plant for the proven rung shape around the answer.

Everything here is **static/code only**. Nothing talks to a device unless you
call `detect()`, and `detect()` only reads identifiers (`lockdown info` /
`device.info`). The tables were measured offline from extracted dyld shared
caches; see `RESEARCH.md §4.1.1`.

```
native-call/
  offsets.json        distilled slot set, per (chip, build) and per model
  offsets.py          model -> chip, resolve(), detect(), self_check()
  prims.py            NativeCall: stat64/lstat64/fstat64/read/open/write plans
  airpage.py          the Air's page glue -> nc-native.js (rows + evidence panel)
  sitea.py            site A (`pFuncs+0x48`) arming + the return-sink rows
  emit.py             row rendering (plan -> one page command)
  marker.py           the v3 stat/open marker rows (rc4_*)
  test_offsets.py     offline unit tests (prints PASS/FAIL)
  test_rows.py        row cap/shape checks   test_v3.py  marker decode checks
  test_ui.py          the on-device evidence log panel (Node DOM stub)
  test_quiet_panel.py quiet-window panel checks
  test_target_gate.py target-gate checks     test_gate_analysis.py gate-analysis checks
  README.md           this file
```

Development-only offset provenance/regeneration tooling and saved scans live in
`device-offsets/` where shipped; scripts that regenerate `offsets.json` itself
are not part of this minimal release.

## The on-device evidence log (`airpage.py` -> `nc-native.js`)

`server.py?nc=1` injects one generated script. It wraps `window.beacon`, runs
the five native rows synchronously inside the page's `/pl/arr` call (the beacon
tags/payloads are unchanged), and then builds one static, read-only panel in a
queued task *after* the landing: `CHAIN COMPLETED` / `STOPPED`, the landing
state, the slide/gate, and per row its name, the call, the raw verdict, the
decoded return (`_geteuid() -> 0x1f5 = 501`) and every verdict field as
`hex = decimal`. Nothing is created while the landing task runs, no `<style>`
element is ever appended (inline style attributes only), and the panel is
**opt-in and hidden by default**: `?show=1` builds it, and it is attached only
when the run carries repair proof (`window.__rep.p >= 1`, or the glue's own
verified `window.__pg.g`). There are no buttons, no inputs, no extra timers, no
navigation and no new API: it is a screenshot log.

The attach surface is what the page already has — `window.read64Any` /
`write64Any`, `window.read64` / `write64`, `window.read32` / `readBytes`,
`window.addrof` / `fakeobj`, `window.__fake`, `window.__D`, and
`window.__nc` (`runRow(i)`, `rows`) — called by hand from the Safari Web
Inspector. After the landing only `runRow(0)` (the read-only slot probe) is
unrestricted; `__nc.run()` and `runRow(i>0)` refuse unless
`window.__ncUnsafe = true` is set by hand, because a second heal would retarget
XA-8 and destroy `Barr`. Panel layout, the show/attach design, the Safari steps
and the regeneration/verification commands:
**`RESEARCH.md §1.6.4`** and **`RESEARCH.md §1.6.6`**.

```
python3 native-call/airpage.py --check              # verify nc-native.js is in sync (writes nothing)
python3 native-call/airpage.py --out nc-native.js   # regenerate (iPhone18,4 / 24A437)
python3 native-call/test_ui.py                      # panel self-test (node --check + DOM stub)
```

## Why the table is keyed on (chip, build), not on the model

Two builds that look adjacent move the slot table:

| item | 24A446 | 24A437 | Δ |
|---|---|---|---|
| `libsqlite3 __AUTH` consumers | `0x1e84fc2xx` | `0x1e84fc2xx` | **0** |
| `libsystem_containermanager __AUTH` slab (producer base) | `0x271425d80` | `0x271421d90` | **−0x3FF0** |
| pivot slot | `0x1eb3a9358` | `0x1eb3a9308` | −0x50 |

At the *same* build the table is per SoC family: iPhone18,2 and iPhone18,4 on
24A446 are bit-identical for every slot used here — and so are iPhone18,1 (A19
Pro) and iPhone18,5 (A19) on 24A446, each scanned from its own cache on
2026-12-14. So the key is `(chip family, BuildVersion)`; the carrier of that key
is the model id. Measured equality across two chip names is *evidence*, not a
licence: the A19 rows stay under chip `A19` so a future A19 build cannot
inherit A19 Pro numbers.

## Chip map

| model_id | product | chip | table |
|---|---|---|---|
| `iPhone18,1` | iPhone 17 Pro | A19 Pro | MEASURED 24A446 (27.0.1, **supported**; its own cache, slot-identical to 18,2/18,4) **and** 24A437 (27.0; alias verified 25/25 key-0 surface) |
| `iPhone18,2` | iPhone 17 Pro Max | A19 Pro | MEASURED 24A446 (27.0.1, **supported**) **and** 24A437 (27.0; its own cache: 49/51 symbols + pivot reproducible from the saved scans, the `_kpersona_*` pair stays DERIVED/unmeasured) + 23G83 (26.6.1, reference) |
| `iPhone18,4` | iPhone Air | A19 Pro | MEASURED 24A437 (27.0) **and** 24A446 (27.0.1), both **supported** |
| `iPhone18,5` | iPhone 17e | A19 | MEASURED **24A446 (27.0.1, supported)** and **24A437 (27.0, supported)** on its own caches; **23G83 (26.6.1)** and **24B156 (27.2.1)** reference-unreachable |
| `iPhone18,3` | iPhone 17 | A19 | MEASURED **24A446 (27.0.1, supported)** alias (its own cache, 25/25 key-0 surface vs 18,5); 24A437 expected but **unmeasured** (the cache was not pulled) |
| `iPhone19,2` | iPhone 18 Pro (the brief's 18 Pro Max) | A20 | MEASURED **24A446 (27.0.1, supported)** on its own cache, **24A437 (27.0, supported)** alias (157/157) + **24B156 (27.2.1) reference-unreachable** |
| `iPhone19,3` | iPhone 18 Pro family | A20 | MEASURED **24A446 (27.0.1, supported)** on its own cache **and 24A437 (27.0, supported)** on its own cache; **24B156 (27.2.1) reference-unreachable** |
| `iPhone19,7` | iPhone 18 Pro family | A20 | MEASURED **24A446 (27.0.1, supported)** on its own cache; **24B156 (27.2.1) reference-unreachable**; 24A437 expected alias but **unmeasured** (the cache was not pulled) |
| `iPhone19,4` | iPhone Duo | A20 | MEASURED **24A94425 (27.1, `candidate`)** on its own cache — the Duo's first release; **no 27.0.x build exists** for it, and `24B91020` (27.2) / `24B91034` (27.2.1) have no table |
| `iPhone99,11` | vPhone Lemon | vPhone Lemon | MEASURED 24A446 (27.0.1, supported) |
| `iPad17,1` | vPhone Olive | vPhone Olive | MEASURED `.25`, 24A446 (27.0.1, supported) |

Where each row came from — build, URL, sha256, cache UUID, subcache numbering,
and the gaps — is in `OFFSETS-PROVENANCE.md`.

`resolve()` is strict: it will not hand `iPhone18,3` on 24A437 or `iPhone19,7`
on 24A437 another model's table. `strict=False` is the documented escape hatch
when the family equality is what you want.

## Support surface

**Supported: iOS 27.0 and 27.0.1. Candidate: 27.1 (`24A94425`, the Duo).
Reference-only: 26.6.1 (`23G83`, the frozen 17e) and 27.2.1 (`24B156`).**
Every `(model, build)` row carries
`support: "supported" | "candidate" | "reference-unreachable"`; the two
reference builds are not targets — we do not have the bugs to reach either — so
their rows stay readable but are never presented as the build to work on. The
candidate row is a measured table for 27.1 whose platform facts the public
advisories do not contradict
(`native-call/OFFSETS-PROVENANCE.md` §10), which is a hypothesis until a roll
proves it: `table.candidate` is True, `table.supported` is False, and
`require_supported=True` still refuses it. Promoting it is a product decision.
The build ids are
per model, not per chip: the build map embedded in `offsets.json` (fetched
from `api.ipsw.me` on 2026-12-14) records what each model actually ships, and
`offsets.SUPPORTED` / `offsets.CANDIDATES` are derived from that map rather
than written as literals.

## API

```python
from offsets import resolve, detect, self_check

model, build = detect()          # ("iPhone18,4", "24A437")
table = resolve(model, build)    # SlotTable: dict {symbol: int address}

table["_stat64"]                 # 0x1e84fc308 on iPhone18,2 / 24A446
table["_open"]                   # producer slot from the containermanager slab
table["pivot"]                   # WebCore __AUTH_CONST slot
table.producer                   # producer-slab base, or None (Olive)
table.targets["_stat64"]         # the libsystem_kernel function it must resolve to
table.qwords["_stat64"]          # the on-disk chained-fixup qword
table.label_of("_stat64")        # "MEASURED" | "DERIVED" | "UNAVAILABLE"
table.provenance_of("_stat64")   # the longer note behind the label
table.require("_open")           # raises UnsupportedSymbol with the reason
table.support                    # "supported" | "candidate" | "reference-unreachable"
table.supported                  # bool -- True only for the 27.0.x series
table.candidate                  # bool -- measured 27.1 row, not promoted
table.os_version                 # "27.0.1" (from the build map)
```

Support helpers (the flag is per `(model, build)`, not per chip):

```python
offsets.SUPPORTED                        # ('27.0', '27.0.1') -- all we support
offsets.BUILD_MAP["iPhone19,2"]          # {'27.0': '24A437', '27.0.1': '24A446', '27.2.1': '24B156'}
offsets.version_of("24A446")             # '27.0.1'
offsets.builds_for("iPhone18,5", "27.0.1")  # ['24A446']
offsets.support_of("iPhone19,2", "24B156")  # 'reference-unreachable'
resolve("iPhone19,2", "24B156")          # works: data stays usable
resolve("iPhone19,2", "24B156", require_supported=True)   # OffsetError
resolve("iPhone19,4", "27.1").candidate  # True -- measured, not promoted
resolve("iPhone19,4", "27.1", require_supported=True)     # OffsetError
```

`require_supported=True` is how a caller refuses an unreachable build
deliberately; the default returns the table with `table.supported == False`.
A build that has no measured table at all still raises `OffsetError` under
`strict=True` — support never bypasses the strict model check.

`resolve(model, build=None)` accepts a BuildVersion (`24A446`) or a
ProductVersion (`27.0.1`), and infers the build when the chip has exactly one.
`resolve` raises `OffsetError` for unknown models, missing builds and
unmeasured models.

`detect(source="auto"|"physical"|"vm"|"env")` returns `(model, build)`:

1. `MODEL_ID` / `BUILD` environment overrides (also `PRODUCT_TYPE` /
   `BUILD_VERSION`).
2. Physical device: `pymobiledevice3 lockdown info --json` → `ProductType`,
   `BuildVersion` (falling back to `ProductVersion` → build via the version
   table). Read-only, no pairing side effects.
3. vPhone VM: `vphone-launchpad-cli guest rpc <name> device.info {}` (honours
   `W18_VPHONE_SSH` the same way the vphone backend does). Tolerant of
   `product_type` / `hw_machine` / `model` spellings, with a name fallback
   (`lemon` → `iPhone99,11`, `olive` → `iPad17,1`) because `device.info` is not
   documented to carry the product type.
4. Otherwise `DetectError` with what was tried.

Use `hw.machine` on-device, never `hw.model`: `hw.model` is the board config
(`D23AP`), and `uname -m` only says `arm64e`.

### Two different "self-checks"

`self_check(table)` verifies the **on-disk cache** qword:

```
bit63 == 1, bit62 == 0, (qword & 0xffffffff) == target - 0x180000000
```

That is the chained-fixup auth-rebase invariant from `RESEARCH.md §4.1.1`
It runs entirely offline and is what the unit tests assert.

A **live** read in WebContent is PAC-signed, so bit63 is usually clear (measured
`_stat64 = 0x3a59800237efe83c` on Lemon). `prims.NativeCall.gate()` therefore
uses the live form:

```
qword != 0 and (qword & 0x7fff_ffff_ffff) == target
```

Reading a slot that still holds the file bytes fails the live gate, so a page
that was not dyld-fixed fails closed instead of `blraaz`-ing garbage.

## prims.py — the proven rung shape

`NativeCall` binds a `SlotTable` to one rung (`ut`, fake table `Tb`, a readable
`chunkContents`) and builds plans:

```python
nc = prims.NativeCall(table, ut=ut, tb=tb, chunk_contents=chunk2k, page=page)
nc.verify()                       # layout deltas + live gate on every slot
nc.stat64(b"/etc/hosts", buf)     # site N, direct: x0=&ut (path), x1=buf
nc.lstat64(b"/etc", buf)
nc.fstat64(fd, buf)               # site N -> pivot: x0=fd, x1=buf
nc.read(fd, buf)                  # 1 byte (x2 is pinned to 1)
nc.write(fd, buf)                 # 1 byte
nc.open(path_addr, flags)         # x0 must be a pointer, supplied by the caller
nc.close(fd) / nc.dup(fd) / nc.lseek(fd, off)
nc.apply(nc.stat64(...))          # gate, plant, read-back verify, fire
```

The layout constants are MEASURED code, not data
(`RESEARCH.md §4.2.2`): `x1 = *(ut+0x10)`, `x2 = 1`, site-N callee at
`Tb+0x20`; the pivot (`ldp x3,x0,[x0] ; braaz x3`) takes its callee from `*(ut)`
and its `x0` from `*(ut+8)`; `ut+0x18 = 0x10000` makes site A skip.

Consequences worth repeating:

- `read()` / `write()` move exactly **one byte per row**; `x2 = 1` is a property
  of site N, not a choice.
- `lseek()` only reaches `SEEK_CUR` (whence is `x2`).
- `open()` needs a pointer in `x0`, so the caller passes the already-computed
  address of the path string. `close` / `dup` / `fstat64` take values directly.
- `apply()` re-reads and gates every referenced slot at arm time. If the page is
  not fixed, or a write does not read back bit-exact, it raises `GateFail`
  before the rung fires.

## The v3 marker — read first, then write

`marker.build(..., v3_path="/tmp/afr")` returns a third batch, `V3`, of exactly
three rows in **one** document:

| row | plan | what it proves |
|---|---|---|
| `st_before` | `stat64("/tmp/afr", B)` with B prefilled `0x5a5a…` | `changed=0` (absent, sentinel intact) or the existing birthtime |
| `op` | `_open("/tmp/afr", O_WRONLY\|O_CREAT\|O_TRUNC)` | the path is created/truncated by our call |
| `stat_again` | `stat64("/tmp/afr", B)` | `changed=1`, new `st_birthtime` = the instant `_open` ran |

The row reads `st_birthtimespec.tv_sec` at `+0x50`, `st_mtimespec.tv_sec` at
`+0x30`, `st_size` at `+0x60`, and `st_mode` in the high u16 of qword 0 — the
offsets measured in `RESEARCH.md` §4.2.1.  Each row emits
the epoch seconds *and* an ISO-8601 basic UTC decode (`20261214T091034Z`; basic
form because the verdict is `:`-joined), and `marker.summary()` prints the
three-line timeline with the extended form:

```
st_before  absent (sentinel intact)
open       /tmp/afr O_CREAT|O_WRONLY|O_TRUNC -> created
st_after   birthtime=2026-12-14T09:10:34Z size=0 mode=0x8000 mtime=2026-12-14T09:10:34Z
```

`timefmt.py` is the Python half of the decode (`iso_utc`, `iso_basic`,
`iso_extended`) plus a model of `_stat64`'s side effect (`sim_stat64`,
`sentinel_buffer`, `changed`) so the sentinel rule is testable without a device.
`emit.ISO_JS` is the page-side twin; `test_v3.py` runs both over one vector
table (in node, when available).

## Tests

```
python3 native-call/test_offsets.py
python3 native-call/test_rows.py
python3 native-call/test_v3.py
python3 native-call/test_ui.py          # the evidence log panel
python3 native-call/test_quiet_panel.py
python3 native-call/test_target_gate.py
python3 native-call/test_gate_analysis.py
```

The tables are add-only. The add-only contract check against the pre-IPSW-pull
baseline is development-only tooling not included in this release; the shipped
`test_offsets.py` still enforces the data invariants, support surface, and
pinned values.

Checks include the values the census must reproduce:

| case | expected |
|---|---|
| iPhone18,2 / 24A446 `_stat64` | `0x1e84fc308` |
| iPhone18,4 / 24A437 producer vs 24A446 | `−0x3FF0` |
| iPhone18,4 / 24A437 pivot | `0x1eb3a9308` |
| A20 / 24A446 `_stat64` | `0x1e8738308` (producer `0x271868e00`, pivot `0x1eb6d8da0`) |
| A20 / 24B156 `_stat64` | `0x1ef77e248` |
| A20 / 24A437 `_stat64` | `0x1e8738308` (producer `0x271868e10`, pivot `0x1eb6d8d50`) |
| A19 / 23G83 `_stat64` | `0x1edad6308` (producer `0x1ee51e508`, pivot `0x1f0bb6b20`) |
| A19 / 24A437 `_stat64` | `0x1e84fc308` (producer `0x271421d90`, pivot `0x1eb3a9308`) |
| A19 / 24B156 `_stat64` | `0x1ef4062c8` (producer `0x276d275a8`, pivot `0x1e4608388`) |
| A19 Pro / 23G83 `_stat64` | `0x1edad6308` (producer `0x1ee51e508`, pivot `0x1f0bb6b20`) |
| iPhone18,1 / 24A446 | slot-, qword- and target-identical to iPhone18,2 |
| Olive `_fstat64` | `−0x4000` vs Lemon → `0x1e84f8320` |

plus the static self-check on every table, the relative-layout invariant
(with `layout_deltas` overrides where a build measures differently),
strict-resolution refusals, build aliasing, `detect()` overrides, the plan/gate
behaviour on a fake page, and the **support surface**:

| support case | expected |
|---|---|
| `SUPPORTED` | `('27.0', '27.0.1')`, derived from the build map |
| `iPhone18,5` / 27.0.1 | resolves strictly on `24A446` (the build it ships) |
| `iPhone18,5` / 24A437 | resolves strictly on its own new `A19|24A437` table, flagged `supported` |
| `iPhone18,5` / 23G83 | resolves strictly, flagged `reference-unreachable` |
| `iPhone19,2` / 24B156 | resolves, flagged `reference-unreachable`; `require_supported=True` raises |
| `iPhone19,2` / 24A446 | resolves, flagged `supported` |
| `iPhone19,2` / 24A437 | resolves strictly (the measured 157/157 alias), flagged `supported` |
| `iPhone19,4` / 24A94425 (27.1) | resolves strictly, flagged `candidate`: `table.candidate`, `not table.supported`, `require_supported=True` raises |
| `iPhone19,4` / 24A446, `iPhone19,2` / 24A94425 | `OffsetError` — a body cannot borrow another body's build, and no other model has a 27.1 cache |
| any build with no table (`iPhone19,2`/23G83, `iPhone18,5`/26.6.2) | `OffsetError` even with `strict=False` |

## MEASURED vs DERIVED

`offsets.json` records a coarse `label` and a longer `provenance` note per
symbol:

- **MEASURED** — read out of an extracted cache (`RESEARCH.md` §§4.1.1, 4.1.2),
  Lemon's pulled `.54`, Olive's pulled `.25`, or a saved slot-census row (the
  three `_mkstemp` targets measured on their own caches on 2026-12-15).
- **DERIVED** — arithmetic on measured rows. Olive `_lstat64` is
  `_stat64 + 0x228` (invariant layout) with **no target**, so it resolves but
  cannot be gated. Olive `_stat64`/`_fstat64`/`_read`/`pivot` qwords are the
  auth-rebase encoding of measured targets; the on-disk qwords were not printed.
- **UNAVAILABLE** — Olive `_open`/`_close`/`_dup`/`_lseek`/`_write` and its
  producer base: Olive has no key-IA slot for them in `.25`, and its
  `.54.dylddata` was never pulled. `resolve()` omits them (it does not invent
  `0x0`), and `table.require()` says why. Re-derive with `kiascan` from Olive's
  own `.54` before using them.

Do not treat a DERIVED qword as evidence. The rule the census carries forward:
re-derive from the guest's own file; never add a constant to another device's
address.

Offset regeneration is development-only provenance tooling and is not included
in this minimal release. The committed `offsets.json` is the canonical table
set; per-table provenance is in `OFFSETS-PROVENANCE.md`, and
`test_offsets.py` verifies the shipped data offline.
