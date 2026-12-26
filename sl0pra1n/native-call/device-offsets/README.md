# native-call/device-offsets — saved scans and measurement tooling

Static, read-only artifacts used to measure and verify the tables in
`../offsets.json`. Nothing here talks to a device; every input is an extracted
dyld shared cache directory (`ipsw extract --dyld --dyld-arch arm64e`).

The saved scans and scripts preserve the IPSW pull pass (see
`../OFFSETS-PROVENANCE.md` §13 and `RESEARCH.md` §4.4.4) so the measurements
can be inspected and reproduced. Large inputs (IPSWs, extracted caches) are not
committed.

## Layout

| path | contents |
|---|---|
| `studio-ref/slotcensus.py` | standalone scanner: cache headers/mappings/images, `LC_SYMTAB` symbol resolution, non-RX chained-fixup scan |
| `broadcensus_rmdir.py` | extended scanner used for the broad census rows (`_rmdir`, `_mmap`, census family) |
| `studio-ref/pivotfind*.py` | locate the WebCore `ldp x3,x0,[x0] ; braaz x3` pivot and its auth-rebase slot |
| `studio-ref/emittab*.py`, `studio-ref/emit_table.py` | turn a scan into the `offsets.json` table shape, refusing layout/qword violations |
| `studio-ref/imginfo.py` | print WebCore/JSC/WebKit `__TEXT` bases and sizes for a cache |
| `build_specs.py` | build the add-only `specs/*.json` from `studio-ref/` + `a20/` (run from this directory) |
| `derive_a20_rows.py` | match slot-only A20 census specs against a broad census scan |
| `cmp_alias.py` | compare key-0 IA surfaces of two scans (alias criterion) |
| `studio-ref/` | per-build scans (`scan_*.json`, `broad_*.json`), emitted tables (`tab_*.json`), pivot/scan logs (`*.log`), and cache-identity hashes (`bh_*.json`) |
| `a20/` | measured A20 census row sets (`*_rows_measured.json`) and broad scans |
| `specs/` | final add-only spec JSONs describing rows present in `../offsets.json` |

The scripts in `studio-ref/` load `slotcensus.py` from their own directory, so
they run from a clean checkout without external scratch paths. The tiny `*.log`
files are kept because reports cite them as pivot/scan evidence.

## Reproduce / verify

```sh
# 1. scan an extracted cache (from repo root)
python3 native-call/device-offsets/studio-ref/slotcensus.py <cache_dir> scan.json \
        --chip A20 --model iPhone19,2 --build 24A446

# 2. find the pivot
python3 native-call/device-offsets/studio-ref/pivotfind.py <cache_dir> --image WebCore

# 3. emit a table (refuses unless layout + auth-rebase invariants hold)
python3 native-call/device-offsets/studio-ref/emittab.py <cache_dir> scan.json \
        --pivot-slot 0x.. --pivot-qword 0x.. --pivot-target 0x.. \
        --chip A20 --build 24A446 --models iPhone19,2

# 4. rebuild the additive spec inputs from the saved specs
cd native-call/device-offsets && python3 build_specs.py
#    then verify the shipped tables from repo root:
python3 native-call/test_offsets.py
```

`studio-ref/tab_*.json` are the raw emitted tables; `specs/*.json` are the
add-only specs corresponding to rows in `../offsets.json`. `build_specs.py`
rebuilds the census specs and the base `A20-24A437-table.json`; the committed
`specs/A20-24A437-table.json` also carries the later `_mkstemp`/`_writev` rows,
so use the saved spec as canonical (re-running `build_specs.py` drops those two
rows from the intermediate file). The committed `../offsets.json` remains the
verified final state. Applying specs into `offsets.json` is development-only
tooling not included in this minimal release.
