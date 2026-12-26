#!/usr/bin/env python3
"""test_offsets.py -- offline unit tests for offsets.py + prims.py.

No device, no page, no network.  Every expected value is a MEASURED row: from
the device offset notes (RESEARCH.md §§4.1.1, 4.1.2), the Lemon subcache-shift
notes (§4.1.8), the Olive fd-sweep notes (§4.1.7), or (the A19 and iPhone18,1
rows) a dyld shared cache scan recorded in native-call/OFFSETS-PROVENANCE.md.

    python3 native-call/test_offsets.py

Prints PASS/FAIL per case; exit status 1 if anything fails.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import offsets
import prims

FAILS = []

# the full file-I/O surface every hardware table must expose (README §slots)
SLOT_SURFACE = ["_stat64", "_fstat64", "_read", "_lstat64", "_close", "_dup",
                "_lseek", "_mkstemp", "_open", "_write", "_writev", "pivot"]


def _raises(fn):
    try:
        fn()
    except Exception:
        return True
    return False


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"   [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)
    return cond


class FakePage:
    """A page whose slots already hold dyld-fixed, PAC-signed values."""

    def __init__(self, slots=None):
        self.mem = {}
        self.slots = dict(slots or {})
        self.triggered = []

    def read64(self, addr):
        return self.mem.get(addr, self.slots.get(addr, 0))

    def write64(self, addr, value):
        self.mem[addr] = value
        return True

    def trigger(self, tag=""):
        self.triggered.append(tag)


def live(target):
    """Build a plausible PAC-signed live slot value for a target."""
    return (0x3A59 << 48) | ((0x8000 | (target >> 32)) << 32) | (target & 0xFFFFFFFF)


def page_for(table):
    slots = {}
    for sym, target in table.targets.items():
        if target is not None and table.has(sym):
            slots[table[sym]] = live(target)
    return FakePage(slots)


def run():
    # ---- 0. the map is one map ------------------------------------------
    j = offsets._DATA
    check("model map: offsets.py == offsets.json",
          offsets.MODEL_TO_CHIP == j["models"],
          f"py={offsets.MODEL_TO_CHIP} json={j['models']}")
    for m, chip in [("iPhone18,1", "A19 Pro"), ("iPhone18,2", "A19 Pro"),
                    ("iPhone18,4", "A19 Pro"), ("iPhone18,3", "A19"),
                    ("iPhone18,5", "A19"), ("iPhone19,2", "A20"),
                    ("iPhone19,4", "A20"), ("iPhone99,11", "vPhone Lemon"),
                    ("iPad17,1", "vPhone Olive")]:
        check(f"model map: {m} -> {chip}", offsets.MODEL_TO_CHIP.get(m) == chip,
              str(offsets.MODEL_TO_CHIP.get(m)))

    # ---- 0b. the generator's inputs cannot drift from the emitted data ----
    import json as _json
    extra_path = (Path(__file__).resolve().parent / "tools" /
                  "measured-extra.json")
    if not extra_path.exists():
        print("SKIP  measured-extra drift check (native-call/tools not shipped)")
    else:
        extra = _json.loads(extra_path.read_text())
        derived = ("support", "os_version")     # added by the generator from build-map.json
        for key, entry in extra.get("tables", {}).items():
            emitted = {k: v for k, v in offsets.TABLES.get(key, {}).items()
                       if k not in derived}
            check(f"measured-extra table {key} == offsets.json",
                  entry == emitted,
                  "generator input and emitted row disagree")
        for key, add in extra.get("extra_models", {}).items():
            have = set(offsets.TABLES.get(key, {}).get("models", []))
            check(f"measured-extra models {key} are listed", set(add) <= have,
                  f"{sorted(add)} not in {sorted(have)}")
        for chip, vs in extra.get("versions", {}).items():
            got = offsets._VERSIONS.get(chip, {})
            check(f"measured-extra versions {chip} are emitted",
                  all(got.get(v) == b for v, b in vs.items()), str(got))

    # ---- 0c. add-only + metadata invariants (the audit's blind spots) ----
    # (a) every pre-existing value from the baseline commit must be unchanged:
    #     a regen that drops a row, rewrites provenance or changes a qword
    #     fails here even if the table still "works".
    import importlib.util
    additive_path = (Path(__file__).resolve().parent / "tools" /
                     "check_additive.py")
    if not additive_path.exists():
        print("SKIP  add-only baseline (native-call/tools not shipped)")
    else:
        spec = importlib.util.spec_from_file_location(
            "check_additive", additive_path)
        additive = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(additive)
        try:
            base = additive.load_base(additive.DEFAULT_BASE)
        except additive.BaselineMissing as exc:
            print(f"SKIP  add-only baseline ({exc})")
        else:
            probs = additive.compare(base, offsets._DATA)
            check("offsets.json is purely additive vs the pre-IPSW-pull "
                  "baseline", not probs, "; ".join(probs[:4]))

    # (b) every recorded qword must satisfy the auth-rebase invariant -- the
    #     Lemon _mkstemp regression was a wrong qword in a valid-looking table
    bad_q = []
    for key, entry in offsets.TABLES.items():
        t = offsets.SlotTable(key, entry)
        for sym, q in t.qwords.items():
            if q and t.targets.get(sym):
                r = offsets.self_check(t, sym)
                if not r.ok:
                    bad_q.append(f"{key}.{sym}")
    check("every recorded qword satisfies the auth-rebase invariant",
          not bad_q, str(bad_q))

    # (c) versions must cover every emitted table (the Guava metadata regression)
    uncovered = [f"{t['chip']}:{t.get('os_version')}->{t['build']}"
                 for t in offsets.TABLES.values()
                 if offsets._VERSIONS.get(t["chip"], {}).get(t.get("os_version"))
                 != t["build"]]
    check("versions covers every emitted table", not uncovered, str(uncovered))

    # (d) the three specific rows the audit caught, pinned by value
    lemon = offsets.TABLES["vPhone Lemon|24A446"]
    check("Lemon keeps the T8 _filesec_init row",
          (int(lemon["slots"].get("_filesec_init") or "0", 16),
           int(lemon["targets"].get("_filesec_init") or "0", 16),
           lemon["labels"].get("_filesec_init")) ==
          (0x27143CA48, 0x187F35CB0, "MEASURED"),
          str(lemon["slots"].get("_filesec_init")))
    check("Lemon _mkstemp qword == its target's auth-rebase encoding",
          lemon["qwords"].get("_mkstemp") == "0x%x" % (
              (0x8010 << 48) | ((0x187F16254 - 0x180000000) & 0xFFFFFFFF)),
          str(lemon["qwords"].get("_mkstemp")))
    check("vPhone Guava version metadata present",
          offsets._VERSIONS.get("vPhone Guava", {}).get("27.0") == "24A437")

    # ---- 1. the known values from the brief ------------------------------
    t182 = offsets.resolve("iPhone18,2", "24A446")
    check("iPhone18,2/24A446 _stat64 == 0x1e84fc308", t182["_stat64"] == 0x1E84FC308,
          hex(t182["_stat64"]))

    t437 = offsets.resolve("iPhone18,4", "24A437")
    t446 = offsets.resolve("iPhone18,4", "24A446")
    check("iPhone18,4/24A437 producer == 24A446 producer - 0x3FF0",
          t437.producer == t446.producer - 0x3FF0,
          f"{t437.producer:#x} vs {t446.producer - 0x3FF0:#x}")
    check("iPhone18,4/24A437 pivot == 0x1eb3a9308", t437["pivot"] == 0x1EB3A9308,
          hex(t437["pivot"]))
    check("24A437 != 24A446: _close moved", t437["_close"] == 0x271421F60 and
          t446["_close"] == 0x271425F50)
    # the site-A callee, added for the Air's RC4/euid row: the consumer cell is
    # the 24A446 one (all seven measured neighbours are), the target is the
    # 24A446 stub at the 24A437 image base (-0x1000 over its whole span).
    check("iPhone18,4/24A437 _geteuid == (0x1e84fc4a0, 0x237efdb18), DERIVED",
          (t437["_geteuid"], t437.targets["_geteuid"],
           t437.qwords["_geteuid"]) ==
          (0x1E84FC4A0, 0x237EFDB18, 0x80200000B7EFDB18) and
          t437.label_of("_geteuid") == "DERIVED",
          "%#x %#x" % (t437["_geteuid"], t437.targets["_geteuid"]))
    check("the Lemon table still carries its own _geteuid slot, unshared",
          "_geteuid" not in t437.provenance or
          "Lemon" not in t437.provenance["_geteuid"])

    # ---- 1a0. the nc122 syscall-slot rows (RESEARCH.md §4.4.1) -----------
    # Every row: slot/target/qword exact, the auth-rebase encoding holds
    # (bit63 set, bit62 clear, low32 == target - 0x180000000), and the label
    # is DERIVED except the one cell the 24A437 scan measured (_openat).
    NCS = {  # symbol: (slot, target, qword, label, class)
        "_access":   (0x1E84FC2D8, 0x237EFD5C4, 0x80200000B7EFD5C4, "DERIVED", "sq"),
        "_getcwd":   (0x1E84FC2F0, 0x187F15F94, 0x8020000007F15F94, "DERIVED", "sq"),
        "_fchmod":   (0x1E84FC3F8, 0x237EFFBF4, 0x80200000B7EFFBF4, "DERIVED", "sq"),
        "_unlink":   (0x1E84FC428, 0x237EFD490, 0x80200000B7EFD490, "DERIVED", "sq"),
        "_mkdir":    (0x1E84FC458, 0x237EFD438, 0x80200000B7EFD438, "DERIVED", "sq"),
        "_rmdir":    (0x1E84FC470, 0x237EFCB20, 0x80200000B7EFCB20, "DERIVED", "sq"),
        "_fchown":   (0x1E84FC488, 0x237EFC5C4, 0x80200000B7EFC5C4, "DERIVED", "sq"),
        "_readlink": (0x1E84FC518, 0x237EFCA70, 0x80200000B7EFCA70, "DERIVED", "sq"),
        "_getuid":   (0x271421DD8, 0x237EFDEE8, 0x80100000B7EFDEE8, "DERIVED", "cm"),
        "_getgid":   (0x271421DC0, 0x237F0431C, 0x80100000B7F0431C, "DERIVED", "cm"),
        "_getegid":  (0x271421DB8, 0x237EFDD1C, 0x80100000B7EFDD1C, "DERIVED", "cm"),
        "_geteuid2": (0x271421DB0, 0x237EFDB18, 0x80100000B7EFDB18, "DERIVED", "cm"),
        "_chmod":    (0x271421F50, 0x237F06180, 0x80100000B7F06180, "DERIVED", "cm"),
        "_rename":   (0x271422140, 0x237EFC47C, 0x80100000B7EFC47C, "DERIVED", "cm"),
        "_openat":   (0x2714220D8, 0x237EFD868, 0x80100000B7EFD868, "MEASURED", "cm"),
    }
    g437 = offsets.resolve("iPhone99,11", "24A437")   # the Guava table
    for sym, (slot, target, qword, label, cls) in NCS.items():
        row_ok = ((t437[sym], t437.targets[sym], t437.qwords[sym]) ==
                  (slot, target, qword) and t437.label_of(sym) == label)
        q = t437.qwords[sym]
        enc_ok = (q >> 63) & 1 and not (q >> 62) & 1 and \
            (q & 0xFFFFFFFF) == ((target - 0x180000000) & 0xFFFFFFFF)
        anch_ok = ("24A446" in t437.provenance.get(sym, "") and
                   (("cell-identical" if cls == "sq" else "-0x3FF0")
                    in t437.provenance.get(sym, "") or
                    (label == "MEASURED" and "scan_24A437" in
                     t437.provenance.get(sym, ""))))
        check(f"nc122 slot {sym} == ({slot:#x} -> {target:#x}, {label})",
              row_ok and enc_ok and anch_ok,
              "%#x %#x" % (t437[sym], t437.targets[sym]))
        check(f"nc122 slot {sym} is in the Guava table too (same 24A437 cache)",
              (g437[sym], g437.targets[sym], g437.qwords[sym]) ==
              (slot, target, qword))
    # the sqlite cells sit in the measured consumer slab, the cm cells in the
    # producer slab -- the family relations the derivations rode on
    check("nc122: the sqlite cells are consumer-slab (below _geteuid's +0x80)",
          all(abs(t437[s] - t437["_stat64"]) < 0x400 for s in
              ("_access", "_getcwd", "_fchmod", "_unlink", "_mkdir", "_rmdir",
               "_fchown", "_readlink")))
    check("nc122: the identity cells are producer-slab (producer < cell < +0x400)",
          all(0 < t437[s] - t437.producer < 0x400 for s in
              ("_getuid", "_getgid", "_getegid", "_geteuid2", "_chmod",
               "_rename", "_openat")))
    # REGEN FRAGILITY (RESEARCH.md §4.4.1): a dry gen_offsets.py regen
    # restores the nc122 rows (from symbol_rows) but drops the Air
    # _mkstemp/_writev rows (backfilled by hand from the Guava table, whose
    # 24A437 cache is byte-identical) AND the whole vPhone Guava|24A437
    # table (the generator never emits it).  tools/add_nc122_slots.py
    # --verify re-checks it; these asserts pin it in the suite.
    check("nc122: the Air _mkstemp/_writev backfills are present",
          (t437["_mkstemp"], t437.targets["_mkstemp"]) ==
          (0x2714220B8, 0x187F15254) and
          (t437["_writev"], t437.targets["_writev"]) ==
          (0x271422198, 0x237EFE2C0))
    check("nc122: the Guava table resolves _geteuid (the Air row, DERIVED)",
          (g437["_geteuid"], g437.targets["_geteuid"]) ==
          (0x1E84FC4A0, 0x237EFDB18) and
          g437.label_of("_geteuid") == "DERIVED")

    ta20 = offsets.resolve("iPhone19,7", "24B156")
    check("A20/24B156 _stat64 == 0x1ef77e248", ta20["_stat64"] == 0x1EF77E248,
          hex(ta20["_stat64"]))
    check("A20/24B156 _mkstemp/_writev are the measured §3.3 rows",
          (ta20["_mkstemp"], ta20.targets["_mkstemp"], ta20.qwords["_mkstemp"]) ==
          (0x277569A48, 0x187CF8E40, 0x8010000007CF8E40) and
          (ta20["_writev"], ta20.targets["_writev"], ta20.qwords["_writev"]) ==
          (0x277569B28, 0x239AED188, 0x80100000B9AED188),
          "%#x %#x" % (ta20["_mkstemp"], ta20["_writev"]))

    # ---- 1a1. the 24A446 reference table's two backfilled rows -----------
    check("A19 Pro/24A446 _mkstemp/_writev are the measured 24A446 rows",
          (t182["_mkstemp"], t182.targets["_mkstemp"], t182.qwords["_mkstemp"]) ==
          (0x2714260A8, 0x187F16254, 0x8010000007F16254) and
          (t182["_writev"], t182.targets["_writev"], t182.qwords["_writev"]) ==
          (0x271426188, 0x237EFF2C0, 0x80100000B7EFF2C0)
          and t182.label_of("_mkstemp") == "MEASURED"
          and t182.label_of("_writev") == "MEASURED")

    # ---- 1a2. A20 / 24A446 (iPhone19,2, 18 Pro Max, 27.0.1) -------------
    t192 = offsets.resolve("iPhone19,2", "24A446")
    check("A20/24A446 _stat64 == 0x1e8738308", t192["_stat64"] == 0x1E8738308,
          hex(t192["_stat64"]))
    check("A20/24A446 producer == 0x271868e00", t192.producer == 0x271868E00,
          hex(t192.producer or 0))
    check("A20/24A446 consumer slots (_fstat64/_read/_lstat64)",
          (t192["_fstat64"], t192["_read"], t192["_lstat64"]) ==
          (0x1E8738320, 0x1E8738368, 0x1E8738530))
    check("A20/24A446 producer slots (_close/_dup/_lseek/_open/_write)",
          (t192["_close"], t192["_dup"], t192["_lseek"], t192["_open"],
           t192["_write"]) == (0x271868FD0, 0x271868FF8, 0x2718690F8,
                                0x271869138, 0x271869200))
    check("A20/24A446 pivot slot == 0x1eb6d8da0 -> 0x1a34c6bb8",
          (t192["pivot"], t192.targets["pivot"]) == (0x1EB6D8DA0, 0x1A34C6BB8))
    check("A20/24A446 keeps the family producer layout (_close+0x230)",
          t192["_write"] - t192["_close"] == 0x230 and not t192.layout_deltas)
    check("A20 24A446 is a different cache from A19 Pro 24A446 (same build, other SoC)",
          dict(t192) != dict(t182) and t192["pivot"] != t182["pivot"],
          "A20 and A19 Pro must not share rows just because the build id matches")
    check("A20/24A446 lists all three 18 Pro family bodies",
          set(t192.models) == {"iPhone19,2", "iPhone19,3", "iPhone19,7"},
          str(t192.models))
    # the A20 24A446 cache is not on this host, so _writev is arithmetic on the
    # measured _dup, and _mkstemp's libsystem_c target is not claimed.
    check("A20/24A446 _writev == _dup + 0x88, slot == _write + 0x08",
          (t192["_writev"], t192.targets["_writev"],
           t192.qwords["_writev"]) ==
          (0x271869208, 0x235D4B188, 0x80100000B5D4B188) and
          t192.label_of("_writev") == "DERIVED")
    # 2026-12-15: the 24A446 target was measured on iPhone19,2's own cache
    # (scan_1902_r2.json), so the row is no longer slot-only.
    check("A20/24A446 _mkstemp measured: slot == _open - 0x10, libsystem_c target",
          (t192["_mkstemp"], t192.targets["_mkstemp"], t192.qwords["_mkstemp"]) ==
          (0x271869128, 0x187D82E40, 0x8010000007D82E40)
          and t192["_mkstemp"] == t192["_open"] - 0x10
          and t192.label_of("_mkstemp") == "MEASURED"
          and "_mkstemp" not in t192.unavailable,
          f"{t192['_mkstemp']:#x} {t192.provenance_of('_mkstemp')}")
    for m in ("iPhone19,3", "iPhone19,7"):
        t = offsets.resolve(m, "24A446")
        check(f"{m}/24A446 resolves strictly, supported, == iPhone19,2",
              t.supported and dict(t) == dict(t192) and t.targets == t192.targets
              and t.qwords == t192.qwords and t.producer == t192.producer)

    # ---- 1b. iPhone18,1 (17 Pro) verified on its own 24A446 cache -------
    t181 = offsets.resolve("iPhone18,1", "24A446")
    check("iPhone18,1/24A446 resolves strictly (no longer UNVERIFIED)",
          t181.build == "24A446" and "iPhone18,1" in t181.models)
    check("iPhone18,1 == iPhone18,2 slot-for-slot on 24A446",
          dict(t181) == dict(t182) and t181.producer == t182.producer,
          str({k: (hex(t181[k]), hex(t182[k])) for k in t182 if t181.get(k) != t182[k]}))
    check("iPhone18,1 == iPhone18,4 target-for-target on 24A446",
          t181.targets == t446.targets and t181.qwords == t446.qwords)

    # ---- 1c. A19 / 23G83 (iPhone 17e, iOS 26.6.1) -----------------------
    t17e = offsets.resolve("iPhone18,5", "23G83")
    check("A19/23G83 _stat64 == 0x1edad6308", t17e["_stat64"] == 0x1EDAD6308,
          hex(t17e["_stat64"]))
    check("A19/23G83 consumer slots (_fstat64/_read/_lstat64)",
          (t17e["_fstat64"], t17e["_read"], t17e["_lstat64"]) ==
          (0x1EDAD6320, 0x1EDAD6368, 0x1EDAD6530))
    check("A19/23G83 producer slab == 0x1ee51e508", t17e.producer == 0x1EE51E508,
          hex(t17e.producer))
    check("A19/23G83 producer slots (_close/_dup/_lseek/_open/_write)",
          (t17e["_close"], t17e["_dup"], t17e["_lseek"], t17e["_open"],
           t17e["_write"]) == (0x1EE51E6D8, 0x1EE51E700, 0x1EE51E800,
                                0x1EE51E840, 0x1EE51E900))
    check("A19/23G83 pivot slot == 0x1f0bb6b20 -> 0x1a28d78d4",
          (t17e["pivot"], t17e.targets["pivot"]) == (0x1F0BB6B20, 0x1A28D78D4))
    check("A19/23G83 _write is _close+0x228 (A19 Pro/A20: +0x230) -- measured drift",
          t17e["_write"] - t17e["_close"] == 0x228 and
          t182["_write"] - t182["_close"] == 0x230 and
          t17e.layout_deltas.get("_write") == 0x228,
          hex(t17e["_write"] - t17e["_close"]))
    check("A19/23G83 and A19 Pro/24A446 do not share a single slot",
          not set(t17e.values()) & set(t182.values()))
    # _writev is arithmetic on two measured rows; _mkstemp was measured on the
    # 23G83 cache itself (scan_23G83_r2.json) on 2026-12-15.
    check("A19/23G83 _writev == _dup + 0x88 (six-seat relation)",
          t17e.targets["_writev"] == t17e.targets["_dup"] + 0x88 and
          t17e["_writev"] == t17e["_write"] + 0x08 and
          t17e.qwords["_writev"] == 0x80100000B2DA22AC,
          f"{t17e.targets['_writev']:#x} slot {t17e['_writev']:#x}")
    check("A19/23G83 _mkstemp measured: slot == _open - 0x10 (cell 0x328)",
          (t17e["_mkstemp"], t17e.targets["_mkstemp"], t17e.qwords["_mkstemp"]) ==
          (0x1EE51E830, 0x18F074CCC, 0x801000000F074CCC)
          and t17e["_mkstemp"] == t17e["_open"] - 0x10
          and t17e.label_of("_mkstemp") == "MEASURED"
          and "_mkstemp" not in t17e.unavailable,
          f"{t17e['_mkstemp']:#x} {t17e.provenance_of('_mkstemp')}")
    check("A19/23G83 _mkstemp points into libsystem_c, not the kernel slab",
          0x18F064000 <= t17e.targets["_mkstemp"] < 0x18F064000 + 0x7F600,
          hex(t17e.targets["_mkstemp"]))
    check("A19/23G83 _writev matches the declared -0x08 fs drift",
          t17e.producer and t17e["_writev"] == t17e.producer + 0x400 and
          t17e.layout_deltas.get("_writev") == 0x230,
          hex(t17e.layout_deltas.get("_writev", -1)))

    # ---- 1d. A19 / 24A446 (iPhone 17e on 27.0.1) -----------------------
    t17e446 = offsets.resolve("iPhone18,5", "27.0.1")
    check("A19/24A446 resolves for the 17e", t17e446.build == "24A446")
    check("A19/24A446 == A19 Pro/24A446 slot-for-slot (measured equality)",
          dict(t17e446) == dict(t182) and t17e446.targets == t182.targets
          and t17e446.qwords == t182.qwords and t17e446.producer == t182.producer,
          "a different SoC family at the same build must be scanned, not assumed")
    check("A19/24A446 keeps the family producer layout (_close+0x230)",
          t17e446["_write"] - t17e446["_close"] == 0x230
          and not t17e446.layout_deltas)
    check("A19/24A446 carries the backfilled _mkstemp/_writev rows",
          (t17e446["_mkstemp"], t17e446.targets["_mkstemp"],
           t17e446["_writev"], t17e446.targets["_writev"]) ==
          (0x2714260A8, 0x187F16254, 0x271426188, 0x237EFF2C0)
          and t17e446.qwords["_mkstemp"] == 0x8010000007F16254
          and t17e446.qwords["_writev"] == 0x80100000B7EFF2C0)

    # ---- 1e. the IPSW-pull tables (RESEARCH.md §4.4.4; 2026-12-18) -------
    # each row is from a spec the studio scan workflow emitted; these are the
    # values the report cites, so a regen that loses or moves one fails loudly.
    t437a19 = offsets.resolve("iPhone18,5", "24A437")
    check("A19/24A437 _stat64 == 0x1e84fc308", t437a19["_stat64"] == 0x1E84FC308,
          hex(t437a19["_stat64"]))
    check("A19/24A437 producer == 0x271421d90, pivot == 0x1eb3a9308 -> 0x1a353425c",
          t437a19.producer == 0x271421D90
          and (t437a19["pivot"], t437a19.targets["pivot"]) == (0x1EB3A9308, 0x1A353425C))
    check("A19/24A437 _write is _close+0x230 (the 27.x family layout)",
          t437a19["_write"] - t437a19["_close"] == 0x230)
    check("A19/24A437 _rmdir is MEASURED (broad_24A437_1805 has the exact hit)",
          t437a19.label_of("_rmdir") == "MEASURED"
          and "broad_24A437_1805" in t437a19.provenance_of("_rmdir"))
    check("A19/24A437 _kpersona_* stay DERIVED and say they are unmeasured",
          all(t437a19.label_of(s) == "DERIVED"
              and "UNMEASURED" in t437a19.provenance_of(s)
              for s in ("_kpersona_get", "_kpersona_getpath")))

    t437a20 = offsets.resolve("iPhone19,3", "24A437")
    check("A20/24A437 _stat64 == 0x1e8738308", t437a20["_stat64"] == 0x1E8738308,
          hex(t437a20["_stat64"]))
    check("A20/24A437 producer == 0x271868e10 (+0x10 vs 24A446), pivot -0x50",
          t437a20.producer == 0x271868E10
          and (t437a20["pivot"], t437a20.targets["pivot"]) == (0x1EB6D8D50, 0x1A34C6B6C))
    check("A20/24A437 _mkstemp/_writev are the measured 24A437 cells",
          (t437a20["_mkstemp"], t437a20.targets["_mkstemp"],
           t437a20["_writev"], t437a20.targets["_writev"]) ==
          (0x271869138, 0x187D82E40, 0x271869218, 0x235D4B188))

    t23g83 = offsets.resolve("iPhone18,2", "23G83")
    check("A19 Pro/23G83 _stat64 == 0x1edad6308", t23g83["_stat64"] == 0x1EDAD6308,
          hex(t23g83["_stat64"]))
    check("A19 Pro/23G83 producer == 0x1ee51e508, pivot 0x1f0bb6b20 -> 0x1a28d78d4",
          t23g83.producer == 0x1EE51E508
          and (t23g83["pivot"], t23g83.targets["pivot"]) == (0x1F0BB6B20, 0x1A28D78D4))
    check("A19 Pro/23G83 _mkstemp is clearly NOT MEASURED (slot-only, DERIVED)",
          t23g83["_mkstemp"] == t23g83["_open"] - 0x10
          and t23g83.targets.get("_mkstemp") is None
          and t23g83.qwords.get("_mkstemp") is None
          and t23g83.label_of("_mkstemp") == "DERIVED"
          and "NOT MEASURED" in t23g83.provenance_of("_mkstemp")
          and "_mkstemp" in t23g83.unavailable)
    # the report's _write note is relative to the producer BASE: 0x3f8 there,
    # 0x400 on 27.x -- _close is base+0x1d0, so the _close delta is 0x228.
    check("A19 Pro/23G83 _write == producer+0x3f8 (_close+0x228), declared",
          t23g83["_write"] == t23g83.producer + 0x3F8
          and t23g83["_write"] - t23g83["_close"] == 0x228
          and t23g83.layout_deltas.get("_write") == 0x228)

    tb156 = offsets.resolve("iPhone18,5", "24B156")
    check("A19/24B156 _stat64 == 0x1ef4062c8", tb156["_stat64"] == 0x1EF4062C8,
          hex(tb156["_stat64"]))
    check("A19/24B156 producer == 0x276d275a8 (the measured 4.3 correction)",
          tb156.producer == 0x276D275A8, hex(tb156.producer))
    check("A19/24B156 pivot == 0x1e4608388 -> 0x1a34c9c6c",
          (tb156["pivot"], tb156.targets["pivot"]) == (0x1E4608388, 0x1A34C9C6C))

    # ---- 4b. the support surface: 27.0/27.0.1 only ----------------------
    check("SUPPORTED == ('27.0', '27.0.1')", offsets.SUPPORTED == ("27.0", "27.0.1"),
          str(offsets.SUPPORTED))
    check("SUPPORTED is derived from the build map, not hardcoded",
          offsets.SUPPORTED == tuple(sorted({v for v in offsets.BUILD_VERSIONS.values()
                                            if v.startswith(offsets.SUPPORT_POLICY["series"])}))
          and offsets.SUPPORT_POLICY["versions"] == list(offsets.SUPPORTED),
          str(offsets.SUPPORT_POLICY))
    check("the policy names both reference builds",
          "26.6.1" in offsets.SUPPORT_POLICY["note"] and
          "27.2.1" in offsets.SUPPORT_POLICY["note"])
    # the real model -> build map (api.ipsw.me, 2026-12-14)
    for m in ("iPhone18,1", "iPhone18,2", "iPhone18,3", "iPhone18,4",
              "iPhone18,5", "iPhone19,2", "iPhone19,3", "iPhone19,7"):
        check(f"build map: {m} ships 27.0 / 27.0.1",
              offsets.BUILD_MAP.get(m, {}).get("27.0") == "24A437" and
              offsets.BUILD_MAP.get(m, {}).get("27.0.1") == "24A446",
              str(offsets.BUILD_MAP.get(m)))
    check("build map: iPhone19,4 (Duo) has no 27.0.x shipping build",
          not any(v.startswith("27.0") for v in offsets.BUILD_MAP.get("iPhone19,4", {})),
          str(offsets.BUILD_MAP.get("iPhone19,4")))
    check("version_of('24A446') == '27.0.1' and version_of('24B156') == '27.2.1'",
          (offsets.version_of("24A446"), offsets.version_of("24B156")) ==
          ("27.0.1", "27.2.1"))
    check("builds_for('iPhone18,5','27.0.1') == ['24A446']",
          offsets.builds_for("iPhone18,5", "27.0.1") == ["24A446"])

    # reference rows are data, not targets
    check("iPhone19,2 on 24B156 is reference-unreachable",
          offsets.support_of("iPhone19,2", "24B156") == "reference-unreachable" and
          offsets.resolve("iPhone19,2", "24B156").supported is False)
    # device-support rules -> IPSW-pull notes (RESEARCH.md §§4.1.1, 4.4.4): the support_of/resolve
    # agreement.  The 24A437 aliases are now MEASURED (the iPhone18,2/
    # iPhone18,1 caches verified 51/51) -> supported; the pairs still
    # without a measured table stay candidates (never promises).
    check("the measured 24A437 aliases are supported (51/51 verified)",
          offsets.support_of("iPhone18,2", "24A437") == "supported" and
          offsets.support_of("iPhone18,1", "24A437") == "supported" and
          offsets.support_of("iPhone18,5", "24A437") == "supported" and
          offsets.support_of("iPhone18,4", "24A437") == "supported")
    check("iPhone18,2 on 24A446 stays supported; iPhone19,4/24A94425 stays " +
          "candidate (no promoted-version-without-table pair remains on " +
          "24A437)",
          offsets.support_of("iPhone18,2", "24A446") == "supported" and
          offsets.support_of("iPhone19,4", "24A94425") == "candidate")
    check("iPhone18,5 on 23G83 is reference-unreachable (frozen 17e)",
          offsets.support_of("iPhone18,5", "26.6.1") == "reference-unreachable" and
          offsets.resolve("iPhone18,5", "23G83").supported is False)
    for model, build in [("iPhone19,2", "24B156"), ("iPhone18,5", "23G83")]:
        try:
            offsets.resolve(model, build, require_supported=True)
            check(f"require_supported refuses {model}/{build}", False, "did not raise")
        except offsets.OffsetError as exc:
            check(f"require_supported refuses {model}/{build}", True, str(exc))
        check(f"reference row still resolves strictly for {model}/{build}",
              offsets.resolve(model, build).build == build)

    # supported rows
    check("iPhone19,2 on 24A446 is supported",
          offsets.support_of("iPhone19,2", "24A446") == "supported" and
          offsets.resolve("iPhone19,2", "24A446", require_supported=True).supported)
    check("iPhone18,5 resolves on the 27.0.1 build it ships (24A446)",
          offsets.BUILD_MAP["iPhone18,5"]["27.0.1"] == "24A446" and
          offsets.resolve("iPhone18,5", "27.0.1").build == "24A446" and
          offsets.resolve("iPhone18,5", "27.0.1").supported)
    check("iPhone18,5 resolves on 23G83 and on 24A446 (both strict)",
          offsets.resolve("iPhone18,5", "23G83").build == "23G83" and
          offsets.resolve("iPhone18,5", "24A446").build == "24A446")
    for key in sorted(offsets.TABLES):
        t = offsets.SlotTable(key, offsets.TABLES[key])
        check(f"support flag present and consistent {key}",
              t.support == ("supported" if t.os_version in offsets.SUPPORTED
                            else "candidate" if t.os_version in offsets.CANDIDATES
                            else "reference-unreachable")
              and t.os_version == offsets.version_of(t.build),
              f"{t.support} / {t.os_version}")
    # a build in the map with no measured table is still refused.  The
    # IPSW-pull notes (RESEARCH.md §4.4.4) MEASURED iPhone18,5/24A437 (the new A19|24A437
    # table) and iPhone18,3/24A446 (the alias) -- both RESOLVE now; the
    # remaining refused pairs are the ones still without a table.
    for model, build in [("iPhone19,2", "23G83"), ("iPhone18,3", "24A437"),
                         ("iPhone18,1", "23G83")]:
        try:
            offsets.resolve(model, build)
            check(f"unmeasured build {model}/{build} raises OffsetError", False,
                  "did not raise")
        except offsets.OffsetError:
            check(f"unmeasured build {model}/{build} raises OffsetError", True)
    # the newly MEASURED pairs resolve strictly (RESEARCH.md §4.4.4)
    for model, build in [("iPhone18,2", "24A437"), ("iPhone18,1", "24A437"),
                         ("iPhone18,5", "24A437"), ("iPhone18,3", "24A446"),
                         ("iPhone19,3", "24A437"), ("iPhone19,2", "24A437")]:
        t = offsets.resolve(model, build)
        check(f"the measured {model}/{build} resolves strictly ({t.key})",
              t.build == build and model in t.models)
    check("a build outside the map cannot be judged",
          _raises(lambda: offsets.support_of("iPhone19,2", "99Z999")))

    # ---- 1a3. A20 / 24A94425 (iPhone19,4 Duo, iOS 27.1) ------------------
    # The Duo has no 27.0.x release at all, so this is the only 27.1-era row it
    # could ever have.  Measured from its own cache on 2026-12-14.
    check("policy: 27.1 is a candidate, not a supported series",
          offsets.SUPPORT_POLICY.get("candidates") == ["27.1"]
          and offsets.CANDIDATES == ("27.1",)
          and "27.1" not in offsets.SUPPORTED,
          str(offsets.SUPPORT_POLICY.get("candidates")))
    check("build map: iPhone19,4 27.1 == 24A94425",
          offsets.BUILD_MAP["iPhone19,4"].get("27.1") == "24A94425",
          str(offsets.BUILD_MAP.get("iPhone19,4")))
    check("version_of('24A94425') == '27.1'",
          offsets.version_of("24A94425") == "27.1",
          str(offsets.version_of("24A94425")))
    t194 = offsets.resolve("iPhone19,4", "27.1")
    check("iPhone19,4/27.1 resolves strictly from its own scan",
          t194.build == "24A94425" and t194.models == ["iPhone19,4"],
          f"{t194.build} {t194.models}")
    check("iPhone19,4/27.1 _stat64 == 0x1e86cfe48 (consumer __AUTH +0x88)",
          t194["_stat64"] == 0x1E86CFE48, hex(t194["_stat64"]))
    check("iPhone19,4/27.1 consumer slots (_fstat64/_read/_lstat64)",
          (t194["_fstat64"], t194["_read"], t194["_lstat64"]) ==
          (0x1E86CFE60, 0x1E86CFEA8, 0x1E86D0070))
    check("iPhone19,4/27.1 producer slab == 0x2718e5140",
          t194.producer == 0x2718E5140, hex(t194.producer or 0))
    check("iPhone19,4/27.1 producer slots (_close/_dup/_lseek/_open/_write)",
          (t194["_close"], t194["_dup"], t194["_lseek"], t194["_open"],
           t194["_write"]) == (0x2718E5310, 0x2718E5338, 0x2718E5438,
                                0x2718E5478, 0x2718E5540))
    check("iPhone19,4/27.1 pivot slot == 0x1eb654e80 -> 0x1a34d262c",
          (t194["pivot"], t194.targets["pivot"]) == (0x1EB654E80, 0x1A34D262C),
          f"{t194['pivot']:#x} -> {t194.targets['pivot']:#x}")
    # the table shape is the family invariant; only VAs moved on 27.1
    check("A20 27.1 keeps the family consumer layout (_stat64 +0x18/+0x60/+0x228)",
          (t194["_fstat64"] - t194["_stat64"], t194["_read"] - t194["_stat64"],
           t194["_lstat64"] - t194["_stat64"]) == (0x18, 0x60, 0x228)
          and not t194.layout_deltas)
    check("A20 27.1 keeps the family producer layout (_close+0x28/0x128/0x168/0x230)",
          (t194["_dup"] - t194["_close"], t194["_lseek"] - t194["_close"],
           t194["_open"] - t194["_close"], t194["_write"] - t194["_close"]) ==
          (0x28, 0x128, 0x168, 0x230))
    check("A20 27.1 relocates every slot off 24A446 by one slab delta",
          {t194[s] - t192[s] for s in ("_stat64", "_fstat64", "_read", "_lstat64")}
          == {-0x684C0}
          and {t194[s] - t192[s] for s in ("_close", "_dup", "_lseek", "_open",
                                           "_write")} == {0x7C340}
          and t194["pivot"] - t192["pivot"] == -0x83F20,
          str({s: hex(t194[s] - t192[s])
               for s in ("_stat64", "_fstat64", "_read", "_lstat64",
                         "_close", "_dup", "_lseek", "_open", "_write")}))
    check("A20 27.1 targets moved with the images (kernel +0x90e000, pivot +0xba74)",
          t194.targets["_stat64"] - t192.targets["_stat64"] == 0x90E000
          and t194.targets["pivot"] - t192.targets["pivot"] == 0xBA74)
    check("A20 27.1 is exactly 12 slots, none shared with 24A446",
          len(t194) == 12 and not set(t194.values()) & set(t192.values()))
    check("A20/24A94425 _writev/_mkstemp follow the same two relations",
          (t194["_writev"], t194.targets["_writev"]) ==
          (0x2718E5548, 0x236659188) and
          t194["_mkstemp"] == 0x2718E5468 and
          t194["_writev"] - t192["_writev"] == 0x7C340 and
          t194["_mkstemp"] - t192["_mkstemp"] == 0x7C340 and
          t194.label_of("_writev") == "DERIVED")
    # _mkstemp was measured on the Duo's own 27.1 cache (scan_194_r2.json).
    check("A20/24A94425 _mkstemp measured: slot/target/qword",
          (t194["_mkstemp"], t194.targets["_mkstemp"], t194.qwords["_mkstemp"]) ==
          (0x2718E5468, 0x187E2CE40, 0x8010000007E2CE40)
          and t194.label_of("_mkstemp") == "MEASURED"
          and "_mkstemp" not in t194.unavailable,
          f"{t194['_mkstemp']:#x} {t194.provenance_of('_mkstemp')}")
    check("iPhone19,4 on 27.1 is a candidate (measured, not promoted)",
          offsets.support_of("iPhone19,4", "24A94425") == "candidate"
          and t194.candidate and t194.supported is False
          and t194.support == "candidate" and t194.os_version == "27.1",
          f"{t194.support}/{t194.os_version}")
    for f in (lambda: offsets.resolve("iPhone19,4", "27.1", require_supported=True),
              lambda: offsets.resolve("iPhone19,4", "24A94425",
                                      require_supported=True)):
        check("require_supported refuses the 27.1 candidate", _raises(f), "did not raise")
    # strict must still refuse a model whose own build was never measured: the
    # Duo cannot borrow the 18 Pro's 24A446 rows, and no model can borrow 27.1.
    for model, build in [("iPhone19,4", "24A446"), ("iPhone19,2", "24A94425"),
                         ("iPhone18,2", "24A94425")]:
        check(f"strict refuses {model}/{build} (no table for that body+build)",
              _raises(lambda m=model, b=build: offsets.resolve(m, b)),
              "did not raise")
    check("iPhone19,4 without a build is refused (two A20-family rows now)",
          _raises(lambda: offsets.resolve("iPhone19,4")))
    check("builds_for('iPhone19,4','27.1') == ['24A94425']",
          offsets.builds_for("iPhone19,4", "27.1") == ["24A94425"])
    check("iPhone19,4 ships no 27.0.x at all",
          not any(v.startswith("27.0")
                  for v in offsets.BUILD_MAP.get("iPhone19,4", {})))
    check("self_check passes on the 27.1 row", offsets.self_check(t194).ok,
          offsets.self_check(t194).text())

    lemon = offsets.resolve("iPhone99,11", "24A446")
    olive = offsets.resolve("iPad17,1", "24A446")
    check("Olive _fstat64 == Lemon _fstat64 - 0x4000",
          olive["_fstat64"] == lemon["_fstat64"] - 0x4000,
          f"{olive['_fstat64']:#x}")
    check("Olive _fstat64 == 0x1e84f8320", olive["_fstat64"] == 0x1E84F8320,
          hex(olive["_fstat64"]))
    check("Olive _stat64/_read/pivot",
          (olive["_stat64"], olive["_read"], olive["pivot"]) ==
          (0x1E84F8308, 0x1E84F8368, 0x1EB3A5358))
    check("Lemon producer slab == 0x27143c7f0", lemon.producer == 0x27143C7F0)
    check("Lemon producer slots (_open/_close/_dup/_lseek/_write)",
          (lemon["_open"], lemon["_close"], lemon["_dup"], lemon["_lseek"],
           lemon["_write"]) == (0x27143CB28, 0x27143C9C0, 0x27143C9E8,
                                0x27143CAE8, 0x27143CBF0))

    # ---- 1b. one model id, two cache builds (Lemon 24A446 / Guava 24A437) --
    guava = offsets.resolve("iPhone99,11", "24A437")
    check("iPhone99,11/24A437 resolves to the Guava VM row",
          guava.key == "vPhone Guava|24A437", guava.key)
    check("iPhone99,11/24A446 still resolves to Lemon",
          offsets.resolve("iPhone99,11", "24A446").key == "vPhone Lemon|24A446")
    check("Guava row carries the four briefed slots",
          all(guava.has(s) for s in ("_stat64", "_open", "_mkstemp", "_write")))
    check("Guava slots are the 24A437 producer slab (not Lemon's)",
          (guava["_open"], guava["_mkstemp"], guava["_write"]) ==
          (0x2714220C8, 0x2714220B8, 0x271422190),
          "%#x %#x %#x" % (guava["_open"], guava["_mkstemp"], guava["_write"]))
    check("Guava consumer slots equal Lemon's (.25 did not move)",
          (guava["_stat64"], guava["_fstat64"], guava["_read"], guava["_lstat64"])
          == (lemon["_stat64"], lemon["_fstat64"], lemon["_read"],
              lemon["_lstat64"]))
    check("Guava pivot is the 24A437 pivot",
          (guava["pivot"], guava.targets["pivot"]) ==
          (0x1EB3A9308, 0x1A353425C))
    check("Guava producer base == 0x271421d90", guava.producer == 0x271421D90)
    check("Guava support == supported (27.0)",
          guava.support == "supported" and guava.os_version == "27.0")
    check("Guava self-check passes", offsets.self_check(guava).ok,
          offsets.self_check(guava).text())
    check("iPhone99,11 without a build now refuses (two VM rows)",
          _raises(lambda: offsets.resolve("iPhone99,11")))
    check("VM profile maps guava -> iPhone99,11/24A437",
          offsets.VM_PROFILE.get("guava") == ("iPhone99,11", "24A437"))

    # ---- 2. static self-check (bit63/62/low32) ---------------------------
    for key in sorted(offsets.TABLES):
        chip, build = key.split("|", 1)
        table = offsets.SlotTable(key, offsets.TABLES[key])
        try:
            r = offsets.self_check(table)
            check(f"self_check {key}: {r.text()}", r.ok)
        except offsets.OffsetError as exc:
            check(f"self_check {key}", False, str(exc))

    # ---- 2b. the full 12-symbol file-I/O surface ------------------------
    # Every table but Olive carries all 12.  A row may still be slot-only when
    # its target is genuinely unavailable: it must then say so in `unavailable`
    # and carry no qword (never a guessed one).
    for key in sorted(offsets.TABLES):
        table = offsets.SlotTable(key, offsets.TABLES[key])
        if key == "vPhone Olive|24A446":
            check("Olive is the documented exception (no .54 producer pulled)",
                  not set(SLOT_SURFACE) <= set(table) and
                  {"producer", "_open", "_write"} <= set(table.unavailable))
            continue
        check(f"12-slot surface {key}", set(SLOT_SURFACE) <= set(table),
              f"missing {sorted(set(SLOT_SURFACE) - set(table))}")
        gaps = [s for s in SLOT_SURFACE if table.targets.get(s) is None]
        check(f"targets present or documented {key}",
              all(s in table.unavailable and not table.qwords.get(s)
                  for s in gaps),
              str({s: table.unavailable.get(s) for s in gaps}))
        check(f"labels for the whole surface {key}",
              all(table.label_of(s) in ("MEASURED", "DERIVED")
                  for s in SLOT_SURFACE),
              str({s: table.label_of(s) for s in SLOT_SURFACE
                   if table.label_of(s) not in ("MEASURED", "DERIVED")}))

    # ---- 3. layout invariant (RESEARCH.md §4.1.1) ------------------------
    for key in sorted(offsets.TABLES):
        table = offsets.SlotTable(key, offsets.TABLES[key])
        nc = prims.NativeCall(table, ut=0x1000, tb=0x2000, chunk_contents=0x3000)
        probs = nc.check_layout()
        check(f"layout {key}", not probs, str(probs))

    # ---- 4. strict resolution -------------------------------------------
    # The IPSW-pull notes (RESEARCH.md §4.4.4) MEASURED iPhone18,3/24A446 (the alias, 25/25)
    # and the A19|24B156 table (iPhone18,5's own 27.2.1 cache) -- both
    # RESOLVE strictly now; the still-refused pairs are the unmeasured ones.
    for model, build, why in [
        ("iPhone19,4", "24B156", "own builds, not downloaded"),
        ("iPhone18,3", "24A437", "the 17's 24A437 cache was not pulled"),
        ("iPhone18,3", "23G83", "A19 table is iPhone18,5's -- strict refuses the sibling"),
        ("iPhone19,7", "24A437", "the 19,7 24A437 cache was not pulled (the alias is expected but unmeasured)"),
        ("NOPE", "24A446", "unknown model"),
    ]:
        try:
            offsets.resolve(model, build)
            check(f"resolve refuses {model}/{build} ({why})", False, "did not raise")
        except offsets.OffsetError as exc:
            check(f"resolve refuses {model}/{build} ({why})", True, str(exc))

    check("strict=False escape hatch returns the family table",
          offsets.resolve("iPhone18,1", "24A446", strict=False)["_stat64"] == 0x1E84FC308)
    check("strict=False does not invent a build either",
          _raises(lambda: offsets.resolve("iPhone18,5", "26.6.2", strict=False)))

    # ---- 5. build versions alias to builds ------------------------------
    check("version 27.0.1 -> 24A446",
          offsets.resolve("iPhone18,4", "27.0.1")["pivot"] == 0x1EB3A9358)
    check("version 27.0 -> 24A437",
          offsets.resolve("iPhone18,4", "27.0")["pivot"] == 0x1EB3A9308)
    check("version 26.6.1 -> 23G83 (A19)",
          offsets.resolve("iPhone18,5", "26.6.1").build == "23G83")
    check("version 27.0.1 -> 24A446 on A19 too",
          offsets.resolve("iPhone18,5", "27.0.1").build == "24A446")
    check("26.6.2 (23G90) has no A19 table -- refused, not aliased",
          _raises(lambda: offsets.resolve("iPhone18,5", "26.6.2")))
    check("build omitted: unique build is inferred",
          offsets.resolve("iPad17,1").build == "24A446")
    check("build omitted: A19 (two builds) refuses to pick one",
          _raises(lambda: offsets.resolve("iPhone18,5")))
    check("build omitted: A20 (24A446 + 24B156) refuses to pick one",
          _raises(lambda: offsets.resolve("iPhone19,2")))
    try:
        offsets.resolve("iPhone18,2")
        check("build omitted: A19 Pro demands a build", False, "did not raise")
    except offsets.OffsetError:
        check("build omitted: A19 Pro demands a build", True)

    # ---- 6. detection overrides -----------------------------------------
    model, build = offsets.detect(env={"MODEL_ID": "iPhone18,4", "BUILD": "24A437"})
    check("detect(): env override", (model, build) == ("iPhone18,4", "24A437"),
          f"{model}/{build}")
    model, build = offsets.detect(env={"MODEL_ID": "iPad17,1"})
    check("detect(): env model only uses the default build",
          (model, build) == ("iPad17,1", "24A446"), f"{model}/{build}")

    # ---- 7. prims plans --------------------------------------------------
    ut, tb, chunk, buf = 0x1000_0000, 0x2000_0000, 0x3000_0000, 0x4000_0000
    nc = prims.NativeCall(t182, ut=ut, tb=tb, chunk_contents=chunk,
                          page=page_for(t182), site_a_callee=0x41414141)
    check("layout check passes for 24A446", nc.check_layout() == [])
    got = nc.verify()
    check("verify() gates the live slots", "_stat64" in got and got["_stat64"] != 0)

    plan = nc.stat64(b"/etc/hosts", buf)
    check("stat64 plan: path qword 0", plan.writes[ut + prims.UT_PATH] ==
          int.from_bytes(b"/etc/hos", "little"))
    check("stat64 plan: path qword 1", plan.writes[ut + prims.UT_ARG0] ==
          int.from_bytes(b"ts\x00\x00\x00\x00\x00\x00", "little"))
    check("stat64 plan: x1 is the buffer", plan.writes[ut + prims.UT_ARG1] == buf)
    check("stat64 plan: site-N slot is a live stat64 ref",
          plan.writes[tb + prims.TB_SITE_N] == prims.SlotRef("_stat64"))
    check("stat64 plan: NIL makes site A skip",
          plan.writes[ut + prims.UT_NIL] == prims.NIL and
          plan.writes[ut + prims.UT_CHUNK] == prims.CHUNK)

    fplan = nc.fstat64(7, buf)
    check("fstat64 plan: site-N callee is the live pivot",
          fplan.writes[tb + prims.TB_SITE_N] == prims.SlotRef("pivot"))
    check("fstat64 plan: pivot callee is the live fstat64",
          fplan.writes[ut + prims.UT_PATH] == prims.SlotRef("_fstat64"))
    check("fstat64 plan: x0=fd, x1=buf",
          fplan.writes[ut + prims.UT_ARG0] == 7 and
          fplan.writes[ut + prims.UT_ARG1] == buf)

    # RESEARCH.md §4.4.3 Q1/Q4: a <=8-byte path must NOT leave ut+8 as the zero
    # qword -- V(u+0x10,...) grows the IndexingHeader at u+8 and writes
    # publicLength=1 over the terminator ("/tmp/afr" became "/tmp/afr\x01").
    # The plan plants a nonzero terminator with a zero LOW BYTE (0x100) and
    # orders x1 (u+0x10) before the path qwords, so the grow can never touch
    # the path bytes.
    plan8 = nc.stat64(b"/tmp/afr", buf)
    check("stat64 plan: 8-byte path terminator qword is 0x100 (low byte 0)",
          plan8.writes[ut + prims.UT_ARG0] == 0x100,
          hex(plan8.writes[ut + prims.UT_ARG0]))
    check("stat64 plan: the terminator byte is the path's NUL, byte 9 reads 1",
          (0x100 & 0xff) == 0 and (0x100 >> 8) == 1)
    order = [a - ut for a in plan8.writes if ut <= a <= ut + prims.UT_PRIVA]
    check("stat64 plan: x1 (u+0x10) precedes the path qwords (u+0x0/u+0x8)",
          order.index(prims.UT_ARG1) < order.index(prims.UT_PATH) and
          order.index(prims.UT_ARG1) < order.index(prims.UT_ARG0), str(order))
    check("stat64 plan: direct rows are marked for the terminator gate",
          plan8.path_term is True and nc.stat64(b"/etc/hosts", buf).path_term)
    check("pivot plan: ut+8 is x0, not a path -- no terminator gate",
          nc.read(3, buf).path_term is False)
    splan = nc.site_a("_stat64", b"/tmp/afr", buf)
    check("site_a plan: same terminator fix and flag",
          splan.writes[ut + prims.UT_ARG0] == 0x100 and splan.path_term is True)
    # >8-byte paths keep their real tail bytes (the reorder protects them)
    check("stat64 plan: 10-byte path keeps its real tail qword",
          nc.stat64(b"/etc/hosts", buf).writes[ut + prims.UT_ARG0] ==
          int.from_bytes(b"ts\x00\x00\x00\x00\x00\x00", "little"))

    rplan = nc.read(3, buf)
    check("read plan: x0=fd, x1=buf", rplan.writes[ut + prims.UT_ARG0] == 3 and
          rplan.writes[ut + prims.UT_ARG1] == buf)
    try:
        nc.read(3, buf, 8)
        check("read(…, 8) refused (x2 is pinned to 1)", False, "did not raise")
    except ValueError:
        check("read(…, 8) refused (x2 is pinned to 1)", True)
    try:
        nc.write(1, buf, 2)
        check("write(…, 2) refused (x2 is pinned to 1)", False, "did not raise")
    except ValueError:
        check("write(…, 2) refused (x2 is pinned to 1)", True)

    oplan = nc.open(0x5000_0000, 0)
    check("open plan: x0 is the caller's path address",
          oplan.writes[ut + prims.UT_ARG0] == 0x5000_0000)

    # ---- 8. apply(): gate -> plant -> verify -> fire --------------------
    page = page_for(t182)
    nc2 = prims.NativeCall(t182, ut=ut, tb=tb, chunk_contents=chunk, page=page)
    result = nc2.apply(nc2.stat64(b"/etc/hosts", buf), page)
    check("apply(): planted live stat64 qword into Tb+0x20",
          page.mem[tb + prims.TB_SITE_N] == live(t182.targets["_stat64"]))
    check("apply(): fired the rung", page.triggered == ["siteN"], str(page.triggered))
    check("apply(): returns a read-back slot", "stat64" in result)

    # ---- 9. gate is fail-closed on the on-disk (static) qword -----------
    static_page = FakePage({t182["_stat64"]: t182.qwords["_stat64"]})
    bad = prims.NativeCall(t182, ut=ut, tb=tb, chunk_contents=chunk, page=static_page)
    try:
        bad.gate("_stat64")
        check("gate refuses the on-disk chained-fixup form", False, "did not raise")
    except prims.GateFail as exc:
        check("gate refuses the on-disk chained-fixup form", "not dyld-fixed" in str(exc),
              str(exc))

    # ---- 10. unavailable symbols are named, not guessed -----------------
    onc = prims.NativeCall(olive, ut=ut, tb=tb, chunk_contents=chunk,
                           page=page_for(olive))
    try:
        onc.open(0x5000_0000, 0)
        check("Olive _open refused with a reason", False, "did not raise")
    except offsets.UnsupportedSymbol as exc:
        check("Olive _open refused with a reason", "Olive .54 not pulled" in str(exc),
              str(exc))
    check("Olive producer is absent, not zero", olive.producer is None)
    check("Olive lstat64 is marked DERIVED", olive.label_of("_lstat64") == "DERIVED")
    check("Olive _open is marked UNAVAILABLE", olive.label_of("_open") == "UNAVAILABLE")
    for key in sorted(offsets.TABLES):
        table = offsets.SlotTable(key, offsets.TABLES[key])
        bad = [s for s in table if table.label_of(s) not in ("MEASURED", "DERIVED")]
        check(f"labels present for every slot {key}", not bad, str(bad))

    # ---- 11. the 24A446 census rows (RESEARCH.md §4.4.2) ----------------
    # The census device is A19 Pro (broad_24A446.json meta) -> those cells are
    # MEASURED-exact; Lemon is the census shifted +0x16A70 on the cm slab (its
    # own .54 anchors) and Olive only carries what its 3 sq anchors derive.
    a19_446 = offsets.resolve("iPhone18,4", "24A446")
    lemon_446 = offsets.resolve("iPhone99,11", "24A446")
    olive_446 = offsets.resolve("iPad17,1", "24A446")
    # census-exact on the census device (slot/target/qword)
    check("A19 Pro|24A446 _access is census-exact",
          a19_446["_access"] == 0x1e84fc2d8
          and a19_446.targets["_access"] == 0x237efe5c4
          and a19_446.qwords["_access"] == 0x80200000b7efe5c4,
          hex(a19_446.get("_access", 0)))
    check("A19 Pro|24A446 _getuid is census-exact (cm family qword)",
          a19_446["_getuid"] == 0x271425dc8
          and a19_446.qwords["_getuid"] == 0x80100000b7efeee8,
          hex(a19_446.get("_getuid", 0)))
    check("A19 Pro|24A446 _geteuid2 is DERIVED by adjacency (8 below _getegid)",
          a19_446["_geteuid2"] == 0x271425da0
          and a19_446.targets["_geteuid2"] == 0x237efeb18,
          hex(a19_446.get("_geteuid2", 0)))
    check("A19 Pro|24A446 _rmdir is DERIVED (the cell-identical sq slab)",
          a19_446["_rmdir"] == 0x1e84fc470
          and a19_446.targets["_rmdir"] == 0x237efdb20,
          hex(a19_446.get("_rmdir", 0)))
    # Lemon: cm slab +0x16A70 (the .54 shift), everything else census-exact
    check("Lemon _getuid slot = census +0x16A70, target census-exact",
          lemon_446["_getuid"] == 0x271425dc8 + 0x16A70
          and lemon_446.targets["_getuid"] == 0x237efeee8,
          hex(lemon_446.get("_getuid", 0)))
    check("Lemon _access is census-exact (the sq slab is .25-identical)",
          lemon_446["_access"] == 0x1e84fc2d8
          and lemon_446.targets["_access"] == 0x237efe5c4,
          hex(lemon_446.get("_access", 0)))
    check("Lemon _geteuid2 slot = census-adjacent +0x16A70",
          lemon_446["_geteuid2"] == 0x271425da0 + 0x16A70,
          hex(lemon_446.get("_geteuid2", 0)))
    # Olive: sq -0x4000, kernel text +0x26000; NO cm anchor -> cm rows absent;
    # C-target rows absent (no C anchor: Olive has no _mkstemp)
    check("Olive _access slot = census -0x4000, target +0x26000 (3 anchors)",
          olive_446.get("_access") == 0x1e84fc2d8 - 0x4000
          and olive_446.targets.get("_access") == 0x237efe5c4 + 0x26000,
          "%s/%s" % (hex(olive_446.get("_access", 0)),
                     hex(olive_446.targets.get("_access", 0))))
    check("Olive carries NO cm-family census row (no .54 anchor: never assumed)",
          "_getuid" not in olive_446 and "_close" not in olive_446,
          str([s for s in ("_getuid", "_close", "_open", "_mkstemp")
               if s in olive_446]))
    check("Olive carries NO C-target row (_getcwd: no libsystem_c anchor)",
          "_getcwd" not in olive_446,
          str([s for s in ("_getcwd", "_opendir", "_readdir", "_mkdtemp")
               if s in olive_446]))
    # the device-offset additions: the seven 24A437 census rows (RESEARCH.md §4.1.1, DERIVED
    # by the slab rules; the _opendir/_readdir targets are the FAMILY RULE's
    # -- SUBQ-SYSCALLS2's table was -0x1000 too low) and the 13 completion
    # rows on the 24A446 tables (4.2; _exit deliberately absent)
    for mdl, tbl437 in (("iPhone18,4", None),):
        pass
    t437b = offsets.resolve("iPhone18,4", "24A437")
    check("A19 Pro|24A437 carries the 7 census rows (SUBQ-DEVICES 4.1)",
          t437b["_mmap"] == 0x1e84fc4b8
          and t437b.targets["_mmap"] == 0x237efdd8c
          and t437b.qwords["_mmap"] == 0x80200000b7efdd8c
          and t437b["_opendir"] == 0x2714220e8
          and t437b.targets["_opendir"] == 0x187f04714
          and t437b["_symlink"] == 0x271422178
          and t437b.targets["_symlink"] == 0x237f059c4,
          hex(t437b.get("_mmap", 0)))
    check("the 7 census rows are label DERIVED + data-only (no row shape)",
          all(t437b.label_of(x) == "DERIVED"
              for x in ("_mmap", "_munmap", "_opendir", "_readdir",
                        "_chown", "_umask", "_symlink")))
    check("Guava carries the same 7 (its cache is cell-identical)",
          offsets.resolve("iPhone99,11", "24A437")["_umask"] == 0x271422180)
    check("A19 Pro|24A446 carries the 13 completion rows (SUBQ-DEVICES 4.2)",
          a19_446["_dirfd"] == 0x271425f68
          and a19_446.targets["_dirfd"] == 0x187f2d718
          and a19_446["_kpersona_get"] == 0x2714261a0
          and a19_446.targets["_kpersona_getpath"] == 0x237f18278
          and "_exit" not in a19_446
          and "_exit" not in lemon_446,
          str([x for x in ("_dirfd", "_kpersona_get", "_exit")
               if x in a19_446]))
    check("the completion rows are on BOTH 24A437 tables (the producer-slab " +
          "mapping: slot -0x3FF0 / target -0x1000; slot_table.txt carries " +
          "the _kpersona_* pair bit-identical)",
          t437b["_dirfd"] == 0x271421f78
          and t437b.targets["_dirfd"] == 0x187f2c718
          and t437b["_kpersona_get"] == 0x2714221b0
          and t437b.targets["_kpersona_get"] == 0x237efee30
          and offsets.resolve("iPhone99,11", "24A437")["_statfs"] == 0x271422170,
          hex(t437b.get("_dirfd", 0)))
    # the generator produces the full row set for the two anchored tables
    try:
        import sitea
        for mdl, tbl in (("iPhone18,4", a19_446), ("iPhone99,11", lemon_446)):
            rows446, _ = sitea.build(tbl, "7f3a11", run="nc")
            over = [k for k, v in rows446.items() if len(v) > 2048]
            check("%s|24A446: sitea.build generates the nc122 row set"
                  % mdl.split(",")[0],
                  {"hs1", "hs2", "cw", "ur1", "ur2", "ac_cf", "acw_hw",
                   "acw_tw", "id_e2", "id_u", "id_g", "id_eg",
                   "euid"} <= set(rows446) and not over,
                  "rows=%d over=%s" % (len(rows446), over))
    except Exception as exc:                    # pragma: no cover
        check("sitea.build for the 24A446 tables", False, str(exc)[:100])

    # ---- summary ---------------------------------------------------------
    print()
    if FAILS:
        print(f"FAIL: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        return 1
    print("PASS: all checks passed")
    return 0


def test_suite():
    assert run() == 0


if __name__ == "__main__":
    sys.exit(run())
