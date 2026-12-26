#!/usr/bin/env python3
"""offsets.py -- resolve dyld-cache slot addresses for the native-call primitives.

The native-call work calls libsystem functions through a chained-fixup slot that
lives in the dyld shared cache (see RESEARCH.md §4.1.1).  That slot is a
function of the cache *build*, not of the phone model: 24A437 and 24A446 move the
fd-producer slab by -0x3FF0 and the pivot slot by -0x50.  This module is the one
place that knows those numbers, so prims.py never carries a hardcoded constant.

    from offsets import resolve, detect, self_check
    model, build = detect()
    table = resolve(model, build)
    table["_stat64"]          # 0x1e84fc308 on iPhone18,2 / 24A446

Every address here is a dyld-cache VA.  `producer` is the base of the
libsystem_containermanager __AUTH slab that the -0x3FF0 build delta moves.

Provenance is recorded per symbol (MEASURED vs DERIVED).  Read it before
trusting a row: DERIVED rows are arithmetic on measured rows, not evidence.

Support surface: iOS 27.0 and 27.0.1 only.  Every table carries
`support: "supported" | "candidate" | "reference-unreachable"` (26.6.1/23G83 is
the frozen 17e unit, 27.2.1/24B156 is the A20 archive, and 27.1/24A94425 is the
Duo's measured, unpromoted candidate row) and `SUPPORTED` is derived from the
build map in offsets.json.  `resolve()` returns reference and candidate rows --
the data stays usable -- with `table.supported is False`; pass
`require_supported=True` to refuse one deliberately.  A candidate row is a
measured table we can drive, but promoting it to `supported` is a product
decision, not a data one: it stays `candidate` until an on-device roll says so.

No device access happens unless detect() is called, and detect() is read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_ROOT = HERE.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
import pwn_pmd  # noqa: E402  (shared resolver in the repo root)
OFFSETS_JSON = HERE / "offsets.json"

REBASE_BASE = 0x180000000

# device -> *default* chip.  Kept literal so a human can audit it; offsets.json
# carries the same map and test_offsets.py asserts the two agree.
#
# A model id can name more than one slot table, because a vPhone guest's table is
# keyed by its *cache build* and not by the product type it reports: the campaign
# id iPhone99,11 is Lemon on 24A446 and Guava on 24A437.  MODEL_CHIPS (below,
# from offsets.json) lists every chip a model may resolve to; resolve() picks by
# the requested build, so iPhone99,11 + 24A446 stays Lemon and
# iPhone99,11 + 24A437 is Guava.  MODEL_TO_CHIP stays the default for callers
# that pass no build.
MODEL_TO_CHIP = {
    "iPhone18,1": "A19 Pro",      # 17 Pro -- measured 24A446 (same slots as 18,2/18,4)
    "iPhone18,2": "A19 Pro",
    "iPhone18,4": "A19 Pro",
    "iPhone18,3": "A19",          # 17 -- cache never downloaded: no table
    "iPhone18,5": "A19",          # 17e -- measured 23G83 (26.6.1) and 24A446 (27.0.1)
    "iPhone19,2": "A20",
    "iPhone19,3": "A20",
    "iPhone19,4": "A20",          # Duo, own builds -- no table
    "iPhone19,7": "A20",
    "iPhone99,11": "vPhone Lemon",
    "iPad17,1": "vPhone Olive",
}

# VM name -> (model, default build), used when device.info does not expose them
VM_FALLBACK = {
    "lemon": ("iPhone99,11", "24A446"),
    "guava": ("iPhone99,11", "24A437"),
    "olive": ("iPad17,1", "24A446"),
    "grapes": ("iPhone99,11", "24A446"),
}

# VM name -> the campaign identity (model, build) of that guest.  A vPhone guest
# may report the *product type it was built from* rather than a VM-only id:
# Guava's device.info says iPhone18,4 while its cache is the 24A437 VM image whose
# slot table is `vPhone Guava|24A437`.  Keying the VM by name keeps resolve()
# honest -- the name is the operator's declaration of which guest booted, and the
# build is the cache the guest actually runs (read from device.info's
# ios_version, verified against the pulled subcache bytes).
VM_PROFILE = {
    "lemon": ("iPhone99,11", "24A446"),
    "guava": ("iPhone99,11", "24A437"),
}

# vphone-launchpad-cli addresses machines case-sensitively ("Lemon", not
# "lemon": `guest rpc lemon device.info` answers "No machine named lemon was
# found").  The env/default spelling stays lowercase; only the CLI argument is
# canonicalised, so detect() works with VPHONE_VM=lemon on the studio pwn.
VM_CLI_NAME = {
    "lemon": "Lemon",
    "guava": "Guava",
    "olive": "Olive",
    "grapes": "Grapes",
}


class OffsetError(RuntimeError):
    """No table, or a table that failed the self-check."""


class UnsupportedSymbol(KeyError):
    """This (chip, build) has no usable slot for the symbol."""


# --------------------------------------------------------------------- loading
def _load():
    with open(OFFSETS_JSON) as f:
        return json.load(f)


_DATA = _load()
TABLES = _DATA["tables"]          # public: tests and tooling enumerate this
_TABLES = TABLES
_VERSIONS = _DATA.get("versions", {})
# model id -> every chip its slot tables live under (Lemon/Guava share
# iPhone99,11 but are different cache builds).  Falls back to MODEL_TO_CHIP.
MODEL_CHIPS = _DATA.get("model_chips", {})

# ------------------------------------------------------------------- support
# We support iOS 27.0 and 27.0.1 and nothing else.  The version->build half of
# that statement lives in offsets.json (from tools/build-map.json, i.e. the real
# api.ipsw.me firmware list per model); SUPPORTED below is derived from it, and
# every table carries the resulting flag.  A `reference-unreachable` row is
# still a usable table -- 26.6.1/23G83 is the frozen 17e unit, 27.2.1/24B156 is
# the A20 archive -- but it is not a target: we have no primitives that reach
# those builds, so a caller has to ask for one deliberately
# (`require_supported=False` is the default; `True` refuses it).
# `candidate` sits between the two: a measured table for a build outside the
# series that we believe the chain could reach (27.1/24A94425, the Duo's first
# release).  It is data plus a hypothesis, never a target, until a roll proves it.
SUPPORT_POLICY = _DATA["support"]
BUILD_MAP = _DATA["build_map"]            # model -> {product version: build}
BUILD_VERSIONS = _DATA["build_versions"]  # build -> product version
SUPPORTED = tuple(sorted({v for v in BUILD_VERSIONS.values()
                          if v.startswith(SUPPORT_POLICY["series"])}))
# measured but not promoted: the product series does not cover them, and we have
# not (yet) got an on-device roll to justify changing that.  27.1/24A94425 is the
# Duo's first release, so this is the only row it could ever have.
CANDIDATES = tuple(sorted(SUPPORT_POLICY.get("candidates", [])))
CANDIDATE = "candidate"
REFERENCE_ONLY = "reference-unreachable"


def builds(chip: str) -> list[str]:
    return sorted(k.split("|", 1)[1] for k in _TABLES if k.split("|", 1)[0] == chip)


def chips_for(model_id: str) -> list[str]:
    """Every chip this model id may resolve to (default first)."""
    chips = MODEL_CHIPS.get(model_id)
    if chips:
        return list(chips)
    chip = MODEL_TO_CHIP.get(model_id)
    return [chip] if chip else []


def version_of(build: str | None) -> str | None:
    """BuildVersion -> ProductVersion, from the build map (27.0.1 -> 24A446)."""
    return None if build is None else BUILD_VERSIONS.get(build)


def builds_for(model_id: str, version: str | None = None):
    """The builds this model actually ships (optionally just one version)."""
    vs = BUILD_MAP.get(model_id, {})
    if version is not None:
        b = vs.get(version)
        return [b] if b else []
    return dict(vs)


def support_of(model_id: str, build: str | None = None) -> str:
    """'supported' | 'candidate' | 'reference-unreachable' for one
    (model, build).

    Consistency with resolve() (RESEARCH.md): "supported" means the
    strict resolve() answers for THIS body+build -- a build whose version
    the support policy promotes but that has no measured table listing the
    model (iPhone18,2 on 24A437: the table is the Air's, models=[iPhone18,4];
    iPhone19,3 on 24A437: no A20|24A437 table at all) is a CANDIDATE, never
    a promise.  The README documents that support never bypasses the strict
    model check; this makes the two tools say the same thing."""
    if model_id not in MODEL_TO_CHIP:
        raise OffsetError(f"unknown model {model_id!r}")
    build = _normalize_build(MODEL_TO_CHIP[model_id], build)
    if build is None:
        raise OffsetError(f"{model_id}: a build is required to judge support")
    version = version_of(build)
    if version is None:
        raise OffsetError(f"build {build} is not in the build map; cannot judge support")
    if version in SUPPORTED:
        key = f"{MODEL_TO_CHIP[model_id]}|{build}"
        tb = _TABLES.get(key)
        if tb is None or model_id not in tb.get("models", []):
            return CANDIDATE
        return "supported"
    return CANDIDATE if version in CANDIDATES else REFERENCE_ONLY


def _normalize_build(chip: str, build: str | None) -> str | None:
    if build is None:
        return None
    if any(k == f"{chip}|{build}" for k in _TABLES):
        return build
    for b in builds(chip):
        if _VERSIONS.get(chip, {}).get(build) == b:
            return b
    return build                      # let the caller produce a useful error


class SlotTable(dict):
    """{symbol: address}; also carries targets/qwords/provenance as attributes."""

    def __init__(self, key, entry):
        self.key = key
        self.chip = entry["chip"]
        self.build = entry["build"]
        self.label = entry.get("label", "")
        self.models = list(entry.get("models", []))
        self.source = entry.get("source", "")
        self.producer = int(entry["producer"], 16) if entry.get("producer") else None
        self.targets = {k: (int(v, 16) if v else None) for k, v in entry.get("targets", {}).items()}
        self.qwords = {k: (int(v, 16) if v else None) for k, v in entry.get("qwords", {}).items()}
        self.provenance = dict(entry.get("provenance", {}))
        self.labels = dict(entry.get("labels", {}))
        # per-build overrides of the relative-layout self-check (prims.check_layout).
        # Empty = the family default; A19/23G83 declares its measured _write delta.
        self.layout_deltas = {k: int(v, 16) for k, v in entry.get("layout_deltas", {}).items()}
        self.unavailable = dict(entry.get("unavailable", {}))
        # support surface: 27.0/27.0.1 are the only builds we target
        self.os_version = entry.get("os_version")
        self.support = entry.get("support", REFERENCE_ONLY)
        super().__init__((k, int(v, 16)) for k, v in entry["slots"].items())

    @property
    def supported(self) -> bool:
        return self.support == "supported"

    @property
    def candidate(self) -> bool:
        """Measured, drivable, but not promoted to the support surface."""
        return self.support == CANDIDATE

    # -- helpers -----------------------------------------------------------
    def require(self, symbol: str) -> int:
        try:
            return self[symbol]
        except KeyError:
            why = self.unavailable.get(symbol, "not in the distilled slot set")
            raise UnsupportedSymbol(f"{self.chip}/{self.build}: {symbol} unavailable -- {why}") from None

    def has(self, symbol: str) -> bool:
        return symbol in self

    def provenance_of(self, symbol: str) -> str:
        return self.provenance.get(symbol, "UNKNOWN")

    def label_of(self, symbol: str) -> str:
        """Coarse, machine-readable label: MEASURED / DERIVED / UNAVAILABLE."""
        return self.labels.get(symbol, "UNKNOWN")

    def summary(self) -> str:
        rows = [f"{s}=0x{a:x}" for s, a in sorted(self.items())]
        return (f"{self.chip} / {self.build}: " + ", ".join(rows)
                + (f"; producer=0x{self.producer:x}" if self.producer else "; producer=UNAVAILABLE"))

    def __repr__(self):
        return f"<SlotTable {self.key} slots={len(self)} support={self.support}>"


def resolve(model_id: str, build: str | None = None, strict: bool = True,
            require_supported: bool = False) -> SlotTable:
    """model/build -> SlotTable.

    build may be a BuildVersion ("24A446") or a ProductVersion ("27.0.1").

    A model id may hold more than one table (iPhone99,11 is Lemon on 24A446 and
    Guava on 24A437 -- see MODEL_CHIPS), so the chip is chosen by the requested
    build, not by the model alone.  With no build, a model whose chips offer
    exactly one build still infers it; anything else refuses rather than guess.

    strict=True refuses to hand a model another model's table (e.g. iPhone18,1
    is UNVERIFIED, iPhone19,4 has its own builds).
    require_supported=True additionally refuses a row outside the support
    surface -- both a reference row (24B156/27.2.1, 23G83/26.6.1) and a
    candidate row (24A94425/27.1); the default returns the data with
    table.supported False (and table.candidate True for the candidate rows).
    """
    chips = chips_for(model_id)
    if not chips:
        known = ", ".join(sorted(MODEL_TO_CHIP))
        raise OffsetError(f"unknown model {model_id!r}; known: {known}")

    if build is None:
        choices = sorted({b for c in chips for b in builds(c)})
        if len(choices) == 1:
            build = choices[0]
        elif not choices:
            raise OffsetError(f"{model_id} -> {'/'.join(chips)}: no measured table "
                              f"(cache not downloaded); refusing to guess")
        else:
            raise OffsetError(f"{model_id} -> {'/'.join(chips)}: build required, "
                              f"one of {choices}")

    # normalize a product-version spelling ("27.0") against any chip that knows
    # the build; only the (chip, build) pair that exists is used below.
    normalized = build
    for c in chips:
        b = _normalize_build(c, build)
        if f"{c}|{b}" in _TABLES:
            normalized = b
            break
    build = normalized

    key = entry = None
    for c in chips:
        k = f"{c}|{build}"
        if k in _TABLES:
            key, entry = k, _TABLES[k]
            break
    if entry is None:
        have = sorted({b for c in chips for b in builds(c)}) or ["none"]
        raise OffsetError(f"no table for {model_id} / {build} under {'/'.join(chips)} "
                          f"(have builds: {have}); "
                          f"re-derive from the cache, do not reuse another build's numbers")

    if strict and model_id not in entry["models"]:
        raise OffsetError(
            f"{model_id} is mapped to {key} but that table was measured on "
            f"{entry['models']}.  This model's cache is UNVERIFIED/UNMEASURED; "
            f"pass strict=False to reuse the family table.")
    table = SlotTable(key, entry)
    if require_supported and not table.supported:
        raise OffsetError(
            f"{key} is {table.support} (iOS {table.os_version}); only "
            f"{'/'.join(SUPPORTED)} are supported targets -- a {table.support} row "
            f"is measured data, not a build we claim to work on.  Pass "
            f"require_supported=False to read the data anyway.")
    return table


# ------------------------------------------------------------------ self-check
class SelfCheck:
    __slots__ = ("symbol", "qword", "target", "bit63", "bit62", "low32", "ok", "why")

    def __init__(self, symbol, qword, target, bit63, bit62, low32, ok, why):
        self.symbol, self.qword, self.target = symbol, qword, target
        self.bit63, self.bit62, self.low32 = bit63, bit62, low32
        self.ok, self.why = ok, why

    def __bool__(self):
        return self.ok

    def __repr__(self):
        return (f"<SelfCheck {self.symbol} {'PASS' if self.ok else 'FAIL'}: "
                f"qword=0x{self.qword:x} target=0x{self.target:x} "
                f"bit63={self.bit63} bit62={self.bit62} low32={'ok' if self.low32 else 'BAD'}>")

    def text(self) -> str:
        return (f"{self.symbol}: qword=0x{self.qword:x} -> target=0x{self.target:x}  "
                f"bit63={self.bit63} bit62={self.bit62} "
                f"low32{'' if self.low32 else ' MISMATCH'}  "
                f"{'PASS' if self.ok else 'FAIL (' + self.why + ')'}")


def decode_auth_rebase(qword: int) -> int:
    """chained-fixup auth rebase (bit63=1, bit62=0) -> absolute target."""
    return REBASE_BASE + (qword & 0xFFFFFFFF)


def is_auth_rebase(qword: int) -> bool:
    return bool((qword >> 63) & 1) and not bool((qword >> 62) & 1)


def self_check(table: SlotTable, symbol: str = "_stat64") -> SelfCheck:
    """Decode the cached chained-fixup qword and verify the static invariant.

    bit63 set, bit62 clear, low32 == target - 0x180000000  (RESEARCH.md §4.1.1)

    This checks the *on-disk cache* qword.  A live WebContent read is PAC-signed
    (bit63 clear), so prims.py gates it with a masked compare instead -- see
    prims.NativeCall.gate().
    """
    q = table.qwords.get(symbol)
    target = table.targets.get(symbol)
    if q is None or target is None:
        reason = table.provenance.get(symbol, "no qword/target recorded")
        raise OffsetError(f"{table.key}: cannot self-check {symbol} -- {reason}")
    bit63 = (q >> 63) & 1
    bit62 = (q >> 62) & 1
    low32 = (q & 0xFFFFFFFF) == ((target - REBASE_BASE) & 0xFFFFFFFF)
    ok = bit63 == 1 and bit62 == 0 and low32
    why = []
    if bit63 != 1:
        why.append("bit63 clear")
    if bit62 != 0:
        why.append("bit62 set")
    if not low32:
        why.append("low32 != target-0x180000000")
    if q == 0:
        why.append("qword is zero")
    return SelfCheck(symbol, q, target, bit63, bit62, low32, ok, ", ".join(why))


def assert_self_check(table: SlotTable, symbol: str = "_stat64") -> SelfCheck:
    r = self_check(table, symbol)
    if not r.ok:
        raise OffsetError(f"{table.key}: self-check failed: {r.text()}")
    return r


# ------------------------------------------------------------------- detection
class DetectError(RuntimeError):
    pass


def _default_build(model: str) -> str | None:
    cands = sorted({b for c in chips_for(model) for b in builds(c)})
    return cands[0] if len(cands) == 1 else None


def _detect_physical(timeout: float = 25.0):
    """pymobiledevice3 lockdown info --json (USB), read-only."""
    try:
        base = pwn_pmd.resolve(env=os.environ, python=sys.executable)[0]
    except pwn_pmd.PmdError as exc:
        raise DetectError(str(exc)) from None
    argv = base + ["lockdown", "info", "--json"]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise DetectError("pymobiledevice3 not installed; %s"
                          % pwn_pmd.INSTALL_HINT) from None
    except subprocess.TimeoutExpired:
        raise DetectError("pymobiledevice3 lockdown info timed out") from None
    if p.returncode != 0:
        raise DetectError("pymobiledevice3: " + (p.stderr or p.stdout).strip()[:200])
    try:
        info = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise DetectError("pymobiledevice3 did not return JSON") from None
    model = info.get("ProductType") or info.get("ProductTypeName")
    build = info.get("BuildVersion") or info.get("BuildID")
    if not model:
        raise DetectError("lockdown info has no ProductType")
    if not build:
        build = _VERSIONS.get(MODEL_TO_CHIP.get(model, ""), {}).get(info.get("ProductVersion", ""))
    if not build:
        raise DetectError(f"lockdown info for {model} has no BuildVersion")
    return model, build


def _detect_vm(name: str | None, timeout: float) -> tuple[str, str]:
    """vphone-launchpad-cli guest rpc <name> device.info {} -- read-only."""
    cli = os.environ.get("VPHONE_CLI") or shutil.which("vphone-launchpad-cli")
    if not cli:
        raise DetectError("vphone-launchpad-cli not found")
    name = name or os.environ.get("VPHONE_VM") or os.environ.get("VPHONE_DEVICE") or "lemon"
    cli_name = VM_CLI_NAME.get(name.lower(), name)
    body = "{}"
    # vphone_lib runs the CLI on the Mac; allow the same ssh indirection
    host = os.environ.get("W18_VPHONE_SSH")
    remote = [cli, "guest", "rpc", cli_name, "device.info", body]
    if host and host not in ("", "local", "localhost", "127.0.0.1"):
        import shlex
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host,
                " ".join(shlex.quote(a) for a in remote)]
    else:
        argv = remote
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise DetectError(f"device.info failed: {exc!r}") from None
    if p.returncode != 0:
        raise DetectError("device.info rc=%d: %s" % (p.returncode, (p.stderr or p.stdout).strip()[:200]))
    try:
        outer = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise DetectError("device.info did not return JSON") from None
    info = outer.get("result") if isinstance(outer, dict) and outer.get("ok") else outer
    if not isinstance(info, dict):
        raise DetectError("device.info result is not an object")

    # A vPhone guest's own `model` may be the product type it was built from
    # (Guava reports iPhone18,4) while its cache is a VM image with its own slot
    # table.  The VM name is the operator's declaration of which guest booted, so
    # it wins; device.info still supplies the boot uuid/ios_version for the log,
    # and a build field, when present, is honoured if a table exists for it.
    profile = VM_PROFILE.get(name.lower())
    if profile:
        pmodel, pbuild = profile
        reported = (info.get("build") or info.get("BuildVersion")
                    or info.get("build_version") or info.get("os_build"))
        if reported:
            for c in chips_for(pmodel):
                b = _normalize_build(c, reported)
                if f"{c}|{b}" in _TABLES:
                    return pmodel, b
        return pmodel, pbuild

    model = (info.get("product_type") or info.get("ProductType")
             or info.get("hw_machine") or info.get("model"))
    build = (info.get("build") or info.get("BuildVersion") or info.get("build_version")
             or info.get("os_build"))
    if not model or not build:
        fb = VM_FALLBACK.get(name.lower())
        if fb:
            model = model or fb[0]
            build = build or _VERSIONS.get(MODEL_TO_CHIP.get(model, ""), {}).get(
                info.get("os_version", ""), fb[1])
    if not model:
        raise DetectError(f"device.info for VM {name!r} has no model field")
    if not build:
        raise DetectError(f"device.info for {model} has no build field")
    return model, build


def detect(source: str = "auto", timeout: float = 25.0,
           env=os.environ) -> "tuple[str, str | None]":
    """(model_id, build).  env overrides first, then USB, then the vPhone VM.

    MODEL_ID / BUILD (or PRODUCT_TYPE / BUILD_VERSION) short-circuit everything.
    source: "auto" | "physical" | "vm" | "env".
    """
    model = env.get("MODEL_ID") or env.get("PRODUCT_TYPE")
    build = env.get("BUILD") or env.get("BUILD_VERSION")
    if model:
        return model, build or _default_build(model)
    if source == "env":
        raise DetectError("MODEL_ID/BUILD not set")

    errors = []
    if source in ("auto", "physical"):
        try:
            return _detect_physical(timeout)
        except DetectError as exc:
            errors.append(f"physical: {exc}")
    if source in ("auto", "vm"):
        try:
            return _detect_vm(env.get("VPHONE_VM") or env.get("VPHONE_DEVICE"), timeout)
        except DetectError as exc:
            errors.append(f"vm: {exc}")
    raise DetectError("cannot detect the device; set MODEL_ID and BUILD "
                      "(e.g. MODEL_ID=iPhone18,4 BUILD=24A437). Tried: " + "; ".join(errors))


# ------------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", help="override MODEL_ID")
    ap.add_argument("--build", help="override BUILD")
    ap.add_argument("--detect", action="store_true", help="run read-only detection")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--list", action="store_true", help="list every table")
    a = ap.parse_args(argv)

    if a.list:
        for key, e in _TABLES.items():
            print(f"{key:24s} slots={len(e['slots']):2d} producer={e.get('producer')}")
        return 0

    model, build = a.model, a.build
    if a.detect:
        model, build = detect()
        print(f"detected: {model} / {build}")
    if not model:
        ap.error("--model or --detect required")
    table = resolve(model, build)
    print(table.summary())
    print(f"  source: {table.source}")
    if a.self_check:
        r = self_check(table)
        print("  " + r.text())
        if not r.ok:
            return 1
    if a.json:
        print(json.dumps(dict(table), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
