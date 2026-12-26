#!/usr/bin/env python3
"""emittab.py <cache_dir> <scan.json> --pivot-slot 0x.. --pivot-qword 0x.. \
              --pivot-target 0x.. --chip A19 --build 23G83 --models iPhone18,5

Build the native-call table for one extracted dyld shared cache from a
slotcensus.py scan, in exactly the shape native-call/offsets.json uses.

Refuses to emit unless:
  * consumer slots   = libsqlite3 __AUTH base + [_stat64 0, _fstat64 0x18,
                       _read 0x60, _lstat64 0x228]
  * producer slots   = libsystem_containermanager __AUTH base + [_close 0x1d0-family,
                       _dup, _lseek, _open, _write] (deltas measured, not assumed:
                       any delta set is accepted as long as all five agree with
                       each other and their qwords are auth-rebase / key IA / div 0)
  * every qword is auth-rebase with low32 == target - 0x180000000

Read-only: the cache dir is only read.
"""
import sys
import json
import argparse
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "slotcensus", Path(__file__).resolve().parent / "slotcensus.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

REBASE = 0x180000000
CONSUMER = ["_stat64", "_fstat64", "_read", "_lstat64"]
PRODUCER = ["_close", "_dup", "_lseek", "_open", "_write"]
CONS_IMG = "/usr/lib/libsqlite3.dylib"
PROD_IMG = "/usr/lib/system/libsystem_containermanager.dylib"
KERN_IMG = "/usr/lib/system/libsystem_kernel.dylib"

ap = argparse.ArgumentParser()
ap.add_argument("cache")
ap.add_argument("scan")
ap.add_argument("--pivot-slot", required=True)
ap.add_argument("--pivot-qword", required=True)
ap.add_argument("--pivot-target", required=True)
ap.add_argument("--chip", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--models", required=True)
ap.add_argument("--label", default="")
a = ap.parse_args()

c = sc.Cache(a.cache)
doc = json.load(open(a.scan))
hits = doc["hits"]
problems = []


def seg_base(img, seg):
    base = None
    for addr, p in c.images:
        if p == img:
            base = addr
            break
    if base is None:
        problems.append("%s: image not in cache" % img)
        return None
    _a, segs, _s = c.macho_info(base)
    if not segs or seg not in segs:
        problems.append("%s: %s not present (%s)" % (img, seg, sorted(segs or {})))
        return None
    return segs[seg][0], base


def pick(syms, img, seg):
    got = {}
    for h in hits:
        if h["sym"] in syms and h["owner"] == img and h["owner_seg"] == seg:
            got.setdefault(h["sym"], []).append(h)
    out = {}
    for s in syms:
        lst = got.get(s, [])
        if len(lst) != 1:
            problems.append("%s: %d hits in %s %s %s"
                            % (s, len(lst), img, seg, [(hex(h["slot"]), h["file"]) for h in lst]))
            continue
        out[s] = lst[0]
    return out


cons = seg_base(CONS_IMG, "__AUTH") if True else None
prod = seg_base(PROD_IMG, "__AUTH")
kern = seg_base(KERN_IMG, "__TEXT")

slots, targets, qwords = {}, {}, {}
deltas, drift = {}, []
cons_hits = pick(CONSUMER, CONS_IMG, "__AUTH")
prod_hits = pick(PRODUCER, PROD_IMG, "__AUTH")

if cons:
    cbase = cons[0]
    for sym in CONSUMER:
        h = cons_hits.get(sym)
        if not h:
            continue
        slots[sym], targets[sym], qwords[sym] = h["slot"], h["target"], h["q"]
        if h["key"] != 0 or h["addrdiv"] != 0 or h["div"] != 0:
            problems.append("consumer %s not key-IA/div0" % sym)
    # relative layout is the invariant (RESEARCH.md §4.1.1); the offset of
    # _stat64 from its __AUTH segment base is NOT assumed.
    for sym, delta in [("_fstat64", 0x18), ("_read", 0x60), ("_lstat64", 0x228)]:
        if sym in slots and "_stat64" in slots and slots[sym] != slots["_stat64"] + delta:
            problems.append("consumer %s at %#x, layout says _stat64+%#x=%#x"
                            % (sym, slots[sym], delta, slots["_stat64"] + delta))
    if "_stat64" in slots:
        deltas["_stat64_from_base"] = slots["_stat64"] - cbase
if prod:
    pbase = prod[0]
    for sym in PRODUCER:
        h = prod_hits.get(sym)
        if not h:
            continue
        slots[sym], targets[sym], qwords[sym] = h["slot"], h["target"], h["q"]
        deltas[sym] = h["slot"] - pbase
        if h["key"] != 0 or h["addrdiv"] != 0 or h["div"] != 0:
            problems.append("producer %s not key-IA/div0" % sym)
    # The A19 Pro / A20 slab keeps _dup +0x28, _lseek +0x128, _open +0x168,
    # _write +0x230 relative to _close; A19 23G83 puts _write/_writev 8 bytes
    # earlier (measured).  Drift is therefore reported, not refused: the qword,
    # key IA and div 0 checks below are what decide.
    for sym, delta in [("_dup", 0x28), ("_lseek", 0x128), ("_open", 0x168),
                       ("_write", 0x230)]:
        if sym in slots and "_close" in slots and slots[sym] != slots["_close"] + delta:
            drift.append("producer %s at %#x, _close+%#x = %#x"
                         % (sym, slots[sym], delta, slots["_close"] + delta))

pslot, pq, pt = int(a.pivot_slot, 16), int(a.pivot_qword, 16), int(a.pivot_target, 16)
slots["pivot"], targets["pivot"], qwords["pivot"] = pslot, pt, pq

for sym, q in sorted(qwords.items()):
    t = targets[sym]
    if (q >> 63) != 1 or ((q >> 62) & 1) != 0:
        problems.append("%s: qword %016x not auth-rebase" % (sym, q))
    elif (q & 0xFFFFFFFF) != ((t - REBASE) & 0xFFFFFFFF):
        problems.append("%s: low32 %#x != target %#x - REBASE" % (sym, q & 0xFFFFFFFF, t))
for sym in CONSUMER + PRODUCER:
    if sym not in slots:
        problems.append("missing %s" % sym)

if drift:
    print("delta drift (measured, informational):", file=sys.stderr)
    for d in drift:
        print("  " + d, file=sys.stderr)

info = {
    "consumer_auth_base": cons and hex(cons[0]),
    "producer_auth_base": prod and hex(prod[0]),
    "kernel_text_base": kern and hex(kern[0]),
    "producer_deltas": {k: hex(v) for k, v in deltas.items()},
}

if problems:
    print("REFUSING to emit:", file=sys.stderr)
    for p in problems:
        print("  " + p, file=sys.stderr)
    print(json.dumps(info, indent=1), file=sys.stderr)
    sys.exit(1)

table = {
    "chip": a.chip,
    "build": a.build,
    "label": a.label or ("%s, build %s, measured from the extracted dyld shared cache"
                         % (a.chip, a.build)),
    "models": [m.strip() for m in a.models.split(";") if m.strip()],
    "producer": hex(prod[0]) if prod else None,
    "slots": {k: hex(v) for k, v in slots.items()},
    "targets": {k: hex(v) for k, v in targets.items()},
    "qwords": {k: hex(v) for k, v in qwords.items()},
    "provenance": {k: "MEASURED" for k in slots},
    "labels": {k: "MEASURED" for k in slots},
    "source": "dyld shared cache scan (slotcensus.py) of %s; %s"
              % (Path(a.cache).name, Path(a.scan).name),
}
print(json.dumps(table, indent=2))
print(json.dumps(info, indent=1), file=sys.stderr)
