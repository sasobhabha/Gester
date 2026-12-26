#!/usr/bin/env python3
"""emit_table.py <scan.json> --pivot-slot 0x.. --pivot-qword 0x.. --pivot-target 0x.. \
                --chip A19 --build 23G83 --models iPhone18,5

Turn a slotcensus.py scan into the exact table shape native-call/offsets.json
uses, and refuse to emit unless the invariants hold:

  * consumer layout   _stat64 +0, _fstat64 +0x18, _read +0x60, _lstat64 +0x228
  * producer layout   _close +0, _dup +0x28, _lseek +0x128, _open +0x168, _write +0x230
  * every qword is auth-rebase with low32 == target - 0x180000000
  * every slot is key IA (0), addrDiv 0, diversity 0

Prints the JSON table on stdout.  Read-only.
"""
import sys
import json
import argparse

REBASE = 0x180000000

CONSUMER = [("_stat64", 0x000), ("_fstat64", 0x018), ("_read", 0x060), ("_lstat64", 0x228)]
PRODUCER = [("_close", 0x000), ("_dup", 0x028), ("_lseek", 0x128),
            ("_open", 0x168), ("_write", 0x230)]
CONS_IMG = "/usr/lib/system/libsqlite3.dylib"
PROD_IMG = "/usr/lib/system/libsystem_containermanager.dylib"

ap = argparse.ArgumentParser()
ap.add_argument("scan")
ap.add_argument("--pivot-slot", required=True)
ap.add_argument("--pivot-qword", required=True)
ap.add_argument("--pivot-target", required=True)
ap.add_argument("--chip", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--models", required=True)
ap.add_argument("--label", default="")
a = ap.parse_args()

doc = json.load(open(a.scan))
hits = doc["hits"]
problems = []


def pick(sym, img, seg):
    c = [h for h in hits if h["sym"] == sym and h["owner"] == img and h["owner_seg"] == seg]
    if not c:
        c = [h for h in hits if h["sym"] == sym]
    if len(c) != 1:
        problems.append("%s: %d candidates %s" % (sym, len(c), [(hex(h["slot"]), h["owner"]) for h in c]))
        return None
    return c[0]


def authseg(img, which="__AUTH"):
    e = doc["images"].get(img)
    if not e or which not in e["segs"]:
        problems.append("%s: no %s in %s" % (img, which, sorted((e or {}).get("segs", {}))))
        return None
    return int(e["segs"][which][0], 16)


cons_base = authseg(CONS_IMG)
prod_base = authseg(PROD_IMG)

slots, targets, qwords, prov, labels = {}, {}, {}, {}, {}
if cons_base is not None:
    for sym, delta in CONSUMER:
        h = pick(sym, CONS_IMG, "__AUTH")
        if h is None:
            continue
        if h["slot"] != cons_base + delta:
            problems.append("consumer %s at %#x, expected base+%#x = %#x"
                            % (sym, h["slot"], delta, cons_base + delta))
        if h["key"] != 0 or h["addrdiv"] != 0 or h["div"] != 0:
            problems.append("consumer %s not key-IA/div0: key=%d ad=%d div=%#x"
                            % (sym, h["key"], h["addrdiv"], h["div"]))
        slots[sym] = h["slot"]
        targets[sym] = h["target"]
        qwords[sym] = h["q"]
if prod_base is not None:
    for sym, delta in PRODUCER:
        h = pick(sym, PROD_IMG, "__AUTH")
        if h is None:
            continue
        if h["slot"] != prod_base + delta:
            problems.append("producer %s at %#x, expected base+%#x = %#x"
                            % (sym, h["slot"], delta, prod_base + delta))
        if h["key"] != 0 or h["addrdiv"] != 0 or h["div"] != 0:
            problems.append("producer %s not key-IA/div0: key=%d ad=%d div=%#x"
                            % (sym, h["key"], h["addrdiv"], h["div"]))
        slots[sym] = h["slot"]
        targets[sym] = h["target"]
        qwords[sym] = h["q"]

pslot = int(a.pivot_slot, 16)
pq = int(a.pivot_qword, 16)
pt = int(a.pivot_target, 16)
slots["pivot"], targets["pivot"], qwords["pivot"] = pslot, pt, pq

for sym, q in qwords.items():
    t = targets[sym]
    if (q >> 63) != 1 or ((q >> 62) & 1) != 0:
        problems.append("%s: qword %016x not auth-rebase" % (sym, q))
    elif (q & 0xFFFFFFFF) != ((t - REBASE) & 0xFFFFFFFF):
        problems.append("%s: low32 %#x != target %#x - REBASE" % (sym, q & 0xFFFFFFFF, t))
for sym in [s for s, _ in CONSUMER]:
    if sym not in slots:
        problems.append("missing consumer %s" % sym)
for sym in [s for s, _ in PRODUCER]:
    if sym not in slots:
        problems.append("missing producer %s" % sym)

if problems:
    print("REFUSING to emit:", file=sys.stderr)
    for p in problems:
        print("  " + p, file=sys.stderr)
    sys.exit(1)

for sym in slots:
    prov[sym] = "MEASURED"
    labels[sym] = "MEASURED"

table = {
    "chip": a.chip,
    "build": a.build,
    "label": a.label or ("%s, build %s, measured from the extracted dyld shared cache"
                         % (a.chip, a.build)),
    "models": [m.strip() for m in a.models.split(",") if m.strip()],
    "producer": hex(prod_base) if prod_base is not None else None,
    "slots": {k: hex(v) for k, v in slots.items()},
    "targets": {k: hex(v) for k, v in targets.items()},
    "qwords": {k: hex(v) for k, v in qwords.items()},
    "provenance": prov,
    "labels": labels,
    "source": a.scan,
}
print(json.dumps(table, indent=2))
print("# consumer __AUTH base %#x ; producer slab base %#x" % (cons_base or 0, prod_base or 0),
      file=sys.stderr)
