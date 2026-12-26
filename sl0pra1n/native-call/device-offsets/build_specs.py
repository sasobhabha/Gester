#!/usr/bin/env python3
"""Build the final add-only spec JSONs from the measured artifacts.

Inputs (device-offsets/):
  studio-ref/tab_24A437_a20.json        - emitted A20|24A437 12-slot surface
  a20/a20_24A446_rows_measured.json     - 27 census rows, A20|24A446
  a20/a20_24A437_rows_measured.json     - 27 census rows, A20|24A437
  a20/a20_24B156_rows_measured.json     - 27 census rows, A20|24B156 (pending)
Outputs device-offsets/specs/*.json
"""
import json, os, sys

os.makedirs("specs", exist_ok=True)

def load(p):
    return json.load(open(p))

# --- A20|24A437 full table: 12-slot surface + 27 census rows -------------
tab = load("studio-ref/tab_24A437_a20.json")
r437 = load("a20/a20_24A437_rows_measured.json")
slots = dict(tab["slots"]); targets = dict(tab["targets"]); qwords = dict(tab["qwords"])
prov = dict(tab["provenance"]); labels = dict(tab["labels"])
for sym, r in r437["rows"].items():
    if sym in slots:
        continue
    slots[sym] = r["slot"]; targets[sym] = r["target"]; qwords[sym] = r["qword"]
    prov[sym] = "MEASURED"; labels[sym] = "MEASURED"
table437 = {
    "chip": "A20", "build": "24A437",
    "label": "A20, iOS 27.0 (24A437), measured from the extracted iPhone19,3 dyld shared cache",
    "models": ["iPhone19,3"],
    "producer": tab["producer"],
    "slots": slots, "targets": targets, "qwords": qwords,
    "provenance": prov, "labels": labels,
    "source": "slotcensus.py/broadcensus_rmdir.py scan of 24A437__iPhone19,3 (remote-selective ipsw extraction); pivot via pivotfind",
}
json.dump(table437, open("specs/A20-24A437-table.json", "w"), indent=1)
print("A20|24A437 table: %d slots (9 syscalls + pivot + %d census rows)"
      % (len(slots), len(slots) - 10))

# --- rows-only specs for the existing A20 tables --------------------------
for name, f in (("A20-24A446-census-rows.json", "a20/a20_24A446_rows_measured.json"),
                ("A20-24A437-census-rows.json", "a20/a20_24A437_rows_measured.json")):
    d = load(f)
    json.dump(d, open("specs/" + name, "w"), indent=1)
    print(name, ": %d/%d measured" % (d["n_measured"], d["n_expected"]))
if os.path.exists("a20/a20_24B156_rows_measured.json"):
    d = load("a20/a20_24B156_rows_measured.json")
    json.dump(d, open("specs/A20-24B156-census-rows.json", "w"), indent=1)
    print("A20-24B156-census-rows.json: %d/%d measured" % (d["n_measured"], d["n_expected"]))
else:
    print("A20|24B156 rows pending")
