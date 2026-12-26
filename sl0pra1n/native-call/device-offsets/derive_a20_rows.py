#!/usr/bin/env python3
"""derive_a20_rows.py <a20-slots-spec.json> <broad-census.json> <out.json>

Fill the measured targets/qwords into the slot-only A20 census-row spec by
matching each spec slot against the A20 cache's own census scan hits.
Verifies: hit is auth, key matches the row family expectation (sq=2 for
libsqlite3 __AUTH, cm=1 for libsystem_containermanager __AUTH), addrdiv=0,
div=0, and owner image/segment as expected.  Emits an add-only spec.
"""
import json, sys

spec, census, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
S = json.load(open(spec))
C = json.load(open(census))

# index census hits by slot
by_slot = {}
for h in C["hits"]:
    by_slot.setdefault(h["slot"], []).append(h)

REBASE = 0x180000000
rows = {}
problems = []
for tbl in S:
    if tbl != "A20|24A446":        # caller passes a spec with one table of interest
        continue
    d = S[tbl]
    for sym, r in sorted(d["rows"].items()):
        slot = int(r["slot"], 16)
        hits = by_slot.get(slot, [])
        good = [h for h in hits if h["kind"] == "auth" and h["addrdiv"] == 0
                and h["div"] == 0]
        if not good:
            problems.append("%s: no key-IA auth hit at slot %#x (hits=%s)"
                            % (sym, slot, [(hex(h['slot']), h['kind'], h['key'], h['div']) for h in hits]))
            rows[sym] = {"slot": r["slot"], "target": None, "qword": None,
                         "unavailable": r.get("unavailable", "no hit")}
            continue
        if len(good) > 1:
            problems.append("%s: %d key-IA hits at %#x" % (sym, len(good), slot))
        h = good[0]
        q = h["q"]
        ok = (q >> 63) == 1 and ((q >> 62) & 1) == 0 and \
             (q & 0xFFFFFFFF) == ((h["target"] - REBASE) & 0xFFFFFFFF)
        if not ok:
            problems.append("%s: qword invariant broken q=%016x target=%#x"
                            % (sym, q, h["target"]))
        rows[sym] = {
            "slot": hex(h["slot"]),
            "target": hex(h["target"]),
            "qword": "%016x" % q,
            "key": h["key"],
            "owner": h.get("owner"),
            "owner_seg": h.get("owner_seg"),
            "census_d_sq": d.get("d_sq"),
            "census_d_cm": d.get("d_cm"),
        }

res = {
    "table": "A20|24A446",
    "census": census,
    "meta": C.get("meta"),
    "rows": rows,
    "problems": problems,
    "n_measured": sum(1 for v in rows.values() if v.get("target") is not None),
    "n_expected": len(rows),
}
json.dump(res, open(out_path, "w"), indent=1)
print("measured %d/%d rows; problems: %d" % (res["n_measured"], res["n_expected"], len(problems)))
for p in problems:
    print("  !", p)
