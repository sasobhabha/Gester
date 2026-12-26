#!/usr/bin/env python3
"""cmp_alias.py <scanA.json> <scanB.json> -- compare the key-0 IA surfaces of
two slotcensus/broadcensus scans (the alias-confirmation criterion: same
family+build => identical key-0 IA hits in slot, target and qword)."""
import json, sys

def key0(doc):
    out = {}
    for h in doc["hits"]:
        if h["kind"] != "auth" or h["key"] != 0 or h["addrdiv"] != 0 or h["div"] != 0:
            continue
        k = (h["sym"], h.get("owner"), h.get("owner_seg"))
        out.setdefault(k, []).append((hex(h["slot"]), hex(h["target"]), hex(h["q"])))
    return out

a, b = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
ka, kb = key0(a), key0(b)
print("meta A:", a.get("meta"), "cache:", a.get("cache"))
print("meta B:", b.get("meta"), "cache:", b.get("cache"))
print("key0 IA entries: A=%d B=%d (unique sym/owner/seg keys: A=%d B=%d)"
      % (sum(len(v) for v in ka.values()), sum(len(v) for v in kb.values()), len(ka), len(kb)))
same = True
for k in sorted(set(ka) | set(kb)):
    va, vb = ka.get(k), kb.get(k)
    if va != vb:
        same = False
        print("DIFF", k)
        print("   A:", va)
        print("   B:", vb)
print("KEY-0 IA SURFACE:", "IDENTICAL" if same else "DIFFERENT")

# also report the raw 157-hit level agreement (expected to differ per model)
ra = [(h["sym"], hex(h["slot"]), hex(h["q"])) for h in a["hits"]]
rb = [(h["sym"], hex(h["slot"]), hex(h["q"])) for h in b["hits"]]
print("raw hits: A=%d B=%d, common=%d, A-only=%d, B-only=%d"
      % (len(ra), len(rb), len(set(ra) & set(rb)),
         len(set(ra) - set(rb)), len(set(rb) - set(ra))))
