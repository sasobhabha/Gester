#!/usr/bin/env python3
"""audit_caps.py -- read-only audit: every verdict field / API path that
reads a chunk-buffer or stat-buffer region, with the CAP it enforces.

Checked on the working tree (should be clean); run before a commit.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = {
    "sitea": ROOT / "sitea.py",
    "emit": ROOT / "emit.py",
    "airpage": ROOT / "airpage.py",
    "marker": ROOT / "marker.py",
    "page": ROOT.parent / "w18-gcquiet4-gck-quiet2-pq.html",
    "glue": ROOT.parent / "nc-native.js",
}

BAD = []
for name, p in FILES.items():
    if not p.exists():
        continue
    s = p.read_text()
    # 1. hard length caps on decoded strings
    for m in re.finditer(r"(?:cwd|s|str|out)\.length\s*<\s*(\d+)", s):
        cap = int(m.group(1))
        if name in ("sitea", "airpage") and cap < 128:
            BAD.append((name, "length cap", cap, m.start()))
    # 2. short element windows on the getcwd buffer (h+0x300 => C[96..])
    for m in re.finditer(r"for\s*\(\s*(?:var )?i\s*=\s*96\s*;\s*i\s*<\s*(\d+)", s):
        hi = int(m.group(1))
        if hi < 160:   # 96..159 = 64 B -- the cryptex cwd needs more
            BAD.append((name, "getcwd window", hi, m.start()))
    # 3. hex/nibble truncations: `.slice(-2)` per byte is fine; `.slice(0,32)`
    #    on a decoded path is a cap
    for m in re.finditer(r"\.slice\(0\s*,\s*(\d+)\)", s):
        cap = int(m.group(1))
        if 8 <= cap <= 64 and name in ("sitea", "airpage"):
            BAD.append((name, "slice cap", cap, m.start()))

if BAD:
    for b in BAD:
        print("AUDIT %s: %s = %s (at %d)" % b)
    sys.exit(1)
print("audit: no caps below the 128 B decode floor")
