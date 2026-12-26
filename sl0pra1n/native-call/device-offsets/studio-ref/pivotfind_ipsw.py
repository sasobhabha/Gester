#!/usr/bin/env python3
"""pivotfind.py <cache_dir> [--image WebCore] -- locate the native-call pivot.

The pivot is a WebCore __TEXT function whose body starts
    ldp x3,x0,[x0] ; braaz x3
i.e. bytes 030040a9 7f081fd6.  A chained-fixup auth-rebase slot in a
non-executable mapping points at it; that slot is the pivot slot.

Fast path: search each non-exec mapping for the little-endian 4-byte low32
of the candidate target (aligned to 8), then test the full qword for
bit63=1 / bit62=0.  Read-only.
"""
import sys
import struct
import importlib.util
from pathlib import Path

BIN = Path(__file__).resolve().parent / "slotcensus.py"
spec = importlib.util.spec_from_file_location("slotcensus", BIN)
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

PAT = bytes.fromhex("030040a97f081fd6")

d = sys.argv[1]
want = "WebCore"
if "--image" in sys.argv:
    want = sys.argv[sys.argv.index("--image") + 1]

c = sc.Cache(d)
print("files", len(c.files), "segs", len(c.seg), "images", len(c.images), file=sys.stderr)

img = [(a, p) for a, p in c.images if want in p]
print("images matching %r: %s" % (want, [(hex(a), p) for a, p in img]), file=sys.stderr)
if not img:
    print("no image match", file=sys.stderr)
    sys.exit(2)

found = []
for addr, path in img:
    _a, segs, _s = c.macho_info(addr)
    for name, (vm, vs) in (segs or {}).items():
        if not vs:
            continue
        data = c.rd(vm, vs)
        if not data:
            continue
        i = data.find(PAT)
        while i >= 0:
            found.append((vm + i, path, name, data[i:i + 24].hex()))
            i = data.find(PAT, i + 1)
print("pattern hits: %s" % ([(hex(a), p, n, hx) for a, p, n, hx in found]), file=sys.stderr)
if not found:
    print("pattern not found in %s" % want, file=sys.stderr)
    sys.exit(3)

for addr, path, name, hx in found:
    low = (addr - 0x180000000) & 0xFFFFFFFF
    marker = struct.pack("<I", low)
    print("== target %#x (%s %s) low32=%#x next24=%s" % (addr, path, name, low, hx))
    for b, sz, fo, fn, mp, ip in c.seg:
        if ip & 4:
            continue
        f = c._fh(fn)
        f.seek(fo)
        data = f.read(sz)
        i = data.find(marker)
        while i >= 0:
            if i % 8 == 0:
                q = struct.unpack_from("<Q", data, i)[0]
                if (q >> 63) == 1 and ((q >> 62) & 1) == 0:
                    print("   slot %#x q=%016x key=%d ad=%d div=%#x %s ip=%d"
                          % (b + i, q, (q >> 49) & 3, (q >> 48) & 1,
                             (q >> 32) & 0xFFFF, fn, ip))
            i = data.find(marker, i + 1)
