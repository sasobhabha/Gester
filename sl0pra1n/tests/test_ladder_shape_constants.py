#!/usr/bin/env python3
"""Offline test for the gadget shape constants in the OE ladder scripts.

Guards the development-only ladder planner scripts (not shipped in the
minimal release; this test skips when they are absent) against a wrong SHAPE
constant -- the exact bug flagged by the development-only 24A437 byte-confirm
notes section 5: the setter's
`ldp x4,x8,[x8,#0x30] / ldp x5,x9,[x9,#0x30]` pair at +0x2c was written
0xa9432543a9432104, but the 24A446 bytes at 0x2b704be94 are
042143a9 252543a9 = 0xa9432525a9432104 (and the 24A437 copies at
0x2b7006e94 read the same qword).

Checks, per script:
  1. the setter shape is [0xf9400429f9400408, 0xa9432525a9432104] at [0, 0x2c];
  2. the dispatcher shape is [0xb4000061f9401001, 0xd61f083ff9401400] at [0, 8];
  3. both scripts agree;
  4. when the local 24A446 cache and `ipsw` are present, the constants are the
     actual cache bytes (setter 0x2b704be94, dispatcher 0x196ff905c).

Run:  python3 tests/test_ladder_shape_constants.py
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = [
    os.path.join(ROOT, "research", "air-escalation", "planner",
                 "oe_x4_offsets_ladder.js"),
    os.path.join(ROOT, "research", "air-escalation", "planner",
                 "oe_coreipc_direct_ladder.js"),
]
CACHE = os.environ.get("W18_24A446_CACHE", "")
N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def shapes(path):
    src = open(path).read()
    out = {}
    for name in ("setter", "disp"):
        m = re.search(r"%s\s*:\s*\{\s*q:\s*\[([^\]]+)\],\s*at:\s*\[([^\]]+)\]"
                      % name, src)
        ok(m is not None, "%s: SHAPE.%s parses" % (os.path.basename(path), name))
        def nums(g):
            return [int(x[:-1], 16) for x in
                    re.findall(r"(?:0x[0-9a-fA-F]+|[0-9]+)n", g)]
        out[name] = (nums(m.group(1)), nums(m.group(2)))
    return out


def cache_qword(addr, n):
    exe = subprocess.run(["sh", "-c", "command -v ipsw"], capture_output=True,
                         text=True).stdout.strip()
    if not exe or not os.path.isdir(CACHE):
        return None
    dsc = os.path.join(CACHE, "dyld_shared_cache_arm64e")
    r = subprocess.run([exe, "dyld", "dump", dsc, hex(addr), "-s", str(n),
                        "-b"], capture_output=True)
    # the command prints raw bytes on stdout
    return r.stdout


def main():
    missing = [p for p in SCRIPTS if not os.path.exists(p)]
    if missing:
        print("SKIP  ladder shape test (research planner scripts not shipped: %s)"
              % ", ".join(os.path.basename(p) for p in missing))
        return
    seen = {}
    for path in SCRIPTS:
        s = shapes(path)
        seen[os.path.basename(path)] = s
        ok(s["setter"][0] == [0xf9400429f9400408, 0xa9432525a9432104],
           "%s: setter shape qwords" % os.path.basename(path))
        ok(s["setter"][1] == [0, 0x2c],
           "%s: setter shape offsets" % os.path.basename(path))
        ok(s["disp"][0] == [0xb4000061f9401001, 0xd61f083ff9401400],
           "%s: dispatcher shape qwords" % os.path.basename(path))
        ok(s["disp"][1] == [0, 8],
           "%s: dispatcher shape offsets" % os.path.basename(path))
    vals = list(seen.values())
    ok(all(v["setter"][0] == vals[0]["setter"][0] for v in vals),
       "both scripts carry the same setter constant")

    # byte check against the local 24A446 cache when available
    raw = cache_qword(0x2b704be94, 8)
    if raw is None or len(raw) != 8:
        print("SKIP 24A446 cache byte check (cache or ipsw not available)")
    else:
        import struct
        ok(struct.unpack("<Q", raw)[0] == vals[0]["setter"][0][1],
           "setter +0x2c equals 24A446 cache bytes 042143a9252543a9")
        raw2 = cache_qword(0x196ff905c, 16)
        ok(len(raw2 or b"") == 16 and
           (int.from_bytes(raw2[:8], "little"),
            int.from_bytes(raw2[8:], "little")) == tuple(vals[0]["disp"][0]),
           "dispatcher shape equals 24A446 cache bytes")
    print("all %d checks passed" % N[0])


if __name__ == "__main__":
    main()
