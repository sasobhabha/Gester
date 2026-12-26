#!/usr/bin/env python3
"""test_nc122_rw.py -- offline checks for the container-tmp write builders.

    python3 tests/test_nc122_rw.py

build_rw(table, tmp) renders the wq1/wq2/wq3 write round trips (RESEARCH.md §4.4.1
2.3 S7).  Contract under test:

  1. every row is <= 2048 B and leads its verdict with the tag;
  2. every path the rows touch is tmp + '/n122X' -- a system path is NEVER
     staged (the whole rendered source must not contain '/private/tmp',
     '/etc/', '/usr/', ... outside the tmp staging itself);
  3. every row CREATES and then REMOVES what it creates: the final op is a
     stat whose verdict reads the SENTINEL (0x3141) as 'absent' -- the
     gone-check is present in all three;
  4. the mkdir row passes a real mode (0755) and the chmod row 0644; the
     mode is read from the stat buffer's qword0 bits 32..47;
  5. the rows are NOT part of the default page: airpage.build_rows's tags
     never include wq*, and the generated nc-native.js carries no 'wq1';
  6. the burst semantics are honestly labelled: K (the per-burst call
     counts) is a verdict field of every row.
"""
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "native-call"))

import airpage   # noqa: E402
import offsets   # noqa: E402
import sitea     # noqa: E402

FAIL = 0
TMP = "/private/var/mobile/Containers/Data/PluginKitPlugin/" \
      "8C0E8E7C-02D7-4D5F-B611-9D3BB4A9091B/tmp"


def check(cond, msg):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAIL += 1


def main() -> int:
    table = offsets.resolve("iPhone18,4", "24A437")
    rows = sitea.build_rw(table, TMP, run="nc")
    check(sorted(rows) == ["wq1", "wq2", "wq3"],
          "three rw rows: %s" % sorted(rows))

    for tag, js in rows.items():
        check(len(js) <= 2048, "%s <= 2048 (%d)" % (tag, len(js)))
        check(("var v=['%s'" % tag) in js, "%s verdict leads with the tag" % tag)
        check("K.join('/')" in js, "%s reports the burst counts K" % tag)
        # 2. no system path outside the tmp staging: the staged qwords are
        # the only place the tmp appears, and no other absolute path is
        # staged (n122X names only)
        # the staged path really is tmp + "/n122X": recompute the suffix's
        # qwords the way _stage_c does and look for the last one
        import sitea as _s
        suffix = (b"/n122a" if tag == "wq1" else
                  b"/n122d" if tag == "wq2" else b"/n122c")
        p_b = (TMP.encode() + suffix + b"\0")
        p_b += b"A" * (-len(p_b) % 8)
        last_q = int.from_bytes(p_b[-8:], "little")
        check("f(0x%xn)" % last_q in js,
              "%s stages tmp+/n122X (tail qword 0%x)" % (tag, last_q))
        for banned in ("/etc/", "/usr/lib", "0x736f682f6374652fn",
                       "0x6172752f7665642fn"):
            check(banned not in js, "%s never touches %r" % (tag, banned))
        # 3. the sentinel gone-check: the last stat's destination must be
        # compared against the sentinel constant
        check(sitea.RW_SENT in js and ("R(h+0x488n)===%s" % sitea.RW_SENT) in js,
              "%s observes the final stat by the sentinel rule" % tag)

    # wq1's verdict reads the after-stat's ino through h+0x520 (its header
    # AND value are sentinelled: C[164]/C[165]) plus the gone-ino sentinel
    # at C[145]; wq2/wq3 read only the gone sentinel at C[145]
    check(all("C[%d]=f(%s);" % (k, sitea.RW_SENT) in rows["wq1"]
              for k in (145, 164, 165)),
          "wq1 sentinels its verdict-read qwords (the after-buffer header+ino)")
    check(all("C[145]=f(%s);" % sitea.RW_SENT in rows[t] for t in ("wq2", "wq3")),
          "wq2/wq3 sentinel the gone-check qword")
    # the buffers no longer overlap: the after-stat dest starts at 0x520
    # (0x480 + 0x90 = 0x510 <= 0x520)
    allw = rows["wq1"] + rows["wq2"] + rows["wq3"]
    check("h+0x520n" in rows["wq1"] and "h+0x520n" in rows["wq2"] and
          "h+0x520n" in rows["wq3"] and "h+0x500n" not in allw,
          "the after-stat buffers start at h+0x520 (no struct overlap)")

    # 4. the modes
    check("0x1edn" in rows["wq2"], "wq2 mkdirs with mode 0755")
    check("0x1a4n" in rows["wq3"], "wq3 chmods to 0644")
    check("g16(R(h+0x520n),32)" in rows["wq2"] and
          "g16(R(h+0x520n),32)" in rows["wq3"],
          "the dir/chmod rows read the mode from the stat qword0 bits 32..47")
    # the create flags: O_CREAT|O_WRONLY|O_TRUNC (0x601), the rung's x2 pin
    check("0x601n" in rows["wq1"] and "0x601n" in rows["wq3"],
          "the file rows open O_CREAT|O_WRONLY|O_TRUNC (mode 000, x2 pin)")

    # 5. flag-gated OUT of the default page
    seq_tags = [t for t, _ in airpage.build_rows(table)]
    check(not [t for t in seq_tags if t.startswith("wq")],
          "the default page carries no rw rows (%s)" % seq_tags)
    gen = (_HERE.parent / "nc-native.js").read_text()
    check("'wq1'" not in gen, "the generated nc-native.js carries no wq row")
    check(len(seq_tags) == 23, "the default page stays at 23 rows "
          "(19 + the SR6 batch: ls1/rd1/ms1/rn1)")

    # 6a. an over-long tmp must REFUSE loudly, never ship an over-cap command
    deep = ("/private/var/mobile/Containers/Data/PluginKitPlugin/"
            "8C0E8E7C-02D7-4D5F-B611-9D3BB4A9091B/deeper-nest/tmp")
    try:
        sitea.build_rw(table, deep, run="nc")
        check(False, "an over-long tmp is refused")
    except ValueError as exc:
        check("2048" in str(exc), "an over-long tmp is refused: %s" % exc)
    # 6b. a NON-container tmp is refused outright (nothing outside the
    # PluginKit container tmp is writable -- RESEARCH.md §4.4.3 Q3)
    for bad in ("/tmp", "/private/tmp", "/etc", "/private/var/tmp",
                "/private/var/mobile/Containers/Data/PluginKitPlugin"):
        try:
            sitea.build_rw(table, bad, run="nc")
            check(False, "the non-container tmp %s is refused" % bad)
        except ValueError:
            check(True, "the non-container tmp %s is refused" % bad)

    print("\n%s" % ("PASS: all rw checks passed" if not FAIL
                    else "FAIL: %d check(s) failed" % FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
