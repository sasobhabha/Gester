#!/usr/bin/env python3
"""test_v3.py -- offline proof of the v3 marker (no device, no network).

    python3 native-call/test_v3.py

Three layers, each runnable here:

  1. the birthtime decode, Python side: `timefmt.iso_utc` over a vector table
     (including the measured 0x6b1fb28a -> 2026-12-14T09:10:34Z);
  2. the sentinel + changed rule on a modelled `struct stat64` (SIM): absent
     leaves every qword alone, present overwrites the buffer and changes it;
  3. the *generated* page snippet: the 18-qword prefill, the changed check and
     the report expressions are executed in node (when present) against a
     modelled buffer, so the JS that will run on Lemon is the JS proven here.

Also asserts the V3 document is exactly three rows in one batch, that every
row is within the page's 2048-byte cap, and that no cache address is typed in
the generator (it all comes from offsets.resolve() via prims.NativeCall).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import emit     # noqa: E402
import marker   # noqa: E402
import offsets  # noqa: E402
import timefmt  # noqa: E402

FAIL = 0
EPOCH = 0x6B1FB28A          # the measured birthtime, afr1canra1n-nativecall-run §3
UID = 501                   # the owner context the ac rows are decoded against
GID = 501                   # (GUAVA-SYSVAL F3: W_OK depends on st_uid vs 501)
EPOCH_ISO = "2026-12-14T09:10:34Z"
EPOCH_BASIC = "20261214T091034Z"   # the row field: ISO-8601 basic, no colons


def check(cond, msg):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAIL += 1


# --- 1. the birthtime decode -------------------------------------------------
def test_iso():
    vectors = [
        (0, "1970-01-01T00:00:00Z"),
        (1, "1970-01-01T00:00:01Z"),
        (EPOCH, EPOCH_ISO),                       # 2026-12-14T09:10:34Z
        (1234567890, "2009-02-13T23:31:30Z"),
        (1709210096, "2024-02-29T12:34:56Z"),     # leap day
        (2 ** 32, "2106-02-07T06:28:16Z"),        # 32-bit rollover
        (253402300799, "9999-12-31T23:59:59Z"),
    ]
    for sec, want in vectors:
        got = timefmt.iso_utc(sec)
        check(got == want, "iso_utc(%d) == %s (%s)" % (sec, want, got))
    for bad in (-1, 253402300800):
        try:
            timefmt.iso_utc(bad)
            check(False, "iso_utc(%d) refused" % bad)
        except ValueError:
            check(True, "iso_utc(%d) refused" % bad)
    check(timefmt.iso_basic(EPOCH) == EPOCH_BASIC,
          "iso_basic(%d) == %s" % (EPOCH, EPOCH_BASIC))
    check(timefmt.iso_extended(EPOCH_BASIC) == EPOCH_ISO,
          "iso_extended(%s) == %s" % (EPOCH_BASIC, EPOCH_ISO))
    for bad in ("2026-12-14T09:10:34Z", "2026121", "", "20261214T091034"):
        check(timefmt.iso_extended(bad) is None,
              "iso_extended(%r) is not basic" % bad)
    for bad in (None, "1", 1.5, True):
        try:
            timefmt.iso_utc(bad)
            check(False, "iso_utc(%r) refused" % (bad,))
        except TypeError:
            check(True, "iso_utc(%r) refused" % (bad,))


# --- 2. sentinel + changed on a modelled struct ------------------------------
def test_sentinel_sim():
    sent = marker.V3_SENT

    absent = timefmt.sentinel_buffer(sent)
    wrote = timefmt.sim_stat64(absent, False)
    check(wrote is False, "SIM: stat64 on a missing path writes nothing")
    check(timefmt.changed(absent, sent) == 0, "SIM: absent -> changed = 0")
    check(all(timefmt.qword(absent, off) == sent
              for off in range(0, timefmt.STAT64_SIZE, 8)),
          "SIM: absent -> all 18 qwords still the sentinel")

    present = timefmt.sentinel_buffer(sent)
    wrote = timefmt.sim_stat64(present, True, mode=0x8000, size=0,
                               birth=EPOCH, birth_nsec=0x2B386B37,
                               mtime=EPOCH, mtime_nsec=0x2B386B37)
    check(wrote is True, "SIM: stat64 on an existing path writes the struct")
    check(timefmt.changed(present, sent) == 1, "SIM: present -> changed = 1")
    d = timefmt.decode_stat(timefmt.qword(present, 0),
                            timefmt.qword(present, timefmt.BIRTH_OFF),
                            timefmt.qword(present, timefmt.MTIME_OFF),
                            timefmt.qword(present, timefmt.SIZE_OFF))
    check(d["biso"] == EPOCH_ISO, "SIM: decoded birthtime == %s" % EPOCH_ISO)
    check(d["size"] == 0 and d["mode"] == "0x8000",
          "SIM: decoded size/mode == 0 / 0x8000 (%s/%s)" % (d["size"], d["mode"]))

    hosts = timefmt.sentinel_buffer(sent)
    timefmt.sim_stat64(hosts, True, mode=0x81A4, size=213, birth=0x6B1FB000,
                       mtime=0x6B1FB000)
    check(timefmt.changed(hosts, sent) == 1 and
          timefmt.qword(hosts, timefmt.SIZE_OFF) == 213,
          "SIM: a /etc/hosts-shaped struct decodes size 213")


# --- 3. the generated page snippet, executed in node -------------------------
def node_verdict(writes):
    """Run prefill + struct writes + changed + report in node.  -> [fields].

    The shim models the DEVICE situation that motivated the element readback
    (marker.v3_stat_report): `read64Any` off the base qword (B+8n and up)
    fails the retarget fake-header guard on raw stat data, while the T2 JS
    elements -- which need no IndexingHeader -- always read.  The shim gives
    R() null for every address above B+0x08 and serves the report entirely
    from T2, so a verdict with real fields here is proof the page-side decode
    no longer depends on the broken reads.  T2 models JSC's double-array hole
    (a NaN element reads back as undefined).
    """
    exprs = [e for _, e in marker.v3_stat_report()]
    # hex strings: a 64-bit qword does not survive Number()/JSON as decimal
    struct = ('[%s].forEach(function(p){DV.setBigUint64(p[0],BigInt(p[1]),true)});'
              % ",".join('[%d,"0x%x"]' % (off, val) for off, val in writes))
    js = (
        "const AB=new ArrayBuffer(192),DV=new DataView(AB),BASE=0x1000n;"
        "function R(a){return (a-BASE)>8n?null:DV.getBigUint64(Number(a-BASE),true)}"
        "function V(a,x){DV.setBigUint64(Number(a-BASE),BigInt(x),true);return 1}"
        "function dec(x){return x==null?'n':String(Number(x))}"
        "function g16(x,s){return x==null?'n':((x>>BigInt(s))&0xffffn).toString(16)}"
        "function J(x){return JSON.stringify(x)}"
        "var F8=new Float64Array(1),U8=new BigUint64Array(F8.buffer);"
        "function bits(x){F8[0]=x;return U8[0];}"
        "var X={bits:bits};"
        + emit.ISO_JS +
        "var OUT=(function(){var B=BASE;" + marker._v3_prefill() + struct +
        "var T2=[];for(var i=0;i<24;i++){var v=DV.getFloat64(8*i,true);"
        "T2.push(v===v?v:undefined);}"
        + marker._v3_changed()
        + "return [%s].join(':');})();console.log(OUT);" % ",".join(exprs))
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True,
                         timeout=20)
    if out.returncode != 0:
        raise RuntimeError(out.stderr[-400:])
    return out.stdout.strip().split(":")


def test_page_snippet():
    if not shutil.which("node"):
        print("SKIP  node not installed: page snippet not executed")
        return
    sent = marker.V3_SENT

    absent = [(off, sent) for off in range(0, timefmt.STAT64_SIZE, 8)]
    v = node_verdict(absent)
    check(v == ["0", "n", "n", "n", "n", "n", "n", "n", "n"],
          "JS: absent -> chg:birth:mtime:size:mode:uid:gid:biso:miso = %s"
          % ":".join(v))

    buf = timefmt.sentinel_buffer(sent)
    timefmt.sim_stat64(buf, True, mode=0x8000, size=0, birth=EPOCH,
                       birth_nsec=0x2B386B37, mtime=EPOCH, mtime_nsec=0x2B386B37,
                       uid=UID, gid=GID)
    present = [(off, timefmt.qword(buf, off))
               for off in range(0, timefmt.STAT64_SIZE, 8)]
    v = node_verdict(present)
    want = ["1", str(EPOCH), str(EPOCH), "0", "8000",
            str(UID), str(GID), EPOCH_BASIC, EPOCH_BASIC]
    check(v == want, "JS: present -> %s" % ":".join(v))
    # the page's iso() and the Python helper must agree on the vector table
    for sec, iso in [(0, "19700101T000000Z"), (EPOCH, EPOCH_BASIC),
                     (2 ** 32, "21060207T062816Z")]:
        js = emit.ISO_JS + "console.log(iso(BigInt(%d)));" % sec
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        check(r.stdout.strip() == iso and iso == timefmt.iso_basic(sec),
              "JS iso(%d) == Python iso_basic -> %s" % (sec, iso))


# --- 4. the three-row document ----------------------------------------------
def test_rows():
    table = offsets.resolve("iPhone99,11", "24A446")
    rows, batches = marker.build(table, "7f3a11")
    tags = dict(batches)["V3"]
    check(tags == list(marker.V3_TAGS),
          "V3 batch is exactly %s" % (list(marker.V3_TAGS),))
    check(len(tags) == 3, "V3 document carries three rows (%d)" % len(tags))
    check(all(t in rows for t in tags), "every V3 tag has a rendered row")
    for t in tags:
        check(len(rows[t]) <= 2048, "%s <= 2048 (%d)" % (t, len(rows[t])))
        check("V(u+0x70n,0x1n)" in rows[t], "%s plants ut+0x70=1" % t)
    for t in ("st_before", "stat_again"):
        js = rows[t]
        check("0x%xn" % table["_stat64"] in js,
              "%s calls the table's _stat64 slot" % t)
        check("var SN=0x5a5a5a5a5a5a5a5an" in js,
              "%s prefills the sentinel" % t)
        check("Q0!==SN" in js and "Q6!==SN" in js and "Q10!==SN" in js and
              "Q12!==SN" in js,
              "%s computes changed from the T2-element qwords (incl. mtime "
              "Q6 -- SUBQ-NC122-REVIEW P2-7)" % t)
        check("X.bits(T2[10])" in js and "Q10" in js and "Q6" in js,
              "%s decodes birthtime (Q10=T2[10]) and mtime (Q6=T2[6])" % t)
        check("Q12" in js and "Q0" in js,
              "%s reads size (Q12=T2[12]) and mode (Q0=T2[0])" % t)
        # the element readback replaced the read64Any struct reads: on the
        # device those fail the retarget header guard for n > 0
        for off in ("R(B+0x50n)", "R(B+0x30n)", "R(B+0x60n)"):
            check(off not in js,
                  "%s no longer reads the struct via read64Any (%s)" % (t, off))
        check("(typeof T2[10]==='number'" in js,
              "%s guards the NaN-hole element (typeof)" % t)
    op = rows["op"]
    check("0x%xn" % table["_open"] in op, "op calls the table's _open slot")
    check("0x601n" in op, "op opens O_WRONLY|O_CREAT|O_TRUNC (0x601)")
    check(marker.V3_PATH == "/tmp/afr" and len(marker.V3_PATH) <= 15,
          "V3 path is /tmp/afr and fits the site-N header")

    # no cache address typed in the generator: table slots only
    for name in ("marker.py", "timefmt.py", "emit.py"):
        src = (_HERE / name).read_text()
        bad = re.findall(r"0x27143[0-9a-f]+|0x1e84fc[0-9a-f]+|0x1eb3a[0-9a-f]+",
                         src)
        check(not bad, "%s types no Lemon slot %s" % (name, bad[:3]))


# --- 5. the three-line summary ----------------------------------------------
def test_summary():
    cmd = {
        "st_before": "st_before:2:0:n:n:n:n:n:n:0x100:",
        "op": "op:2:/tmp/afr:5c96:0x100:",
        "stat_again": ("stat_again:2:1:%d:%d:0:8000:%s:%s:0x100:"
                       % (EPOCH, EPOCH, EPOCH_BASIC, EPOCH_BASIC)),
    }
    lines = marker.summary(cmd)
    check(len(lines) == 3, "summary is three lines")
    check(lines[0] == "st_before  absent (sentinel intact)", "line 1: %s" % lines[0])
    check("created" in lines[1] and "/tmp/afr" in lines[1], "line 2: %s" % lines[1])
    check(("birthtime=%s" % EPOCH_ISO) in lines[2] and "size=0" in lines[2]
          and "mode=0x8000" in lines[2], "line 3: %s" % lines[2])

    # second run: the file already exists -> truncate, birthtime unchanged
    cmd2 = {
        "st_before": ("st_before:2:1:%d:%d:12:8000:%s:%s:0x100:"
                      % (EPOCH, EPOCH, EPOCH_BASIC, EPOCH_BASIC)),
        "op": "op:2:/tmp/afr:5c96:0x100:",
        "stat_again": ("stat_again:2:1:%d:%d:0:8000:%s:%s:0x100:"
                       % (EPOCH, EPOCH, EPOCH_BASIC, EPOCH_BASIC)),
    }
    lines = marker.summary(cmd2)
    check("present birthtime=%s" % EPOCH_ISO in lines[0], "line 1: %s" % lines[0])
    check("truncated" in lines[1], "line 2: %s" % lines[1])
    check("size=0" in lines[2] and "birthtime=%s" % EPOCH_ISO in lines[2],
          "line 3: %s" % lines[2])

    # a truncated page payload (biso cut) still decodes from the epoch field
    tr = {"stat_again": "stat_again:2:1:%d:%d:0:8000:2026-12" % (EPOCH, EPOCH)}
    lines = marker.summary(tr)
    check(lines[0] == "st_before  (no verdict)", "missing row is named: %s" % lines[0])
    check(("birthtime=%s" % EPOCH_ISO) in lines[2],
          "epoch fallback decodes a cut ISO field: %s" % lines[2])


def main() -> int:
    test_iso()
    test_sentinel_sim()
    test_page_snippet()
    test_rows()
    test_summary()
    print("\n%s" % ("PASS: all v3 checks passed" if not FAIL
                    else "FAIL: %d check(s) failed" % FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
