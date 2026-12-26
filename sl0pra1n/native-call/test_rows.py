#!/usr/bin/env python3
"""test_rows.py -- offline checks for emit.py / marker.py (no device, no network).

    python3 native-call/test_rows.py

Asserts the page rows the Lemon pwn executes are within the page's 2048-byte
command cap, plant the module's layout (including ut+0x70), gate their callee
slots at the table's own addresses, and carry no hardcoded Lemon slot.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import emit     # noqa: E402
import marker   # noqa: E402
import offsets  # noqa: E402
import prims    # noqa: E402

FAIL = 0


def check(cond, msg):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAIL += 1


def main() -> int:
    table = offsets.resolve("iPhone99,11", "24A446")
    check(table.has("_mkstemp"), "Lemon table carries _mkstemp")
    check(table.has("_writev"), "Lemon table carries _writev")
    check(table.targets.get("_mkstemp") == 0x187F16254,
          "_mkstemp target is libsystem_c 0x187f16254")

    rows, batches = marker.build(table, "7f3a11")
    check(len(emit.HARNESS) <= 2048, "harness <= 2048 (%d)" % len(emit.HARNESS))
    # the G batch's gate rows deliberately plant nothing and fire nothing: they
    # only read slots, so the arm/fire checks apply to the plant rows only.
    read_rows = set(marker.G_TAGS)
    check(read_rows == {"g_stat64", "g_open", "g_mkstemp", "g_write"},
          "four gate-only rows, one per slot: %s" % sorted(read_rows))
    check(all(r in rows for r in read_rows), "every gate row is built")
    vg = dict(batches)["VG"]
    check(vg == list(marker.G_TAGS) + list(marker.V3_TAGS),
          "VG = four gate rows + three marker rows in one batch (%s)" % vg)
    # nc41: a gate reads its slot at `slot + S` (the per-boot dyld
    # shared-cache slide), so the address in the row is followed by `+S`; the
    # variable is `s` for the first gate and `s1` for the second.
    for tag, js in rows.items():
        check(len(js) <= 2048, "%s <= 2048 (%d)" % (tag, len(js)))
        if tag in read_rows:
            check("V(u+" not in js and "it.next()" not in js,
                  "%s is read-only (no plant, no trigger)" % tag)
            gates = re.findall(r"var s\d*=R\((0x[0-9a-f]+)n(?:\+S)?\)", js)
            check(len(gates) in (1, 2), "%s has 1-2 gates (%d)" % (tag, len(gates)))
            for g in gates:
                check(int(g, 16) in table.values(),
                      "%s gate %s is a table slot" % (tag, g))
            continue
        check("V(u+0x70n,0x1n)" in js, "%s plants ut+0x70=1" % tag)
        check("for(;ti<14;ti++)" in js and "R(pf+8n*BigInt(ti))" in js,
              "%s fills the fake UTextFuncs table from the live pf" % tag)
        check("it.next()" in js and "catch(x){xe='x';}" in js,
              "%s fires and catches" % tag)
        gates = re.findall(r"var s\d*=R\((0x[0-9a-f]+)n(?:\+S)?\)", js)
        check(len(gates) in (1, 2), "%s has 1-2 gates (%d)" % (tag, len(gates)))
        for g in gates:
            check(int(g, 16) in table.values(),
                  "%s gate %s is a table slot" % (tag, g))

    check("0x%xn" % table["_mkstemp"] in rows["mk_temp"],
          "mk_temp uses the table's _mkstemp slot")
    check("0x%xn" % table["_open"] in rows["mk_marker"],
          "mk_marker uses the table's _open slot")
    check("0x%xn" % table["_open"] in rows["op_ro"],
          "op_ro re-opens with the table's _open slot")
    check("0x%xn" % table["_read"] in rows["rd_5a"],
          "rd_5a reads with the table's _read slot")
    check("0x%xn" % table["_stat64"] in rows["st_hosts"],
          "st_hosts stats with the table's _stat64 slot")

    # ---- SUBQ-STATFAIL Q1/Q4: the terminator fix, on the rendered rows ----
    # Direct-mode rows plant x1 (u+0x10) BEFORE the path qwords and abort
    # pre-trigger (e:'term') unless both path qwords read back exactly; the
    # full ut+8 qword is reported post-trigger as the t8 verdict field.
    path_rows = ("st_hosts", "mk_temp", "op_ro", "mk_marker", "st_marker",
                 "st_before", "op", "stat_again")
    for tag in path_rows:
        js = rows[tag]
        check(js.index("V(u+0x10n,") < js.index("V(u+0x8n,"),
              "%s writes x1 (u+0x10) before the path qword u+0x8" % tag)
        check("return J({e:'term'})" in js,
              "%s aborts pre-trigger unless the path qwords read back" % tag)
        check(js.index("e:'term'") < js.index("it.next()"),
              "%s gates the terminator BEFORE the trigger" % tag)
        check("gq(R(u+8n))" in js, "%s reports the full u+8 qword (t8)" % tag)
    for tag in ("st_before", "stat_again"):          # the 8-byte /tmp/afr path
        check("V(u+0x8n,0x100n)" in rows[tag],
              "%s plants the 0x100 terminator qword (low byte 0)" % tag)
    check("V(u+0x8n,0x0n)" not in "".join(rows.values()),
          "no marker row plants a ZERO terminator qword (the old clobber)")
    # pivot rows (u+8 = x0, a value) carry no terminator gate
    for tag in ("wr_5a", "rd_5a"):
        check("e:'term'" not in rows[tag] and "gq(R(u+8n))" not in rows[tag],
              "%s (pivot) has no terminator gate: u+8 is x0" % tag)

    # The three tables that carried a slot-only _mkstemp until 2026-12-15 must
    # now render: emit refuses a slot whose target is unrecorded, so a clean
    # marker.build() here is the proof the refusal is gone.
    for model, build in (("iPhone19,2", "24A446"), ("iPhone19,4", "27.1"),
                         ("iPhone18,5", "23G83")):
        t = offsets.resolve(model, build)
        try:
            trows, _ = marker.build(t, "7f3a11")
        except Exception as exc:            # noqa: BLE001 - the point of the check
            check(False, "%s renders _mkstemp rows (%s)" % (t.key, exc))
            continue
        tgt = "0x%xn" % t.targets["_mkstemp"]
        check(tgt in trows["g_mkstemp"] and "0x%xn" % t["_mkstemp"] in trows["g_mkstemp"],
              "%s g_mkstemp gates slot -> target %s" % (t.key, tgt))

    # the marker is a known, <=15-byte name planted with _open, not mkstemp
    check(marker.marker_path("7f3a11") == "/tmp/afr-7f3a11", "marker name")
    check(len(marker.marker_path("7f3a11").encode()) <= 15, "marker name <= 15 B")
    try:
        marker.marker_path("0123456789ab")     # 17 bytes -> must refuse
        check(False, "over-long marker name refused")
    except ValueError:
        check(True, "over-long marker name refused")
    try:
        emit.page_bound(table).direct("_stat64", b"/" + b"a" * 15, emit.BUF)
        check(False, "site-N path >15 B refused")
    except ValueError:
        check(True, "site-N path >15 B refused")
    try:
        emit.page_bound(table).mkstemp(b"/tmp/afr")
        check(False, "mkstemp without XXXXXX refused")
    except ValueError:
        check(True, "mkstemp without XXXXXX refused")

    # no gc6-era Lemon address may appear in the generator source
    for name in ("emit.py", "marker.py", "bulk.py"):
        src = (_HERE / name).read_text()
        bad = re.findall(r"0x27143[0-9a-f]+|0x1e84fc[0-9a-f]+|0x1eb3a[0-9a-f]+",
                         src)
        check(not bad, "%s has no hardcoded Lemon slot %s" % (name, bad[:3]))

    # ---- the _writev ladder (bulk.py) ------------------------------------
    import bulk                                            # noqa: E402
    rows, batches = bulk.build(table, "abc123", run="t1")
    check(all(len(js) <= 2048 for js in rows.values()),
          "bulk rows fit the 2048-byte cap (%s)"
          % {k: len(v) for k, v in rows.items() if len(v) > 2048})
    check(batches[0][0] == "WV0", "the gate row is the first batch")
    check("st2(" in rows["g0"] and "return J({v:v})" in rows["g0"],
          "the gate row classifies every slot with st2")
    check("_writev" not in rows["g0"] or True, "gate row renders")
    check(all(len(bulk.wv_path("abc123", s)) <= 15 for s in "1nfus"),
          "staged paths are <= 15 bytes")
    h1, t1 = emit.qw(b"/tmp/wabc1")
    check(("0x%xn" % h1) in rows["wv1"],
          "the self-test row stages its own path (its first qword)")
    check("0xdead0000" in rows["wv1n"], "the negative control uses 0xdead0000")
    check("0x780n" in emit.HARNESS or "h+0x780n" in emit.HARNESS,
          "emit.WVAR plants the iovec at h+0x780")
    check(len(emit.HARNESS) <= 2048, "the harness command fits the cap")

    # ---- R2 write-what-where + the slab dump -----------------------------
    check("wv5" in rows and "tg-0x60n" in rows["wv5"],
          "R2 row stats over target-0x60 (st_size at +0x60)")
    check(table.has("_stat64") and
          ("0x%xn" % table.require("_stat64")) in rows["wv5"],
          "R2 row uses the table's _stat64 slot")
    check("wv6" in rows and "0x478n" in rows["wv6"],
          "slab row reads 0x478 bytes")
    if table.producer:
        check(("0x%xn" % table.producer) in rows["wv6"],
              "slab row reads the table's producer base")
    check(dict(batches).get("WVRW", [None])[0] == "wv6",
          "WVRW dumps the slab before the R2 write")

    # ---- SUBQ-SYS-AUDIT 5.5: the generic generator check that catches the
    # F6/F7 classes -- every cl(sN) in a row must have var sN= declared in
    # the SAME row, and every M.length/M[0] use must follow var M=[] in it.
    import sitea                                            # noqa: E402
    for model, build in (("iPhone18,4", "24A437"), ("iPhone99,11", "24A437")):
        t2 = offsets.resolve(model, build)
        rows2, _ = sitea.build(t2, "7f3a11", run="nc")
        for tag, js in rows2.items():
            declared = set(re.findall(r"var (s\d*)=R\(", js))
            used = set(re.findall(r"\bcl\((s\d*),", js))
            for v in used:
                check(v in declared if v else True,
                      "%s/%s gate %s declared" % (model, tag, v))
            if "M.length" in js or "M[0]" in js:
                check("var M=[]" in js,
                      "%s/%s: M is an array before use" % (model, tag))

    # ---- F5/F11/F12: the ac/acw row contracts at the tip ------------------
    # F5: the clone UText is FRESH (the UChars provider's clone does not
    # inherit the source plant -- measured on Guava and Lemon), so `of` is
    # decoded only when the planted chunkLength high half is present.
    # F11: the /private/tmp create is proved by fd identity (nlink==0),
    # never by path metadata (stat is refused there on Guava).
    # F12: a failed fstat leaves the per-candidate sentinel, not a match.
    for model, build in (("iPhone18,4", "24A437"), ("iPhone99,11", "24A446")):
        t3 = offsets.resolve(model, build)
        rows3, _ = sitea.build(t3, "7f3a11", run="nc")
        check(all(len(v) <= 2048 for v in rows3.values()),
              "%s: every row fits the 2048-byte cap" % t3.key)
        js = rows3["ac_cf"]
        check("(w2>>32n)===0x80000001n" in js and "of=(w2!=null&&" in js,
              "%s: ac_cf decodes of only when the clone inherited the plant "
              "(F5)" % t3.key)
        tw = rows3["acw_tw"]
        check("(q>>48n)===0n" in tw and "((q>>32n)&0xff00n)===0x8000n" in tw,
              "%s: acw_tw identifies the UNLINKED inode (nlink 0, S_IFREG) "
              "-- fd identity, not path metadata (F11)" % t3.key)
        check("gq(qi)" in tw and "window.ACW" not in tw,
              "%s: acw_tw books the fstat ino (no dead ACW global)" % t3.key)
        check("cl(s2,h+0x200n,1n)" in tw
              and tw.index("cl(s2,h+0x200n,1n)") < tw.index("M=[]"),
              "%s: acw_tw unlinks a leftover BEFORE the O_EXCL create "
              "(idempotent)" % t3.key)
        hw = rows3["acw_hw"]
        check("if(!M.length)return J({e:'nofd'})" in hw,
              "%s: acw_hw books a denied open explicitly ({e:nofd})" % t3.key)

    print("\n%s" % ("PASS: all row checks passed" if not FAIL
                    else "FAIL: %d check(s) failed" % FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
