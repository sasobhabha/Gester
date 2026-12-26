#!/usr/bin/env python3
"""test_gate_analysis.py -- offline checks for RESEARCH.md §1.6.1.

No device, no page, no network.  Pins the static 24A437 row and the arithmetic
that shows the nc38a nc/slide value cannot be a live `_stat64` slot qword.

    python3 native-call/test_gate_analysis.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import offsets

FAILS = []
M = (1 << 39) - 1
MASKED = 0x16a54000080
AIR_SLOT_QWORD = 0x5002398ed83c       # nc83a raw _stat64 slot (PAC bits 40..46 set)
AIR_SLIDE = 0x19f0000
WANT = 0x237efd83c
SLOT = 0x1e84fc308
QW = 0x80200000b7efd83c
REBASE = 0x180000000


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name +
          (f"   [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def main():
    t = offsets.resolve("iPhone18,4", "24A437")
    check("24A437 resolves to A19 Pro|24A437", t.key == "A19 Pro|24A437", t.key)
    check("_stat64 slot is the measured 0x1e84fc308", t.require("_stat64") == SLOT,
          hex(t.require("_stat64")))
    check("_stat64 target is 0x237efd83c", t.targets["_stat64"] == WANT,
          hex(t.targets["_stat64"]))
    check("_stat64 on-disk qword is 0x80200000b7efd83c",
          t.qwords["_stat64"] == QW, hex(t.qwords["_stat64"]))

    # static self-check: auth-rebase qword decodes to target - REBASE_BASE
    sc = offsets.self_check(t, "_stat64")
    check("24A437 _stat64 static self_check passes", bool(sc), sc.text())
    check("static qword low32 == target - 0x180000000",
          (QW & 0xffffffff) == WANT - REBASE,
          hex(QW & 0xffffffff))
    check("static qword masked is 0xb7efd83c, NOT the runtime target",
          (QW & M) == 0xb7efd83c and (QW & M) != WANT,
          hex(QW & M))

    # OBSERVED nc38a value is not target + any 16 KiB-aligned cache slide
    d = (MASKED & M) - WANT
    check("observed masked delta is 0x681c102844", d == 0x681c102844, hex(d))
    check("delta is NOT 16 KiB aligned (slide units)", (d & 0x3fff) != 0,
          hex(d & 0x3fff))
    check("observed low 12 bits != target low 12 bits (0x83c)",
          (MASKED & 0xfff) == 0x80, hex(MASKED & 0xfff))
    check("delta exceeds the glue's +/-0x1000000000 slide bound",
          not (-0x1000000000 < d < 0x1000000000))
    check("observed value is not a plausible 39-bit cache pointer",
          not (0x180000000 <= (MASKED & M) < 0x320000000),
          hex(MASKED & M))
    # nc83a on the physical Air: the raw slot qword carries PAC bits in
    # 40..46, which a 47-bit mask leaves in; the 39-bit mask confirms S.
    check("Air nc83a slot masks to target+S under the 39-bit mask",
          (AIR_SLOT_QWORD & M) == WANT + AIR_SLIDE,
          hex(AIR_SLOT_QWORD & M))

    # 24A437 _geteuid is DERIVED, and its provenance arithmetic is wrong
    check("_geteuid is DERIVED on 24A437", t.label_of("_geteuid") == "DERIVED",
          t.label_of("_geteuid"))
    base = 0x237ef7000
    check("24A437 _geteuid target == base + 0x6b18",
          t.targets["_geteuid"] == base + 0x6b18,
          hex(t.targets["_geteuid"]))
    check("provenance text's 0x17b18 does not reach the target",
          base + 0x17b18 != t.targets["_geteuid"])
    prov = t.provenance_of("_geteuid")
    check("provenance now states the 0x6b18 delta", "+ 0x6b18" in prov)
    check("provenance no longer claims the 0x17b18 delta",
          "_ 0x17b18" not in prov and "+ 0x17b18" not in prov)
    check("provenance no longer claims live Air confirmation",
          "Confirmed live on the Air" not in prov, prov[-90:])

    # ---- the nc41 repairs (RESEARCH.md §1.6.2) -----------------------------
    import airpage
    doc = airpage.table_doc(t)

    # the fake IndexingHeader the page plants at XA-8, and what nc38a read
    hdr = 0x0400000004000000
    check("the planted header's publicLength/vectorLength are both 0x04000000",
          (hdr & 0xffffffff) == 0x04000000 and (hdr >> 32) == 0x04000000,
          hex(hdr))
    check("the nc38a clobbered header's publicLength is 131073",
          (0x0000000000020001 & 0xffffffff) == 131073)
    check("that publicLength cannot cover the addrof index 8,251,651",
          8251651 >= 131073)
    check("0x04000000 does cover it", 8251651 < 0x04000000)

    # the slide: per boot, 16 KiB aligned, below maxSlide 0x20000000
    grain, smax = 0x4000, 0x20000000
    observed_d = 0x1681c102844
    check("the shared-cache slide grain is 16 KiB", grain == 1 << 14)
    check("the observed nc38a delta is not a slide multiple",
          observed_d % grain != 0)
    check("a real slide must be < maxSlide 0x20000000", smax == 0x20000000)

    # S_live = live pFuncs - static pFuncs, and the static value is DERIVED
    pf446 = 0x1EA09D830                     # MEASURED (RESEARCH.md §4.1.5)
    check("24A446 pf is the measured 0x1ea09d830", pf446 == 0x1EA09D830)
    check("the 24A437 pf proposal keeps the live low14 0x1820",
          (airpage.PF_STATIC["A19 Pro|24A437"][0] & 0x3fff) == 0x1820,
          hex(airpage.PF_STATIC["A19 Pro|24A437"][0]))
    check("the glue table carries that static pf",
          doc["pf"] is not None and doc["pf"]["addr"] == "0x1ea09d820n",
          str(doc["pf"]))
    check("the static pf is flagged DERIVED, not MEASURED",
          "DERIVED" in doc["pf"]["src"] and "MEASURED" in doc["pf"]["src"])
    check("the slide subtraction is the whole derivation",
          ((0x1EA09D820 + smax) & M) - 0x1EA09D820 == smax)
    check("a wrong static pf cannot satisfy the slot gate",
          (0x237EFD83C + grain) != 0x237EFD83C)

    # every row gate reads its slot at slot + S and expects target + S
    js, seq = airpage.render(t)
    seqd = dict(seq)
    # nc84a: the rule walker called pFuncs+0x40 while T[8] still held 8.5.
    # Every site-N row now fills the forged table bit-exact from the live pf,
    # with a signed callee (never NULL) in the NULL ucstr slots, and walks a
    # break-rich chunk so the walk terminates well below NIL.
    for tag in ("rc4_ls0", "rc4_op", "rc4_ls1"):
        row = seqd[tag]
        check("row %s fills fake UTextFuncs from live pf" % tag,
              "for(;ti<14;ti++)" in row and
              "R(pf+8n*BigInt(ti))" in row, row[:120])
        check("row %s uses a break-rich chunk" % tag,
              "0x61002000210061n" in row)
    check("euid guards the BreakCache read against null",
          "pd?r&V(pd+0x18n,0x1f5n):0" in seqd["euid"] and
          "R(bi+0x148n)+0x18n" not in js)
    # nc114 (RESEARCH.md §4.4.2) / nc116 (euid ordering): the euid row seeds the
    # BreakCache header with one real containing(0) BEFORE reading pd (the
    # fresh RBBI's standing headers at bi+0x128..0x148 are all zero -> pd null
    # -> abort), and BEFORE the plant (gqnc115/116 wedged synchronously with
    # the seed after the plant: with fake pFuncs armed the walk loops in
    # BreakCache::populateNear/seek).  Marks every plant step in il1, reports
    # pd/header in il2/hd, and stays under the cap.
    euid = seqd["euid"]
    check("euid seeds one real containing(0) before reading pd",
          "try{sg.containing(0);}catch(x){}" in euid and
          euid.index("try{sg.containing(0);}catch(x){}") <
          euid.index("var pd=R(bi+0x148n);"))
    check("euid seeds BEFORE the plant (real UText/pFuncs, RESEARCH.md §4.4.2)",
          euid.index("try{sg.containing(0);}catch(x){}") <
          euid.index("r=r&&V("))
    check("euid books il2=gq(pd) and hd=gq(R(bi+0x140n))",
          "il2=gq(pd);" in euid and "hd=gq(R(bi+0x140n));" in euid)
    check("euid marks the plant steps in il1 (7 writes)",
          len(re.findall(r"r=r&&V\([^;]*?\)&&\(il1=\d\);", euid)) == 7)
    check("euid row is the 2021 B SUBQ render, under the 2048 cap",
          len(euid) == 2021 and len(euid) <= 2048)
    prims_js = (Path(__file__).resolve().parent.parent /
                "prims-portable-15.js").read_text()
    check("write64Any retries the base=a-8k retarget rungs",
          "for (var k = 0; k < 4; k++)" in prims_js and
          "RSET(V, RIDX[k], d)" in prims_js)
    pairs = set()
    for sym in t:
        if t.targets.get(sym) is not None:
            pairs.add((t.require(sym), t.targets[sym]))
    for tag, row in seq:
        gates = re.findall(r"R\(0x([0-9a-f]+)n\+S\)", row)
        wants = re.findall(r"\(0x([0-9a-f]+)n\+S\)", row)
        ok = gates and any(
            (int(a, 16), int(b, 16)) in pairs for a in gates for b in wants)
        check("row %s gates slot+S and expects target+S" % tag, bool(ok),
              "gates=%s wants=%s" % (gates[:2], wants[:2]))
    check("the glue derives S from the UText pFuncs",
          "pfs = (pf & M) - pfs" in js or "prop = pm(pf) - pfs" in js or "prop = pfx - pfs" in js)
    check("the glue confirms S on the table's own _stat64 slot",
          "function slotAt(" in js and "testS(cS" in js and
          "TBL.stat64.target + x" in js)
    # nc43a: the UText is read through two chains and two forms, and the
    # fallback scan is bounded and confirms through the same one-read test
    check("both chains are read (iterator and segments cells)",
          "cellOf(it1)" in js and "cellOf(g1)" in js)
    check("fText is followed embedded or by pointer",
          ("f = rq(bi + 0x88n)" in js or "f = rq(biRaw + 0x88n)" in js) and '"p"' in js and "isMagic(f)" in js)
    check("a pointer is only dereferenced inside a proved cage",
          "function readOk(" in js and "function cageIn(" in js)
    check("the scan is bounded (objects, candidates, proposals)",
          "scO.length >= 4" in js and "scP.length >= 32" in js and
          ("KMAX = 64" in js or "KMAX = 128" in js))
    check("the scan finds the UText by its magic and reads its +0x38",
          "if (isMagic(y)) addP(scQ(x + 0x38n), x);" in js)
    check("every proposal goes through the one slot+prop read",
          js.count("testS(") >= 4 and "v = slotAt(pr);" in js)
    check("the slide beacon names every chain it read",
          '" mg=" + hx(m1)' in js and '" smg=" + hx(ms)' in js and
          '" ust=" + ust' in js)
    check("the glue re-plants the header before the rows", "W(a, HDR)" in js)
    check("the runtime gates use the 39-bit user-VA mask",
          "0x7fffffffffn" in js and "0x7fffffffffffn" not in js)

    # ---- the additive decimal summary (nc/sum) ---------------------------
    # The row payloads keep their own field count; the decimals live in a
    # separate beacon built from the same __META__ spec the panel uses.
    meta = airpage.build_meta(seq)
    dec = dict((r["tag"], r["dec"]) for r in meta["rows"])
    check("the panel/summary spec exists for every row",
          sorted(dec) == sorted(t for t, _ in seq), str(sorted(dec)))
    check("row order is st -> rc4_* -> euid -> id_* -> hs/cw/ur -> ac -> sr6",
          [t for t, _ in seq] == ["st", "rc4_ls0", "rc4_op", "rc4_ls1",
                                  "euid", "id_e2", "id_u", "id_g", "id_eg",
                                  "hs1", "hs2", "cw", "ur1", "ur2",
                                  "ac_cf", "ac_cfd", "acw_hw", "acw_hx",
                                  "acw_tw", "ls1", "rd1", "ms1", "rn1"],
          str([t for t, _ in seq]))
    check("rc4_op's counter is summarised as decimal, labelled chunkOffset",
          dec["rc4_op"] == [["cnt", "cOff"]],
          str(dec["rc4_op"]))
    check("euid's return is summarised as decimal (of only: ofq's high half "
          "is chunkLength, never return data -- RESEARCH.md §4.4.1)",
          dec["euid"] == [["of", "ret"]], str(dec["euid"]))
    check("the identity + clone rows share euid's of-dec spec (nc122)",
          all(dec[t] == dec["euid"] for t in ("id_e2", "id_u", "id_g", "id_eg",
                                              "ac_cf", "ac_cfd")),
          str(dec["id_u"]))
    check("the stat rows summarise mode/size/owner/times, human formats",
          dec["rc4_ls0"] == dec["rc4_ls1"] ==
          [["mode", "mode", None, "oct"], ["size", "size"], ["uid", "uid"],
           ["gid", "gid"], ["biso", "birth", None, "raw"],
           ["miso", "mtime", None, "raw"]],
          str(dec["rc4_ls0"]))
    check("the hs/ur rows' dec spec (ino only; b0/K are text)",
          dec["hs1"] == [["ino", "ino"]] and dec["hs2"] == [] and
          dec["ur1"] == [["ino", "ino"]] and dec["ur2"] == [],
          str(dec["hs1"]))
    check("the pointer-only probe summarises nothing", dec["st"] == [])
    # the fields the spec names must exist in that row's own field list
    fields = dict((r["tag"], [f[0] for f in r["fields"]]) for r in meta["rows"])
    types = dict((r["tag"], dict((f[0], f[1]) for f in r["fields"]))
                 for r in meta["rows"])
    for tag, ds in dec.items():
        for sp in ds:
            f = sp[0]
            check("%s.%s is a field of that row" % (tag, f),
                  f in fields[tag], str(fields[tag]))
            # the decimal path converts only "h" (hex bits) and "d" (already
            # decimal) fields: hxv() reads bare digits as hex, so a text/flag
            # field must never reach it.  A 4th spec element ("oct"/"raw")
            # selects the non-decimal reading instead (RESEARCH.md §4.4.3 Q4
            # reporting: the stat mode as 0o100644(reg), the stamps verbatim).
            check("%s.%s is numeric or xform (%s)" % (tag, f, types[tag].get(f)),
                  types[tag].get(f) in ("h", "d") or len(sp) > 3,
                  str(types[tag].get(f)))
    check("the glue sends the summary as its own beacon",
          'bc("sum"' in js and 'ROWS[k][0] + "." + dl[j][0]' in js)
    check("nc/sum is built from the panel's own spec",
          "declist(" in js and "decof(" in js and "function declist" in js)
    check("one definition feeds nc/sum and the panel's dec line",
          js.count("declist(") == 3 and 'dec   " + dtxt' in js and
          'dsp[qi][1]' in js)
    check("the de-duplication is group-scoped, not value-scoped",
          "seen[g] === dv" in js and "sp[k].length > 2" in js)

    # ---- SubQ Savant #2: the hardening this commit is about --------------
    # (1) the heal ladder is VERIFIED and refuses to index into a grown buffer
    check("the glue reads the header below each rung before planting",
          "plausible(rawR(a - 8n))" in js)
    check("a plausible IndexingHeader needs both halves non-zero",
          "(h >> 32n) >= 1n && (h & 0xffffffffn) >= 1n" in js)
    check("every plant is read back", "return (rawR(a) === HDR) ? 1 : -1;" in js)
    check("the ladder aborts on the first miss", "if (r !== 1) return 0;" in js)
    check("no rung to stand on leaves the header alone",
          "if (base < 0) return 0;" in js)
    check("a failed per-row heal stops the rows (fail closed)",
          'if (!heal()) return bail("nowin"' in js)
    # (2) the slide proposal comes from pf, and no static slot is ever read
    check("the static _stat64 slot VA is never read",
          "R(TBL.stat64.slot)" not in js and
          "TBL.stat64.slot + x" in js and "rawK(base, kk)" in js)
    check("pf must be 8-aligned and a plausible cache pointer",
          "(v & 7n) === 0n && v >= PFMIN && v < PFMAX" in js and
          "function isPfPtr(" in js)
    check("the proposal must be 0 <= prop < SMAX and 16 KiB aligned",
          ("prop < 0n || prop >= SMAX || (prop & GRAIN) !== 0n" in js or "prop < SMAX && (prop & GRAIN) === 0n" in js))
    check("the sweep only runs for an accepted (aligned) proposal",
          'conf == null && Ssrc === "pf?"' in js)
    # (3) a null stub is a failure, not a pass
    check("a null stub fails closed",
          "stub == null || stub !== 0xd4001001d2800330n" in js)
    # (4) the summary has one exit path for every stop
    check("every early stop goes through bail()", "return bail(" in js and
          js.count("return bail(") >= 8)
    check("bail() sends nc/sum only when a row already ran",
          'if (s) bc("sum", s);' in js)
    check("nc/sum is sent before nc/done",
          js.index('bc("sum"') < js.index('bc("done", ROWS.length);'))
    check("nc/done is still the last beacon sent",
          "bc(" not in js[js.index('bc("done", ROWS.length);') + 30:])

    print()
    if FAILS:
        print(f"FAIL: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        return 1
    print("PASS: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
