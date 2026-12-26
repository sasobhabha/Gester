#!/usr/bin/env python3
"""Offline tests for pwn_supervisor.py -- no device, no network, no repo state.

Run:  python3 tests/test_pwn_supervisor.py
"""
import asyncio
import json
import os
import re
import sys
import tempfile
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pwn_supervisor as S  # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def dummy_cfg(tmp):
    return types.SimpleNamespace(
        state=os.path.join(tmp, "state"), runs=os.path.join(tmp, "runs"),
        data=os.path.join(tmp, "data"), root=ROOT,
        crash_base=os.path.join(tmp, "state", "crash-baseline.txt"),
        target="air", udid="00008150-001C64E234D2401C",
        boot_expect="1582350D-33F2-42C5-9539-08A8BC72DCF8",
        keep_rolling=False)


class FakeDriver(object):
    def __init__(self, run_dir):
        self.lines = []
        self.run_dir = run_dir
        self.bk = None

    def logline(self, text, kind=None, level=0):
        self.lines.append(text)

    def mile(self, text):
        pass


def test_lane_lease(tmp):
    a = S.LaneLease(os.path.join(tmp, "state"), "UDID-1")
    b = S.LaneLease(os.path.join(tmp, "state"), "UDID-1")
    ok(a.acquire() is True, "lane: first lease acquired")
    ok(b.acquire() is False, "lane: second lease refused while held")
    a.release()
    ok(not os.path.exists(a.path), "lane: release removes lease note file")
    ok(b.acquire() is True, "lane: lease re-acquirable after release")
    b.release()
    ok(not os.path.exists(b.path), "lane: release removes reacquired lease file")


def test_phase_clock(tmp):
    rd = os.path.join(tmp, "run")
    os.makedirs(rd)
    bcn = os.path.join(tmp, "beacons.log")
    open(bcn, "w").close()
    clk = S.PhaseClock(rd, bcn, "nct1a",
                       deadlines={"LANDING": 30, "INSTALL": 30,
                                  "ROWS": 30, "RESTORED": 30})
    ph, verdict, _ = clk.poll()
    ok((ph, verdict) == ("NAV", "ok"), "clock: starts in NAV")
    with open(os.path.join(rd, "run.log"), "a") as fh:
        fh.write("2026-01-01T00:00:00Z nav ok 1.2s https://x\n")
    ph, verdict, _ = clk.poll()
    ok(ph == "LANDING", "clock: nav ok -> LANDING")
    with open(bcn, "a") as fh:
        fh.write("2026-01-01T00:00:01Z 1.2.3.4 /beacon/nct1a%2FD?%7B%7D 204 -\n")
    ph, verdict, _ = clk.poll()
    ok(ph == "INSTALL", "clock: /D -> INSTALL")
    with open(bcn, "a") as fh:
        fh.write("2026-01-01T00:00:02Z 1.2.3.4 /beacon/nct1a/pl/install?x 204 -\n")
    ph, verdict, _ = clk.poll()
    ok(ph == "ROWS", "clock: /pl/install -> ROWS")
    with open(bcn, "a") as fh:
        fh.write("2026-01-01T00:00:03Z 1.2.3.4 /beacon/nct1a/nc/done?x 204 -\n")
    ph, verdict, _ = clk.poll()
    ok(ph == "RESTORED", "clock: /nc/done -> RESTORED")
    # a zero deadline must fire on the next poll
    clk.deadlines["RESTORED"] = 0
    ph, verdict, _ = clk.poll()
    ok((ph, verdict) == ("RESTORED", "wedge"),
       "clock: expired phase deadline is a wedge")
    with open(os.path.join(rd, "run.log"), "a") as fh:
        fh.write("2026-01-01T00:00:04Z GATES -> HOLDING tab x until +1s\n")
    ph, verdict, _ = clk.poll()
    ok((ph, verdict) == ("HOLD", "ok"), "clock: gate -> HOLD has no deadline")
    # nofake/done terminal beacons fail fast instead of waiting quiet/dead grace
    rd2 = os.path.join(tmp, "run2")
    os.makedirs(rd2)
    bcn2 = os.path.join(tmp, "beacons2.log")
    open(bcn2, "w").close()
    clk2 = S.PhaseClock(rd2, bcn2, "nct2a")
    with open(os.path.join(rd2, "run.log"), "w") as fh:
        fh.write("2026-01-01T00:00:00Z nav ok 1.0s https://x\n")
    with open(bcn2, "a") as fh:
        fh.write("2026-01-01T00:00:01Z 1.2.3.4 /beacon/nct2a%2Fnofake?"
                 "%7B%7D 204 -\n")
    ph, verdict, info = clk2.poll()
    ok((ph, verdict) == ("LANDING", "failed") and
       info.get("fail_fast") == "nofake",
       "clock: nofake beacon is a fast terminal failure")
    rd3 = os.path.join(tmp, "run3")
    os.makedirs(rd3)
    bcn3 = os.path.join(tmp, "beacons3.log")
    open(bcn3, "w").close()
    clk3 = S.PhaseClock(rd3, bcn3, "nct3a")
    with open(bcn3, "a") as fh:
        fh.write("2026-01-01T00:00:01Z 1.2.3.4 /beacon/nct3a%2Fdone?"
                 "%7B%22err%22%3A%22no-fake%22%7D 204 -\n")
    ph, verdict, info = clk3.poll()
    ok(verdict == "failed" and info.get("fail_fast") == "done",
       "clock: done beacon is a fast terminal failure")


def test_policy_and_classify(tmp):
    cfg = dummy_cfg(tmp)
    drv = FakeDriver(os.path.join(tmp, "run"))
    sc = S.SupConfig(enabled=True, max_attempts=5, hold_target=600)
    sup = S.Supervisor(cfg, drv, supcfg=sc)
    ok(callable(sup.attempts),
       "sup: the attempts() generator is not shadowed by the counter")
    ok(sup.classify({"gated": True, "hold_s": 900}) == S.HOLD_SUSTAINED,
       "classify: long hold is HOLD-SUSTAINED")
    ok(sup.classify({"gated": True, "hold_s": 12}) == S.TAIL_DEATH,
       "classify: short hold is TAIL-DEATH")
    ok(sup.classify({"wedge": True}) == S.ROW_WEDGE,
       "classify: watchdog is ROW-WEDGE")
    ok(sup.classify({"cls": "noland"}) == S.PRE_INSTALL,
       "classify: noland is PRE-INSTALL")
    ok(sup.classify({"cls": "wedge:nav"}) == S.INFRA,
       "classify: wedge:nav is INFRA")
    ok(sup.classify({"cls": "wedge:spawn1"}) == S.PRE_INSTALL,
       "classify: a wedge with no D is PRE-INSTALL")
    ok(sup.classify({"cls": "wedge:rows", "marks": {"D": True}}) == S.ROW_WEDGE,
       "classify: a wedge after D is ROW-WEDGE")
    ok(sup.classify({"cls": "nofake"}) == S.PRE_INSTALL,
       "classify: nofake is PRE-INSTALL (fresh-tag retry, no reboot)")
    ok(sup.classify({"cls": "done", "done_err": "no-fake"}) == S.PRE_INSTALL,
       "classify: done err:no-fake is PRE-INSTALL")
    ok(sup.classify({"wedge": True, "cls": "wedge:nav",
                     "wedge_phase": "NAV"}) == S.INFRA,
       "classify: NAV wedge is INFRA-FAIL")
    ok(sup.classify({"wedge": True, "cls": "wedge:pool",
                     "wedge_phase": "LANDING"}) == S.PRE_INSTALL,
       "classify: pre-D pool wedge is PRE-INSTALL")
    ok(sup.classify({"wedge": True, "wedge_phase": "LANDING"}) ==
       S.PRE_INSTALL,
       "classify: LANDING watchdog wedge is PRE-INSTALL")
    ok(sup.classify({"cls": "landed", "marks": {"arr": True}}) == S.IN_ROW,
       "classify: arr without rows is IN-ROW")
    ok(sup.classify({"cls": "landed",
                     "marks": {"install": True}}) == S.GATE_FAIL,
       "classify: install without restored is GATE-FAIL")
    ok(sup.policy(S.TAIL_DEATH)["retry"] is True, "policy: tail death retries")
    ok(sup.policy(S.OPERATOR)["retry"] is False,
       "policy: operator never retries")
    sup.counts[S.ROW_WEDGE] = 5
    ok(sup.policy(S.ROW_WEDGE)["retry"] is False, "policy: wedge cap enforced")


def test_supconfig_env():
    sc = S.SupConfig.from_env({"W18_SUP": "0", "W18_SUP_MAX_ATTEMPTS": "7",
                               "W18_SUP_HOLD_TARGET_S": "42",
                               "W18_SUP_DEADLINES": "NAV=11,ROWS=22"},
                              "/s", "/r", "/b", "/c")
    ok(sc.enabled is False, "env: W18_SUP=0 disables")
    ok(sc.max_attempts == 7, "env: max attempts parsed")
    ok(sc.hold_target == 42.0, "env: hold target parsed")
    ok(sc.deadlines["NAV"] == 11 and sc.deadlines["ROWS"] == 22,
       "env: per-phase deadlines parsed")
    ok(sc.deadlines["LANDING"] == S.PHASE_DEADLINES["LANDING"],
       "env: unparsed phases keep defaults")


class FakeBk(object):
    def __init__(self, tmp):
        self.tmp = tmp
        self.now_text = "/cr/Reports/WebContent-1.ips\n"

    async def bk_crash_ls(self, out_path):
        with open(out_path, "w") as fh:
            fh.write(self.now_text)
        return 0

    async def bk_crash_pull(self, out_dir, match):
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "WebContent-1.ips"), "w") as fh:
            fh.write("fake ips\n")
        return True


def test_capture(tmp):
    cfg = dummy_cfg(tmp)
    rd = os.path.join(tmp, "run")
    os.makedirs(rd, exist_ok=True)
    os.makedirs(cfg.data, exist_ok=True)
    with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
        fh.write("2026-01-01T00:00:00Z 1.2.3.4 /beacon/nct9a%2Feuid?"
                 "%7B%22ret32%22%3A501%7D 204 -\n")
        fh.write('2026-01-01T00:00:01Z 1.2.3.4 /beacon/nct9a/pl/install?'
                 '{"ret":true} 204 -\n')
        fh.write('2026-01-01T00:00:02Z 1.2.3.4 /beacon/nct9a/pl/selftest?'
                 '{"ok":true} 204 -\n')
        fh.write('2026-01-01T00:00:03Z 1.2.3.4 /beacon/nct9a/pl/phasec?'
                 '{"ok":true} 204 -\n')
    drv = FakeDriver(rd)
    drv.bk = FakeBk(tmp)
    sc = S.SupConfig(enabled=True, max_attempts=3, hold_target=60,
                     state_dir=cfg.state)
    sup = S.Supervisor(cfg, drv, supcfg=sc)
    sup.attempts = 1
    rec = asyncio.run(sup.capture("nct9a", S.PRE_INSTALL, {
        "dir": rd, "rc": 2, "cls": "wedge:pool", "d": "none",
        "crash_pre_md5": "", "start": "t0"}))
    ok(os.path.isfile(os.path.join(rd, "attempt.json")),
       "capture: attempt.json written")
    ok(os.path.isfile(os.path.join(rd, "beacons-slice.txt")),
       "capture: beacon slice written")
    ok(rec["ips"] == ["WebContent-1.ips"], "capture: new .ips pulled")
    ok(rec["euid_ret32"] == "501", "capture: euid ret32 read from slice")
    ok(rec["evidence_ok"] is True, "capture: evidence complete")
    ok(rec["gates"]["install_ok"] and rec["gates"]["selftest_ok"] and
       rec["gates"]["phasec_ok"] and rec["gates"]["all_ok"] is True and
       rec["gates_ok"] is True,
       "capture: gated install/selftest/phasec true evidence is stored")
    bad = S.gate_evidence(['/beacon/t/pl/install?{"ret":false}'])
    ok(bad["install"] is True and bad["install_ok"] is False and
       bad["all_ok"] is False,
       "gates: ret:false is presence but not ok evidence")
    ok(os.path.isfile(os.path.join(cfg.state, "supervisor.json")),
       "capture: supervisor.json state saved")


def test_crash_boot_sidecar(tmp):
    base = os.path.join(tmp, "state", "crash-baseline.txt")
    ok(S.crash_boot_path(base) == base + ".boot",
       "crashboot: sidecar path is <baseline>.boot")
    ok(S.read_crash_boot(base) == "", "crashboot: no sidecar reads empty")
    ok(S.crash_boot_moved(base, "BOOT-1") is False,
       "crashboot: no baseline boot is never 'moved'")
    ok(S.note_crash_boot(base, "BOOT-1") == "",
       "crashboot: first bind returns no old boot")
    ok(S.read_crash_boot(base) == "BOOT-1", "crashboot: bind wrote the boot")
    ok(S.crash_boot_moved(base, "BOOT-1") is False,
       "crashboot: same boot is not moved")
    ok(S.note_crash_boot(base, "BOOT-1") == "BOOT-1",
       "crashboot: re-bind returns the old boot")
    ok(S.crash_boot_moved(base, "BOOT-2") is True,
       "crashboot: a different boot is moved")
    now = os.path.join(tmp, "run", ".crash-now.txt")
    os.makedirs(os.path.dirname(now), exist_ok=True)
    with open(now, "w") as fh:
        fh.write("/cr/Reports/WebContent-9.ips\n")
    ok(S.adopt_crash_baseline(base, now, "BOOT-2") == "BOOT-1",
       "crashboot: adopt returns the old boot")
    ok(not os.path.exists(now), "crashboot: adopt consumes the temp listing")
    with open(base) as fh:
        ok(fh.read() == "/cr/Reports/WebContent-9.ips\n",
           "crashboot: adopt moved the fresh listing onto the baseline")
    ok(S.read_crash_boot(base) == "BOOT-2", "crashboot: adopt keys the new boot")
    ok(S.crash_boot_moved(base, "BOOT-2") is False,
       "crashboot: no longer moved after adopt")


def test_hold_should_end():
    ok(S.hold_should_end(1, True, 0) is False,
       "hold: alive_false<2 never ends")
    ok(S.hold_should_end(0, True, 0) is False,
       "hold: a crash alone never ends")
    ok(S.hold_should_end(2, False, 5) is False,
       "hold: 2 dead probes + no crash + WebContent alive => keep")
    ok(S.hold_should_end(2, True, 5) is True,
       "hold: 2 dead probes + crash => end")
    ok(S.hold_should_end(2, False, 0) is True,
       "hold: 2 dead probes + no WebContent => end")
    ok(S.hold_should_end(3, True, 2) is True,
       "hold: a longer dead streak still ends on a crash")


def test_hold_should_end_no_probe():
    """Truth table for the W18_AUTOMATION=off hold policy (5.3)."""
    F = S.hold_should_end_no_probe
    ok(F(False, 5, 0) is False,
       "noprobe: live renderer, no crash => keep")
    ok(F(True, 5, 0) is False,
       "noprobe: a crash receipt ALONE never ends the hold (corpse policy)")
    ok(F(False, 0, 0) is False,
       "noprobe: zero WebContent on the first sample => keep (one sample)")
    ok(F(False, 0, 1) is False,
       "noprobe: zero WebContent for 1 sample < need=2 => keep")
    ok(F(False, 0, 2) is True,
       "noprobe: zero WebContent for 2 consecutive samples => end")
    ok(F(True, 0, 1) is True,
       "noprobe: crash AND zero WebContent is unambiguous death at once")
    ok(F(True, 0, 0) is True,
       "noprobe: crash + zero WebContent ends even before a streak")
    ok(F(False, 3, 0) is False,
       "noprobe: a live renderer with no zero streak => keep")
    ok(F(False, 0, 5) is True,
       "noprobe: a longer zero streak still ends")
    ok(F(False, 0, 3, need=3) is True,
       "noprobe: need is honoured (3 consecutive zeros)")
    ok(F(False, 0, 2, need=3) is False,
       "noprobe: need=3 is not satisfied by 2 zeros")


# ---- P0-2: the crash-receipt SLO (name diff under the 25-cap) --------------
def _listing(path, names):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh:
        for nm in names:
            fh.write("/crash/Reports/%s\n" % nm)


def _names(prefix, n):
    return ["%s-%02d.ips" % (prefix, i) for i in range(n)]


class FakeCrashBk(object):
    """A crash store with a 25-cap shape: the caller sets `names`."""

    def __init__(self, boot="BOOT-1"):
        self.names = []
        self.boot = boot
        self.pulled = []
        self.pull_fail = set()
        self.ls_calls = 0

    async def bk_crash_ls(self, out_path):
        self.ls_calls += 1
        _listing(out_path, self.names)
        return 0

    async def bk_crash_pull(self, out_dir, match):
        hit = [n for n in self.names if re.match(match, n)]
        if not hit or hit[0] in self.pull_fail:
            return False
        nm = hit[0]
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, nm), "w") as fh:
            fh.write("fake ips\n")
        self.pulled.append(nm)
        return True

    async def bk_boot_id(self):
        return self.boot

    async def bk_crash_pull_all(self, out_dir):
        os.makedirs(out_dir, exist_ok=True)
        for nm in self.names:
            with open(os.path.join(out_dir, nm), "w") as fh:
                fh.write("fake ips\n")
        return True


def test_crash_name_diff_rollover(tmp):
    base = _names("WebContent", 25)
    now = base[1:] + ["WebContent-25.ips"]
    new, gone = S.crash_name_diff(base, now)
    ok(len(base) == len(now),
       "rollover: the store is still 25 entries -- a count cannot see it")
    ok(new == ["WebContent-25.ips"],
       "rollover: the NAME diff finds the new receipt")
    ok(gone == [base[0]],
       "rollover: and names the evicted one (a count would hide both)")
    # the ledger books a NEW name that is evicted before it could be pulled
    led = S.CrashLedger(os.path.join(tmp, "r1"), base)
    led.ingest(now)
    ok(led.new == ["WebContent-25.ips"] and led.pending == ["WebContent-25.ips"],
       "ledger: a new name is pending until pulled")
    led.ingest(now[1:-1] + ["WebContent-26.ips"])
    ok("WebContent-25.ips" in led.lost,
       "ledger: an un-pulled new name evicted by the next receipt is LOST, "
       "never silent")
    ok("WebContent-01.ips" not in led.lost,
       "ledger: a pre-existing baseline entry rolling off is not 'lost' "
       "evidence of this roll")


def test_pull_crash_immediate(tmp):
    old_pull, old_ls = S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S
    S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S = (0, 0, 0), (0,)
    try:
        cfg = dummy_cfg(tmp)
        cfg.crash_base = os.path.join(tmp, "p02a", "crash-baseline.txt")
        base = _names("WebContent", 25)
        _listing(cfg.crash_base, base)
        bk = FakeCrashBk()
        rd = os.path.join(cfg.runs, "t1")
        os.makedirs(rd)
        # one new receipt arrives and evicts the oldest
        bk.names = base[1:] + ["WebContent-25.ips"]
        okc, pulled, led = asyncio.run(S.pull_crash(bk, cfg, rd, tag="t1"))
        ok(okc is True and pulled == ["WebContent-25.ips"],
           "pull: the new .ips is pulled immediately (name diff, not md5)")
        ok(os.path.isfile(os.path.join(rd, "ips", "WebContent-25.ips")),
           "pull: it is archived under <run>/ips/")
        ok(os.path.isfile(os.path.join(rd, "crash-receipt.json")),
           "pull: the receipt is persisted before the next rotation")
        # a second rollover: another new name, another eviction
        bk.names = base[2:] + ["WebContent-25.ips", "WebContent-26.ips"]
        okc, pulled, led = asyncio.run(S.pull_crash(bk, cfg, rd, tag="t1"))
        ok(pulled == ["WebContent-26.ips"] and led.pulled ==
           ["WebContent-25.ips", "WebContent-26.ips"],
           "pull: the next rollover yields exactly the next name")
        post = S.crash_names(os.path.join(rd, "crash-post.txt"))
        ok("WebContent-25.ips" in post and "WebContent-26.ips" in post,
           "pull: crash-post.txt is a UNION -- a later sample never shrinks "
           "an earlier receipt")
        # a pull that fails while the entry is still there is retried, then
        # booked pending; once evicted it becomes LOST
        bk.pull_fail.add("WebContent-27.ips")
        bk.names = bk.names[1:] + ["WebContent-27.ips"]
        okc, pulled, led = asyncio.run(S.pull_crash(bk, cfg, rd, tag="t1"))
        ok(okc is False and "WebContent-27.ips" in led.pending,
           "pull: a failed pull leaves the name PENDING (retried next sample)")
        bk.names = bk.names[1:-1] + ["WebContent-28.ips"]
        bk.pull_fail.clear()
        okc, pulled, led = asyncio.run(S.pull_crash(bk, cfg, rd, tag="t1"))
        ok("WebContent-27.ips" in led.lost and pulled == ["WebContent-28.ips"],
           "pull: a pending name evicted before the retry is booked LOST")
    finally:
        S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S = old_pull, old_ls


def test_driver_gate_receipt(tmp):
    """The gate/hold path (_crash_delta, sampled every HOLD_SAMPLE_S) keeps a
    receipt when the renderer dies during the hold."""
    import pwn_driver as D
    old_pull, old_ls = S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S
    S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S = (0, 0, 0), (0,)
    try:
        cfg = dummy_cfg(tmp)
        cfg.crash_base = os.path.join(tmp, "p02b", "crash-baseline.txt")
        cfg.log = os.path.join(tmp, "loop.log")
        cfg.watch = os.path.join(tmp, "watch.log")
        cfg.port = 8443
        base = _names("WebContent", 25)
        _listing(cfg.crash_base, base)
        bk = FakeCrashBk()
        rd = os.path.join(cfg.runs, "g1")
        os.makedirs(rd)

        class Sink(object):
            def emit(self, *a, **k):
                pass

        drv = D.Driver(cfg, Sink(), bk, types.SimpleNamespace(_LOCK=None))
        drv.run_dir = rd
        drv._crash_base_names = base
        crash_now = os.path.join(rd, ".crash-now.txt")
        # the hold is alive: nothing new
        bk.names = list(base)
        is_new, _cref, classes = asyncio.run(
            drv._crash_delta(crash_now, "", "g1"))
        ok(is_new is False, "gate: a live hold books no new crash")
        ok(classes == {}, "gate: no receipts -> no classes")
        # the renderer dies mid-hold: a new receipt evicts the oldest
        bk.names = base[1:] + ["WebContent-25.ips"]
        is_new, _cref, classes = asyncio.run(
            drv._crash_delta(crash_now, "", "g1"))
        ok(is_new is True, "gate: a death during the hold IS detected by name")
        ok(classes == {"webcontent": 1},
           "gate: the death is classified by process (webcontent=1)")
        ok(drv._last_crash_summary is not None
           and drv._last_crash_summary.get("webcontent", 0) >= 1,
           "gate: crashes_today by process is refreshed from the listing")
        ok(os.path.isfile(os.path.join(rd, "ips", "WebContent-25.ips")),
           "gate: the .ips is pulled into the run dir (not left to rotation)")
        ok(os.path.isfile(os.path.join(rd, "crash-post.txt")),
           "gate: crash-post.txt exists on the gated path too")
        rec = json.load(open(os.path.join(rd, "crash-receipt.json")))
        ok(rec["pulled"] == ["WebContent-25.ips"],
           "gate: the receipt names what was pulled")
        # an abort with no run dir still archives the store (boot mismatch)
        bk.names = base
        asyncio.run(drv._crash_abort("boot", "mismatch"))
        dirs = [d for d in os.listdir(cfg.state) if d.startswith("crash-abort-")]
        ok(len(dirs) == 1 and os.path.isfile(
            os.path.join(cfg.state, dirs[0], "crash-ls.txt")),
           "abort: a boot abort archives the crash store before giving up")
    finally:
        S.CRASH_PULL_RETRY_S, S.CRASH_LS_RETRY_S = old_pull, old_ls


def test_supervisor_fresh_retry(tmp):
    """A nofake attempt retries with a fresh tag; the next run_one is what
    calls bk_fresh (force-quit/relaunch Safari), and no reboot is invoked."""
    base = os.path.join(tmp, "freshcase")
    os.makedirs(base, exist_ok=True)
    cfg = dummy_cfg(base)
    for d in (cfg.data, cfg.runs, cfg.state):
        os.makedirs(d, exist_ok=True)
    cfg.log = os.path.join(base, "loop.log")
    cfg.watch = os.path.join(base, "watch.log")
    cfg.port = 8443
    cfg.crash_base = os.path.join(base, "state", "crash-baseline.txt")
    _listing(cfg.crash_base, [])
    open(os.path.join(cfg.data, "beacons.log"), "w").close()

    class Drv(object):
        def __init__(self):
            self.lines = []
            self.run_dir = ""
            self.bk = FakeCrashBk()
            self.calls = []

        def logline(self, text, kind=None, level=0):
            self.lines.append(text)

        def mile(self, text):
            pass

        async def run_one(self, tag, url_for, alloc):
            self.calls.append(tag)
            self.run_dir = os.path.join(cfg.runs, tag)
            os.makedirs(self.run_dir, exist_ok=True)
            if len(self.calls) == 1:
                self.last_info = {
                    "dir": self.run_dir, "rc": 0, "cls": "nofake",
                    "d": "none", "death": "nofake", "crash_pre_md5": "",
                    "start": "t0", "fail_fast": True,
                    "fail_phase": "LANDING"}
                return tag, 0
            self.last_info = {
                "dir": self.run_dir, "gated": True, "hold_s": 601,
                "hold_alive": True, "cls": "gated", "d": "none",
                "death": "none", "crash_pre_md5": "", "start": "t1"}
            return tag, 10

    class Alloc(object):
        def __init__(self):
            self.spent = []

        def fresh_retry(self, spent=None):
            self.spent.append(spent)
            return "g1r1"

    drv = Drv()
    alloc = Alloc()
    old_policy = S.OUTCOMES[S.PRE_INSTALL]
    S.OUTCOMES[S.PRE_INSTALL] = (True, 0.0, 20)
    try:
        sc = S.SupConfig(enabled=True, max_attempts=4, hold_target=600)
        sup = S.Supervisor(cfg, drv, supcfg=sc)

        async def collect():
            return [x async for x in sup.attempts(
                "g1a", lambda t: "https://x/r/" + t, alloc)]
        got = asyncio.run(collect())
    finally:
        S.OUTCOMES[S.PRE_INSTALL] = old_policy
    ok(drv.calls == ["g1a", "g1r1"] and alloc.spent == ["g1a"],
       "fresh-retry: nofake attempt is retried with a fresh tag")
    ok(sup.retry_index == 1 and sup.terminal_state == S.T_HOLD_SUSTAINED,
       "fresh-retry: retry counter/terminal hold state recorded")
    recs = [json.loads(x) for x in open(sup.attempts_path)]
    ok(recs[0]["outcome"] == S.PRE_INSTALL and
       recs[0]["tag"] == "g1a" and recs[1]["tag"] == "g1r1",
       "fresh-retry: attempts ledger names both tags/outcomes")
    ok(all("reboot" not in x.lower() for x in drv.lines),
       "fresh-retry: supervisor never reboots (GOOD boot preserved)")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_lane_lease(tmp)
        test_phase_clock(tmp)
        test_policy_and_classify(tmp)
        test_supconfig_env()
        test_capture(tmp)
        test_supervisor_fresh_retry(tmp)
        test_crash_boot_sidecar(tmp)
        test_hold_should_end()
        test_hold_should_end_no_probe()
        test_crash_name_diff_rollover(tmp)
        test_pull_crash_immediate(tmp)
        test_driver_gate_receipt(tmp)
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
