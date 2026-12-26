#!/usr/bin/env python3
"""Offline tests for pwn_preflight.py and pwn_cli.py -- no device, no network.

Run:  python3 tests/test_pwn_preflight.py
"""
import asyncio
import contextlib
import importlib
import io
import json
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import types
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pwn_preflight as P       # noqa: E402
import pwn_cli as C            # noqa: E402
import pwn_reroll as R         # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


class FakeSink(object):
    def __init__(self):
        self.lines = []

    def emit(self, kind, text, level=0):
        self.lines.append((kind, text))


def fake_cfg(tmp, boot_expect=""):
    return types.SimpleNamespace(
        data=os.path.join(tmp, "data"),
        state=os.path.join(tmp, "data", "state"),
        runs=os.path.join(tmp, "data", "runs"),
        root=ROOT, udid="UDID-TEST", pmd="pymobiledevice3",
        boot_expect=boot_expect)


# ---------------------------------------------------------------- allocator
def test_allocator(tmp):
    data = os.path.join(tmp, "alloc", "data")
    runs = os.path.join(data, "runs")
    os.makedirs(runs)
    os.makedirs(os.path.join(runs, "pf1000a"))     # old dir must not be scanned
    with open(os.path.join(data, "beacons.log"), "w") as fh:
        fh.write('1.2.3.4 "POST /beacon/pf1001b%2FprobeD?%7B%22D%22%3A%220x0%22%7D'
                 ' HTTP/1.1" 204 -\n')
    ok(not hasattr(P, "tag_taken") and not hasattr(P, "prefix_free") and
       not hasattr(P, "_seen_tags"),
       "alloc: historical tag-reuse scan helpers removed")
    a = P.TagAllocator(data, seed=1000)
    ok(a.alloc() == "pf1000",
       "alloc: O(1) seed allocator does not scan old logs/run dirs")
    ok(a.alloc() == "pf1001", "alloc: cursor is strictly increasing")
    a.note_used("pf1001")
    ok(a.alloc() == "pf1002", "alloc: note_used stays in-memory/no rescans")


# ------------------------------------------------------------- probe parsing
def test_probe_parse(tmp):
    p = os.path.join(tmp, "beacons.log")
    with open(p, "w") as fh:
        fh.write('192.0.2.240 "POST /beacon/pfx1a%2FprobeD?%7B%22D%22%3A'
                 '%220x0%22%7D HTTP/1.1" 204 -\n')
        fh.write('192.0.2.240 "POST /beacon/pfx2a%2FprobeD?%7B%22D%22%3A'
                 '%220x11197c6a0%22%7D HTTP/1.1" 204 -\n')
        fh.write('1.2.3.4 "POST /beacon/pfx3a/probeD?{"D":"0x1148c0d00"}'
                 ' HTTP/1.1" 204 -\n')
        fh.write('1.2.3.4 "POST /beacon/pfx4a%2FprobeD?%7B%22D%22%3A%220xabc'
                 '\n')
        fh.write('1.2.3.4 "POST /beacon/pfx5a%2FD?%7B%22D%22%3A%220x0%22%7D'
                 ' HTTP/1.1" 204 -\n')
    ok(P.find_probe_d(p, "pfx1a") == "0x0", "parse: encoded bad draw D=0x0")
    ok(P.find_probe_d(p, "pfx2a") == "0x11197c6a0",
       "parse: encoded good draw D=0x11197c6a0")
    ok(P.find_probe_d(p, "pfx3a") == "0x1148c0d00",
       "parse: literal-slash raw row decoded")
    ok(P.find_probe_d(p, "pfx4a") == "0xabc",
       "parse: truncated payload falls back to regex")
    ok(P.find_probe_d(p, "pfx5a") is None,
       "parse: /D row is not a /probeD row")
    ok(P.find_probe_d(p, "nosuch") is None, "parse: unseen tag -> None")
    ok(P.verdict("0x0") == "BAD-DRAW", "verdict: 0x0 is BAD-DRAW")
    ok(P.verdict("0") == "BAD-DRAW", "verdict: 0 is BAD-DRAW")
    ok(P.verdict("0x11197c6a0") == "GOOD", "verdict: nonzero is GOOD")
    ok(P.verdict("") == "UNKNOWN", "verdict: empty is UNKNOWN")
    ok(P.DEFAULT_BASE_EXTRA == "",
       "probe_extra: no separate base extra (canonical flags live in LEVERS)")
    ex = P.probe_extra()
    ok(ex == "probe=1&skippool=1",
       "probe_extra: default is just the probe tail")
    ok(P.probe_extra("") == "probe=1&skippool=1",
       "probe_extra: empty base yields just the probe tail")
    ok(P.probe_extra("a=1&") == "a=1&probe=1&skippool=1",
       "probe_extra: stray trailing & trimmed")
    ok("retry=" not in P.probe_extra("iso=1&retry=2&probe=1&skippool=1"),
       "probe_extra: retry= is stripped from the probe URL")


# ---------------------------------------------------------------- the gate
class FakeBk(object):
    def __init__(self, boots):
        self.boots = list(boots)

    async def bk_boot_id(self):
        return self.boots[0] if len(self.boots) == 1 else self.boots.pop(0)


def _fake_probe(results):
    seq = list(results)

    def probe_fn(cfg, sink, alloc, extra=None, timeout=None, boot_expect=""):
        prefix = alloc.alloc(P.PROBE_TAG_BASE)
        alloc.note_used(prefix)
        tag = prefix + "a"
        verdict_, d = seq.pop(0)
        R.BootLedger(cfg.state).append_probe(tag, boot_expect, d or "none",
                                             verdict_)

        async def _done():
            return {"tag": tag, "prefix": prefix, "rc": 0, "d": d,
                    "verdict": verdict_, "boot": boot_expect}
        return _done()
    return probe_fn


def test_gate(tmp):
    cfg = fake_cfg(tmp)
    os.makedirs(cfg.data)
    sink = FakeSink()
    bk = FakeBk(["BOOT-A"])
    alloc = P.TagAllocator(cfg.data, seed=5000)
    res = asyncio.run(P.run_gate(
        cfg, sink, max_probes=3, seed=5000, bk=bk, alloc=alloc,
        confirm_probes=1,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("GOOD", "0x111")])))
    ok(res["verdict"] == "GOOD", "gate: second probe GOOD ends the gate")
    ok(res["rerolls"] == 0, "gate: no reroll without --reroll")
    ok(len(res["history"]) == 2, "gate: two probes in history")
    ok([h["tag"] for h in res["history"]] == ["pf5000a", "pf5001a"],
       "gate: every attempt gets a fresh tag")
    lock = R.BootLock(res["lock_path"]).read()
    ok(lock.get("session") == "BOOT-A" and lock.get("draw") == "0x111",
       "gate: GOOD locks the boot session + draw")
    rows = R.BootLedger(cfg.state).probes()
    ok(len(rows) == 2 and rows[0][4] == "BAD-DRAW" and rows[1][4] == "GOOD"
       and rows[0][3] == "0x0" and rows[1][3] == "0x111",
       "gate: probes.tsv has both verdicts")
    ok(res["locked"] is True and res["stop"] is False,
       "gate: GOOD is locked and not stopped")

    # BAD -> reroll -> GOOD (reroll changes the boot)
    cfg2 = fake_cfg(os.path.join(tmp, "b"))
    os.makedirs(cfg2.data)
    calls = []
    boots = ["BOOT-1", "BOOT-2"]

    def reroll_fn(cfg, sink, bk=None, unlock=False):
        calls.append(unlock)
        return {"ok": True, "old": "BOOT-1", "new": "BOOT-2", "reason": ""}

    class StepBk(object):
        async def bk_boot_id(self):
            return boots[min(len(calls), len(boots) - 1)]
    res = asyncio.run(P.run_gate(
        cfg2, FakeSink(), max_probes=5, seed=6000, reroll=True,
        reroll_max=2, unlock=True, bk=StepBk(), confirm_probes=1,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                              ("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                              ("GOOD", "0x222")]),
        reroll_fn=reroll_fn))
    ok(len(calls) == 2 and all(calls), "gate: reroll called between bad probes")
    ok(res["verdict"] == "GOOD" and res["rerolls"] == 2,
       "gate: reroll-until-good reaches GOOD")
    lock2 = R.BootLock(res["lock_path"]).read()
    ok(lock2.get("session") == "BOOT-2" and lock2.get("draw") == "0x222",
       "gate: lock names the post-reroll boot")

    # all bad -> stop
    cfg3 = fake_cfg(os.path.join(tmp, "c"))
    os.makedirs(cfg3.data)
    res = asyncio.run(P.run_gate(
        cfg3, FakeSink(), max_probes=2, seed=7000, bk=FakeBk(["BOOT-X"]),
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")])))
    ok(res["verdict"] == "BAD-DRAW" and res["stop"] is True,
       "gate: no good draw with fallback=stop stops")
    ok(res["locked"] is False and
       not os.path.exists(res["lock_path"]),
       "gate: bad draw leaves no lock")
    ok(res["d"] == "0x0", "gate: result carries the last D")


# ------------------------------------------- UNKNOWN no-reroll / lock conflict
def test_gate_unknown_and_lock_conflict(tmp):
    # UNKNOWN is not a draw verdict: same-boot reprobe, never a reboot
    cfg = fake_cfg(os.path.join(tmp, "unk"))
    os.makedirs(cfg.data)
    calls = []

    def reroll_fn(cfg, sink, bk=None, unlock=False):
        calls.append("reroll")
        return {"ok": True, "old": "BOOT-U", "new": "BOOT-V", "reason": ""}
    sink = FakeSink()
    res = asyncio.run(P.run_gate(
        cfg, sink, max_probes=3, seed=8500, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-U"]), confirm_probes=1,
        probe_fn=_fake_probe([("UNKNOWN", ""), ("GOOD", "0x111")]),
        reroll_fn=reroll_fn))
    ok(calls == [], "unknown: UNKNOWN probe never triggers a reroll")
    ok(res["verdict"] == "GOOD" and res["rerolls"] == 0,
       "unknown: same-boot reprobe reaches GOOD without a reboot")
    ok([h["tag"] for h in res["history"]] == ["pf8500a", "pf8501a"],
       "unknown: reprobe still uses a fresh tag")

    # UNKNOWN-only stops boot-undecided, still no reroll
    cfg2 = fake_cfg(os.path.join(tmp, "unk2"))
    os.makedirs(cfg2.data)
    calls2 = []

    def reroll_fn2(cfg, sink, bk=None, unlock=False):
        calls2.append("reroll")
        return {"ok": True, "old": "BOOT-U", "new": "BOOT-V", "reason": ""}
    sink2 = FakeSink()
    res = asyncio.run(P.run_gate(
        cfg2, sink2, max_probes=2, seed=8600, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-U"]), confirm_probes=1,
        probe_fn=_fake_probe([("UNKNOWN", ""), ("UNKNOWN", "")]),
        reroll_fn=reroll_fn2))
    ok(calls2 == [] and res["rerolls"] == 0,
       "unknown: all-UNKNOWN never rerolls")
    ok(res["verdict"] == "UNKNOWN" and res["stop"] is True and
       res["boot_undecided"] is True and res["reason"] == "boot-undecided",
       "unknown: all-UNKNOWN stops with boot-undecided")
    ok(any("boot-undecided" in t for _k, t in sink2.lines),
       "unknown: boot-undecided is logged")

    # BAD-DRAW under a matching GOOD lock -> lock-conflict, no reroll count
    cfg3 = fake_cfg(os.path.join(tmp, "lk"))
    os.makedirs(cfg3.data)
    lock_path = R.lock_path(cfg3)
    R.BootLock(lock_path).write("BOOT-L", draw="0xaaa", evidence=["pf0a"])
    lk_calls = []

    async def reroll_lock(cfg, sink, bk=None, unlock=False):
        lk_calls.append(1)
        return {"ok": False, "old": "BOOT-L", "new": "",
                "reason": "boot BOOT-L is locked GOOD (draw=0xaaa) -- no reboot"}
    sink3 = FakeSink()
    res = asyncio.run(P.run_gate(
        cfg3, sink3, max_probes=3, seed=8700, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-L"]), confirm_probes=2, settle=0,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("GOOD", "0xbbb"),
                              ("GOOD", "0xccc")]),
        reroll_fn=reroll_lock))
    ok(len(lk_calls) == 0 and res["verdict"] == "GOOD" and
       res["rerolls"] == 0 and res["confirms"] == ["0xbbb", "0xccc"],
       "lock-conflict: single tolerated BAD then GOOD locks without reroll")
    ok(res["lock_conflict"] is False and
       R.BootLock(lock_path).read().get("mode") == "good" and
       R.BootLock(lock_path).read().get("session") == "BOOT-L",
       "lock-conflict: GOOD boot lock stays GOOD on mixed BAD/GOOD")
    # two BAD-DRAWs under matching GOOD lock -> conflict/degrade, no reroll
    cfg3b = fake_cfg(os.path.join(tmp, "lk3b"))
    os.makedirs(cfg3b.data)
    lock_path3b = R.lock_path(cfg3b)
    R.BootLock(lock_path3b).write("BOOT-L", draw="0xaaa", evidence=["pf0a"])
    lk_calls3b = []

    async def reroll_lock3b(cfg, sink, bk=None, unlock=False):
        lk_calls3b.append(1)
        return {"ok": True, "old": "BOOT-L", "new": "BOOT-M", "reason": ""}
    sink3b = FakeSink()
    res3b = asyncio.run(P.run_gate(
        cfg3b, sink3b, max_probes=3, seed=8750, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-L"]), confirm_probes=1,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")]),
        reroll_fn=reroll_lock3b))
    ok(lk_calls3b == [] and res3b["verdict"] == "BAD-DRAW" and
       res3b["rerolls"] == 0 and res3b["lock_conflict"] is True and
       res3b["unstable"] is True,
       "lock-conflict: two BAD-DRAWs under matching GOOD lock refuse reroll")
    ok(any("LOCK-CONFLICT" in t for _k, t in sink3b.lines) and
       any("REROLL refused (no reboot)" in t for _k, t in sink3b.lines) and
       not any("REROLL failed" in t for _k, t in sink3b.lines),
       "lock-conflict: logged as LOCK-CONFLICT/refused, not REROLL failed")
    ok(R.BootLock(lock_path3b).read().get("mode") == "degraded" and
       R.BootLock(lock_path3b).read().get("session") == "BOOT-L",
       "lock-conflict: confirmed BAD degrades lock on same boot")

    # BAD-DRAW under lock with no later GOOD stops but keeps lock_conflict
    cfg4 = fake_cfg(os.path.join(tmp, "lk2"))
    os.makedirs(cfg4.data)
    R.BootLock(R.lock_path(cfg4)).write("BOOT-L", draw="0xaaa",
                                        evidence=["pf0a"])
    res = asyncio.run(P.run_gate(
        cfg4, FakeSink(), max_probes=2, seed=8800, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-L"]), confirm_probes=1,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")]),
        reroll_fn=reroll_lock))
    ok(res["verdict"] == "BAD-DRAW" and res["stop"] is True and
       res["rerolls"] == 0 and res["lock_conflict"] is True and
       res["reason"] == "lock-conflict",
       "lock-conflict: all-BAD under lock stops without counting rerolls")


# ------------------------------------------------- draw-stability (confirm)
def test_gate_confirm(tmp):
    sleeps = []

    async def fake_sleep(t):
        sleeps.append(t)

    # GOOD then GOOD -> the boot is locked only after both probes
    cfg = fake_cfg(os.path.join(tmp, "cf"))
    os.makedirs(cfg.data)
    res = asyncio.run(P.run_gate(
        cfg, FakeSink(), max_probes=3, seed=8000, bk=FakeBk(["BOOT-A"]),
        settle=7.5, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0x111"), ("GOOD", "0x112")])))
    ok(res["verdict"] == "GOOD" and len(res["history"]) == 2,
       "confirm: GOOD then GOOD locks after two probes")
    ok(res["confirms"] == ["0x111", "0x112"],
       "confirm: both probeD values are recorded (%s)" % (res["confirms"],))
    ok(sleeps == [7.5], "confirm: the settle gap runs between the probes")
    lock = R.BootLock(res["lock_path"]).read()
    ok(lock.get("draw") == "0x112" and
       lock.get("evidence") == ["pf8000a", "pf8001a"],
       "confirm: the lock carries the stable draw and both tags")

    # GOOD then BAD -> treated as BAD-DRAW, the reroll loop continues
    cfg2 = fake_cfg(os.path.join(tmp, "cf2"))
    os.makedirs(cfg2.data)
    calls = []
    boots = ["BOOT-1", "BOOT-2"]

    def reroll_fn(cfg, sink, bk=None, unlock=False):
        calls.append(unlock)
        return {"ok": True, "old": "BOOT-1", "new": "BOOT-2", "reason": ""}

    class StepBk(object):
        async def bk_boot_id(self):
            return boots[min(len(calls), len(boots) - 1)]
    res = asyncio.run(P.run_gate(
        cfg2, FakeSink(), max_probes=6, seed=8100, reroll=True,
        reroll_max=1, bk=StepBk(), settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0x1"), ("BAD-DRAW", "0x0"),
                              ("BAD-DRAW", "0x0"),
                              ("GOOD", "0x2"), ("GOOD", "0x3")]),
        reroll_fn=reroll_fn))
    ok(len(calls) == 1, "confirm: GOOD-then-two-BAD draw is rerolled")
    ok(res["unstable"] is True and res["rerolls"] == 1,
       "confirm: GOOD-then-two-BAD is flagged unstable")
    ok(res["verdict"] == "GOOD" and res["confirms"] == ["0x2", "0x3"],
       "confirm: the post-reroll stable pair is what gets locked")
    ok(len(res["history"]) == 5, "confirm: every probe stays in the history")
    ok(R.BootLock(res["lock_path"]).read().get("draw") == "0x3",
       "confirm: the lock names the last confirmed draw")

    # --confirm-probes 1 = the old single-probe behavior
    cfg3 = fake_cfg(os.path.join(tmp, "cf3"))
    os.makedirs(cfg3.data)
    res = asyncio.run(P.run_gate(
        cfg3, FakeSink(), max_probes=3, seed=8200, bk=FakeBk(["BOOT-C"]),
        confirm_probes=1, settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0x9")])))
    ok(res["verdict"] == "GOOD" and len(res["history"]) == 1 and
       res["confirms"] == ["0x9"],
       "confirm: N=1 keeps the old one-GOOD lock")

    # a boot move between the two GOODs restarts the chain
    cfg4 = fake_cfg(os.path.join(tmp, "cf4"))
    os.makedirs(cfg4.data)
    moved = ["BOOT-1", "BOOT-2", "BOOT-2"]

    class MoveBk(object):
        async def bk_boot_id(self):
            return moved.pop(0)
    res = asyncio.run(P.run_gate(
        cfg4, FakeSink(), max_probes=4, seed=8300, bk=MoveBk(),
        settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0xa"), ("GOOD", "0xb"),
                              ("GOOD", "0xc")])))
    ok(len(res["history"]) == 3 and res["confirms"] == ["0xb", "0xc"],
       "confirm: a boot move between GOODs restarts the chain")

    # GOOD on the last allowed attempt -> never lock on one probe
    cfg5 = fake_cfg(os.path.join(tmp, "cf5"))
    os.makedirs(cfg5.data)
    res = asyncio.run(P.run_gate(
        cfg5, FakeSink(), max_probes=1, seed=8400, bk=FakeBk(["BOOT-D"]),
        settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0xd")])))
    ok(res["verdict"] == "UNCONFIRMED" and res["stop"] is True and
       res["locked"] is False,
       "confirm: no attempts left to confirm -> UNCONFIRMED, no lock")


# ------------------------------------------------------------------- eval
def test_eval(tmp):
    sock = os.path.join(tmp, "ctl.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(4)
    got = []

    def serve():
        for _i in range(2):
            c, _addr = srv.accept()
            buf = b""
            while not buf.endswith(b"\n"):
                ch = c.recv(4096)
                if not ch:
                    break
                buf += ch
            req = json.loads(buf.decode())
            got.append(req)
            c.sendall((json.dumps({"id": req["id"], "ok": 1, "ms": 2,
                                   "v": "0x%x" % (req["id"] + 1)})
                       + "\n").encode())
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    rep = C.eval_one(sock, "return 1+1", timeout=2.0, req_id=7)
    ok(rep.get("ok") == 1 and rep.get("v") == "0x8",
       "eval: request/reply round trip over the AF_UNIX socket")
    ok(got[0]["js"] == "return 1+1" and got[0]["timeout"] == 2.0,
       "eval: js body and timeout are sent in the request line")
    rep = C.eval_one(sock, "return 2", timeout=2.0, req_id=9)
    ok(rep.get("v") == "0xa", "eval: one request per connection")
    t.join(timeout=2)
    srv.close()
    ok(not t.is_alive(), "eval: test server finished")

    data = os.path.join(tmp, "evaldata")
    old = os.path.join(data, "runs", "old", "eval", "ctl.sock")
    new = os.path.join(data, "runs", "new", "eval", "ctl.sock")
    os.makedirs(os.path.dirname(old))
    os.makedirs(os.path.dirname(new))
    open(old, "w").close()
    open(new, "w").close()
    os.utime(old, (1000, 1000))
    os.utime(new, (2000, 2000))
    ok(C.find_eval_sock(data) == new, "eval: newest ctl.sock is selected")
    ok(C.find_eval_sock(os.path.join(tmp, "nodata")) is None,
       "eval: no data tree -> None")


# ----------------------------------------------------------------- defuse
def _defuse_row(tag, payload_str):
    enc = urllib.parse.quote(payload_str, safe="")
    return ('192.0.2.240 "POST /beacon/%s%%2Fdefuse?%s HTTP/1.1" 204 -\n'
            % (tag, enc))


def test_defuse(tmp):
    f = os.path.join(tmp, "beacons.log")
    good = json.dumps({"ds": "0x10f234680", "rt": "c", "cleared": 12,
                       "rbf": 0, "r28after": "0x0", "mapafter": "0x0",
                       "census": None})
    bad = json.dumps({"ds": "0x10f234680", "rt": "f", "cleared": 2,
                      "rbf": 1, "r28after": "0x1", "mapafter": "0x0"})
    with open(f, "w") as fh:
        fh.write(_defuse_row("g1a", bad))
        fh.write(_defuse_row("g1a", good))
        fh.write('1.2.3.4 "POST /beacon/g2a%2FD?%7B%22D%22%3A%220x1%22%7D'
                 ' HTTP/1.1" 204 -\n')
    tag, line = C.last_defuse_line(f, prefix="g1")
    ok(tag == "g1a", "defuse: last row for prefix picked (got %s)" % tag)
    fields, trunc, _raw = C.parse_defuse(line)
    v = C.judge_defuse(fields, trunc)
    ok(trunc is False and fields.get("cleared") == 12,
       "defuse: JSON payload parsed exactly")
    ok(v["all_clear"] is True, "defuse: good row is ALL-CLEAR")
    ok(v["census"] == "null", "defuse: census null is informational")
    ok(v["checks"]["rt=c"] and v["checks"]["cleared>=3"] and
       v["checks"]["rbf=0"] and v["checks"]["r28after=0x0"] and
       v["checks"]["mapafter=0x0"] and v["checks"]["ds"],
       "defuse: every expected check passes")
    fb, ft, _ = C.parse_defuse(urllib.parse.unquote(_defuse_row("g1a", bad)))
    vb = C.judge_defuse(fb, ft)
    ok(vb["all_clear"] is False, "defuse: bad row is NOT-ALL-CLEAR")
    ok(not vb["checks"]["rt=c"] and not vb["checks"]["cleared>=3"] and
       not vb["checks"]["rbf=0"] and not vb["checks"]["r28after=0x0"],
       "defuse: each failing field is named")
    # truncated payload (page caps at 1600 chars): regex fallback, truncated
    cut = good[:good.find('"r28after"')]
    fc, tc, _ = C.parse_defuse(urllib.parse.unquote(_defuse_row("g1a", cut)))
    vc = C.judge_defuse(fc, tc)
    ok(tc is True and vc["all_clear"] is False,
       "defuse: truncated row is flagged, not passed")
    tag2, line2 = C.last_defuse_line(f)
    ok(tag2 == "g1a", "defuse: no prefix picks the newest /defuse row")
    tag3, line3 = C.last_defuse_line(f, prefix="zz")
    ok(line3 is None, "defuse: unknown prefix -> none")

    # the CLI prints the verdict and returns the right exit code
    fg = types.SimpleNamespace(ROOT=ROOT)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_defuse(fg, ["--data", os.path.dirname(f),
                               "--file", f, "--prefix", "g1"])
    ok(rc == 0 and "ALL-CLEAR" in buf.getvalue(),
       "defuse: CLI exits 0 on ALL-CLEAR")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_defuse(fg, ["--data", os.path.dirname(f), "--file", f,
                               "--prefix", "nope"])
    ok(rc == 1 and "DEFUSE none" in buf.getvalue(),
       "defuse: CLI exits 1 when no defuse row exists")


def test_defuse_nested(tmp):
    """The /pl/restored (ph:restored) and /rep2 wrapper shapes: fields under d."""
    good = {"ds": "0x10f234680", "rt": "c", "cleared": 12, "rbf": 0,
            "r28after": "0x0", "mapafter": "0x0", "census": None}
    f = os.path.join(tmp, "nested.log")
    restored = json.dumps({"ph": "restored", "d": good, "qn": 0, "docs": 4})
    rep2 = json.dumps({"census": {"res": "0x1", "eqR": 0, "badauth": 0},
                       "d": good, "docs": [{"i": 1}], "n": 4, "patched": 12})
    with open(f, "w") as fh:
        fh.write(_defuse_row("g5a", restored))
    fields, trunc, _raw = C.parse_defuse(
        urllib.parse.unquote(_defuse_row("g5a", restored)))
    v = C.judge_defuse(fields, trunc)
    ok(trunc is False and fields.get("cleared") == 12,
       "defuse: ph=restored payload reads the nested d fields")
    ok(v["all_clear"] is True,
       "defuse: nested ph=restored row is ALL-CLEAR")

    fields, trunc, _raw = C.parse_defuse(
        urllib.parse.unquote(_defuse_row("g5a", rep2)))
    v = C.judge_defuse(fields, trunc)
    ok(v["all_clear"] is True and v["census"] == "present",
       "defuse: /rep2 wrapper keeps the top-level census and nested d")

    # top-level shape is unchanged by the flattening
    flat = json.dumps(good)
    fields, trunc, _raw = C.parse_defuse(
        urllib.parse.unquote(_defuse_row("g5a", flat)))
    ok(C.judge_defuse(fields, trunc)["all_clear"] is True and
       fields.get("cleared") == 12,
       "defuse: flat top-level payload still parses")

    # truncated wrapper, but the nested d is complete: keep its fields
    cut = '{"ph":"restored","d":%s,"qn":0,"docs":' % json.dumps(good)
    fields, trunc, _raw = C.parse_defuse(
        urllib.parse.unquote(_defuse_row("g5a", cut)))
    v = C.judge_defuse(fields, trunc)
    ok(trunc is True and fields.get("cleared") == 12 and
       v["all_clear"] is True,
       "defuse: truncated wrapper still reads a complete nested d")

    # truncated wrapper with the census at the top level before d
    cut2 = ('{"census":null,"ph":"restored","d":{"ds":"0x10","rt":"c",'
            '"cleared":3,"rbf":0,"r28after":"0x0","mapafter":"0x0"')
    fields, trunc, _raw = C.parse_defuse(
        urllib.parse.unquote(_defuse_row("g5a", cut2)))
    ok(trunc is True and fields.get("census") == "null",
       "defuse: truncated wrapper keeps the top-level census")

    # the CLI judges the nested row all-clear (the Air g1797631649a case)
    fg = types.SimpleNamespace(ROOT=ROOT)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_defuse(fg, ["--data", tmp, "--file", f, "--prefix", "g5"])
    ok(rc == 0 and "ALL-CLEAR" in buf.getvalue() and
       "NOT-ALL-CLEAR" not in buf.getvalue(),
       "defuse: CLI exits 0 on the nested restored row")


# ----------------------------------------------------------------- status
def test_status(tmp):
    data = os.path.join(tmp, "statusdata")
    os.makedirs(os.path.join(data, "state"))
    os.makedirs(os.path.join(data, "runs", "g9a", "eval"))
    with open(os.path.join(data, "state", "pwn.pid"), "w") as fh:
        fh.write("%d\n" % os.getpid())
    R.BootLock(os.path.join(data, "state", "boot-lock.json")).write(
        "BOOT-Z", draw="0x123", evidence=["pf1a"])
    with open(os.path.join(data, "beacons.log"), "w") as fh:
        fh.write('127.0.0.1 "GET /beacon/g9a/drv/holdprobe?%7B%22alive%22%3A'
                 'true%2C%22t%22%3A820.3%7D HTTP/1.1" 204 -\n')
        fh.write('127.0.0.1 "GET /beacon/g9a/drv/cap?%7B%22D%22%3A%220x1%22'
                 '%7D HTTP/1.1" 204 -\n')
    open(os.path.join(data, "runs", "g9a", "eval", "ctl.sock"), "w").close()
    with open(os.path.join(data, "runs", "g9a", "gates.json"), "w") as fh:
        json.dump({"install_ok": True, "selftest_ok": True,
                   "phasec_ok": True, "all_ok": True}, fh)
    rep = C.status_report(data)
    ok(rep["pwn_pid"] == os.getpid() and rep["pwn_alive"] is True,
       "status: pwn pid alive from state/pwn.pid")
    ok(rep["lock"]["session"] == "BOOT-Z", "status: boot lock read")
    ok(rep["hold"]["tag"] == "g9a" and '"alive":true' in rep["hold"]["payload"],
       "status: last holdprobe row decoded")
    ok(rep["cap"]["tag"] == "g9a" and '"D":"0x1"' in rep["cap"]["payload"],
       "status: last cap row decoded")
    ok(rep["eval_sock"] and rep["eval_sock"].endswith("g9a/eval/ctl.sock"),
       "status: eval socket found")
    ok(rep["newest_run"] == "g9a", "status: newest run dir named")
    ok(rep["gates"] and rep["gates"].get("all_ok") is True,
       "status: gated install/selftest/phasec evidence is surfaced")
    fg = types.SimpleNamespace(ROOT=ROOT)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_status(fg, ["--data", data])
    ok(rc == 0 and "hold probe:" in buf.getvalue() and
       "boot lock:" in buf.getvalue(), "status: CLI renders the report")


# ---------------------------------------------------------------- dispatch
def test_help_and_dispatch():
    fg = importlib.import_module("pwn_foreground")
    h = fg.build_parser().format_help()
    for name in C.SUBCOMMANDS:
        ok(name in h, "help: subcommand %s listed" % name)
    ok("preflight" in h and "go" in h, "help: the one-command path is named")
    import argparse
    p = C._add_gate_opts(argparse.ArgumentParser())
    ns = p.parse_args([])
    ok(ns.confirm_probes == 2 and ns.settle == 20.0,
       "G1: default preflight policy is confirm_probes=2 settle=20")
    ok(P.DEFAULT_CONFIRM_PROBES == 2 and P.GATE_SETTLE_S == 20.0,
       "G1: preflight module defaults are 2 / 20 s")
    # cmd_go must no longer accept --retry
    src = open(os.path.join(ROOT, "pwn_cli.py"), encoding="utf-8").read()
    ok("--retry" not in src and "W18_RETRY" not in src,
       "retry: --retry/W18_RETRY removed from pwn_cli.py")
    ok("W18_RETRY" not in open(os.path.join(ROOT, "pwn_foreground.py"),
                               encoding="utf-8").read() and
       "W18_RETRY" not in open(os.path.join(ROOT, "pwn_driver.py"),
                               encoding="utf-8").read() and
       "W18_RETRY" not in open(os.path.join(ROOT, "pwn_preflight.py"),
                               encoding="utf-8").read(),
       "retry: W18_RETRY removed from foreground/driver/preflight")
    page = open(os.path.join(ROOT, "w18-gcquiet4-gck-quiet2-pq.html"),
                encoding="utf-8").read()
    ok("c43try-" not in page and "q.get('retry')" not in page and
       "location.reload" not in page,
       "retry: page-level retry/self-reload removed from w18 page")
    ok("beacon(RUNID+'/nofake'" in page and
       "beacon(RUNID+'/done',JSON.stringify({err:'no-fake'}))" in page and
       "window.__done=true" in page,
       "retry: nofake directly emits nofake + done err:no-fake")
    restore_path = os.path.join(ROOT, "tools", "wznext", "restore.sh")
    if os.path.exists(restore_path):
        restore = open(restore_path, encoding="utf-8").read()
        ok("--confirm-probes 2" in restore and
           "--confirm-probes 1" not in restore,
           "G1: restore wrapper keeps confirm-probes 2 (never 1)")
    else:
        print("SKIP  G1: restore wrapper (tools/wznext/restore.sh not shipped)")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = C.main(["bogus"], fg=fg)
    ok(rc == 2 and "unknown subcommand" in err.getvalue(),
       "dispatch: unknown subcommand is a clean rc=2")
    for sub in C.SUBCOMMANDS:
        name = "status" if sub == "hold" else sub.replace("-", "_")
        p = getattr(C, "cmd_" + name)
        ok(callable(p), "dispatch: handler for %s exists" % sub)
    ok("recover" in C.SUBCOMMANDS and "holdcheck" in C.SUBCOMMANDS and
       "deploy-check" in C.SUBCOMMANDS,
       "help: recovery/holdcheck/deploy-check subcommands registered")
    # Bare `./pwn` must dispatch to recover, never the stale-pinned legacy
    # foreground campaign.
    seen = []
    orig_cli_main = C.main
    def fake_cli_main(argv, fg=None):
        seen.append((list(argv), fg))
        return 77
    C.main = fake_cli_main
    try:
        rc = fg.main([])
        ok(rc == 77 and seen and seen[0][0] == ["recover"] and
           seen[0][1] is fg,
           "dispatch: bare ./pwn defaults to recover (no legacy boot pin)")
        seen[:] = []
        rc = fg.main(["recover", "--dry-run"])
        ok(rc == 77 and seen and seen[0][0] == ["recover", "--dry-run"],
           "dispatch: explicit recover still passes through")
    finally:
        C.main = orig_cli_main


# --------------------------------------------------- beacon tail / tags
def test_beacon_tail_and_tags(tmp):
    data = os.path.join(tmp, "taildata")
    os.makedirs(os.path.join(data, "runs"))
    bcn = os.path.join(data, "beacons.log")
    open(bcn, "w").close()
    row1 = ('127.0.0.1 /beacon/t1a/pl/install?{"ret":true} 204 -\n')
    tail = P.BeaconTail(bcn, start_at_end=True)
    ok(tail.read("t1a") == [], "tail: starts at EOF for a fresh tag")
    with open(bcn, "a") as fh:
        fh.write(row1)
    evs = tail.read("t1a")
    ok(len(evs) == 1 and evs[0]["stage"] == "pl/install" and
       evs[0]["payload"].get("ret") is True,
       "tail: incremental read parses JSON payload without full scan")
    with open(bcn, "a") as fh:
        fh.write("127.0.0.1 /beacon/t1a/D?{\"D\":\"0x1\"}")  # torn line
    ok(tail.read("t1a") == [], "tail: incomplete line waits for newline")
    with open(bcn, "a") as fh:
        fh.write("\n")
    evs = tail.read("t1a")
    ok(len(evs) == 1 and evs[0]["stage"] == "D",
       "tail: torn line is consumed whole once newline arrives")
    # rotation: replace with a new inode
    tmpf = bcn + ".new"
    with open(tmpf, "w") as fh:
        fh.write("127.0.0.1 /beacon/t1a/pool?{\"b\":1} 204 -\n")
    os.replace(tmpf, bcn)
    evs = tail.read("t1a")
    ok(len(evs) == 1 and evs[0]["stage"] == "pool",
       "tail: replaced/rotated file restarts at offset 0")
    # truncation (shorter than the old offset)
    with open(bcn, "w") as fh:
        fh.write("127.0.0.1 /beacon/t1a/D?{} 204 -\n")
    evs = tail.read("t1a")
    ok(len(evs) == 1 and evs[0]["stage"] == "D",
       "tail: truncated file restarts at offset 0")
    # active tags / duplicate detection
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    with open(bcn, "a") as fh:
        fh.write("%s 127.0.0.1 /beacon/old1a/pool?{\"b\":1} 204 -\n" % stamp)
    with open(os.path.join(data, "w18-events.jsonl"), "a") as fh:
        fh.write(json.dumps({"ts": stamp, "kind": "req",
                             "path": "/w18-gcquiet4-gck-quiet2-pq.html",
                             "tag": "new2a"}) + "\n")
        fh.write(json.dumps({"ts": stamp, "kind": "fq", "tag": "fqonly9a",
                             "epoch": 123.0, "verified": True}) + "\n")
    with open(bcn, "a") as fh:
        fh.write("%s 127.0.0.1 /beacon/nc%%2Fdone?23 204 -\n" % stamp)
    ev_nc = P.parse_beacon_line(
        "%s 127.0.0.1 /beacon/nc%%2Fdone?23 204 -" % stamp)
    ok(ev_nc and ev_nc.get("tag") == "nc" and
       ev_nc.get("stage") == "nc/done",
       "beacons: shared nc beacon keeps nc/done stage")
    tags = P.active_tags(data, now=now, window_s=60)
    ok("old1a" in tags and "new2a" in tags and "nc" not in tags,
       "tags: active_tags sees recent beacon and event tags, ignores shared "
       "glue tag nc")
    ok("fqonly9a" not in tags,
       "tags: active_tags ignores kind=fq epoch rows (no DUPLICATE_TAG "
       "livelock from FQ bookkeeping)")
    ok(P.active_tags(data, now=now, window_s=60, since=now + 1) == [],
       "tags: activity before the verified FQ epoch is stale residue, not "
       "a competing active tag")
    tail2 = P.BeaconTail(bcn, start_at_end=True)
    with open(bcn, "a") as fh:
        fh.write("%s 127.0.0.1 /beacon/nc%%2Fdone?23 204 -\n" % stamp)
        fh.write("%s 127.0.0.1 /beacon/other9a/pool?{} 204 -\n" % stamp)
    evs2 = tail2.read("t1a", extra_tags=("nc",))
    ok(len(evs2) == 1 and evs2[0].get("tag") == "nc" and
       evs2[0].get("stage") == "nc/done",
       "tail: extra_tags includes nc glue rows while still filtering foreign "
       "page tags")
    ok(not hasattr(P, "tag_used"),
       "tags: full-history tag_used scan removed")
    # regression: multi-MB tail seek landing mid-row must not treat a
    # truncated/untimestamped fragment as unconditionally active.
    reg = os.path.join(data, "reg")
    os.makedirs(reg, exist_ok=True)
    bpath = os.path.join(reg, "beacons.log")
    partial_line = b'x' * 500 + b' /beacon/frag9a/pool?{"b":1} ' + b'A' * 500 + b"\n"
    suffix_len = 2 * 1024 * 1024 - 600
    with open(bpath, "wb") as fh:
        fh.write(partial_line)
        fh.write(b"z" * suffix_len + b"\n")
        fh.write(("127.0.0.1 /beacon/nots1a/pool?{} 204 -\n").encode())
        fh.write(("%s 127.0.0.1 /beacon/recent1a/pool?{} 204 -\n"
                  % stamp).encode())
        old_stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                  time.gmtime(now - 7200))
        fh.write(("%s 127.0.0.1 /beacon/stale1a/pool?{} 204 -\n"
                  % old_stamp).encode())
    rtags = P.active_tags(reg, now=now, window_s=60)
    ok("recent1a" in rtags, "tags: tail-seek regression finds recent tag")
    ok("frag9a" not in rtags and "nots1a" not in rtags
       and "stale1a" not in rtags,
       "tags: truncated/untimestamped/stale rows are not active")


# --------------------------------------------------------- attach probe
class _AttachBk(object):
    def __init__(self, beacons, rows, boot="BOOT-A"):
        self.beacons = beacons
        self.rows = rows
        self.boot = boot
        self.opened = []
        self.clean = []
        self.epochs = {}
        self.reboots = 0

    async def bk_boot_id(self):
        return self.boot

    async def bk_clean_start(self, tag, run=None, hold_released=False):
        self.clean.append(tag)
        ep = 1000.0 + len(self.clean)
        self.epochs[tag] = ep
        return {"ok": True, "verified": True, "tag": tag,
                "verdict": "VERIFIED", "epoch": ep,
                "safari_pids": ["100"], "webcontent_pids": []}

    async def bk_open_url(self, url, run=None):
        self.opened.append(url)
        tag = B.tag_of_url(url)
        with open(self.beacons, "a") as fh:
            for stage, payload in self.rows(tag):
                fh.write("127.0.0.1 /beacon/%s/%s?%s 204 -\n"
                         % (tag, stage, json.dumps(payload)))
        return {"ok": True, "mode": "fake", "seen": True,
                "verdict": "VERIFIED", "verified": True, "detail": ""}

    async def bk_reboot(self):
        self.reboots += 1
        return (0, "", "")


import pwn_backend_air as B  # noqa: E402


def test_attach_probe_no_child(tmp):
    data = os.path.join(tmp, "attachdata")
    os.makedirs(os.path.join(data, "state"))
    os.makedirs(os.path.join(data, "runs"))
    open(os.path.join(data, "beacons.log"), "w").close()
    cfg = fake_cfg(tmp)
    cfg.data = data
    cfg.state = os.path.join(data, "state")
    cfg.runs = os.path.join(data, "runs")
    cfg.attach_server = "https://example.test:8443"
    cfg.crash_base = os.path.join(cfg.state, "crash-baseline.txt")
    cfg.page = "w18-gcquiet4-gck-quiet2-pq.html"
    cfg.extra = ""
    cfg.http = False
    cfg.port = 8443
    alloc = P.TagAllocator(data, seed=1200)
    bk = _AttachBk(os.path.join(data, "beacons.log"),
                   lambda tag: [("probeD", {"D": "0x123"})])
    old_exec = asyncio.create_subprocess_exec

    async def forbidden(*a, **k):
        raise AssertionError("attach probe spawned a child process")
    asyncio.create_subprocess_exec = forbidden
    try:
        res = asyncio.run(P.run_probe_attach(
            cfg, FakeSink(), alloc, extra="probe=1&skippool=1",
            timeout=5, attach_base=cfg.attach_server, bk=bk,
            sleep=lambda t: asyncio.sleep(0), early_death_s=15,
            now_fn=lambda: 1000.0, poll_s=0.01))
    finally:
        asyncio.create_subprocess_exec = old_exec
    ok(res["verdict"] == "GOOD" and res["mode"] == "attach",
       "attach: probe uses persistent server, no child spawned")
    ok(bk.opened and bk.opened[0].startswith(
        "https://example.test:8443/r/pf1200a?"),
       "attach: probe URL is <base>/r/<fresh-tag>?levers")
    ok(alloc.alloc() == "pf1201", "attach: probe tag comes from TagAllocator")

    # BAD-DRAW path
    alloc2 = P.TagAllocator(data, seed=1300)
    bk2 = _AttachBk(os.path.join(data, "beacons.log"),
                    lambda tag: [("probeD", {"D": "0x0"})])
    res2 = asyncio.run(P.run_probe_attach(
        cfg, FakeSink(), alloc2, extra="probe=1&skippool=1", timeout=5,
        attach_base=cfg.attach_server, bk=bk2,
        sleep=lambda t: asyncio.sleep(0), now_fn=lambda: 1000.0))
    ok(res2["verdict"] == "BAD-DRAW", "attach: D=0x0 probe is BAD-DRAW")

    # early death: s1built with no setup stops fast (<15s simulated)
    clock = [1000.0]

    async def fake_sleep(dt):
        clock[0] += dt
    alloc3 = P.TagAllocator(data, seed=1400)
    bk3 = _AttachBk(os.path.join(data, "beacons.log"),
                    lambda tag: [("s1built", {"bytes": 1})])
    res3 = asyncio.run(P.run_probe_attach(
        cfg, FakeSink(), alloc3, extra="probe=1&skippool=1", timeout=420,
        attach_base=cfg.attach_server, bk=bk3, sleep=fake_sleep,
        early_death_s=15, now_fn=lambda: clock[0], poll_s=5))
    ok(res3["verdict"] == "UNKNOWN" and
       "early-death" in (res3.get("reason") or ""),
       "attach: s1built without setup is early-death, not a 420s wait")
    ok(clock[0] - 1000.0 < 30.0,
       "attach: early-death probe returns in <30s simulated")


# ------------------------------------------------------- boot lock/reroll
def test_boot_lock_and_reroll(tmp):
    cfg = fake_cfg(os.path.join(tmp, "lk"))
    os.makedirs(cfg.data, exist_ok=True)
    R.BootLock(R.lock_path(cfg)).write("BOOT-A", draw="0x111",
                                       evidence=["pf1a"])
    st = R.boot_lock_state(cfg, "BOOT-A")
    ok(st["state"] == "locked-good" and st["matched"] and st["blocked"],
       "lock: matching GOOD boot lock state is reported (reboot guard)")
    st2 = R.boot_lock_state(cfg, "BOOT-B")
    ok(st2["state"] == "stale" and not st2["blocked"],
       "lock: lock for another boot is stale, not blocking")
    st3 = R.boot_lock_state(cfg, "")
    ok(st3["state"] == "locked-unreadable" and st3["blocked"],
       "lock: unreadable boot under GOOD lock refuses blind reboot")

    class NoRebootBk(object):
        def __init__(self):
            self.reboots = 0

        async def bk_boot_id(self):
            return "BOOT-A"

        async def bk_reboot(self):
            self.reboots += 1
            return (0, "", "")
    bk = NoRebootBk()
    res = asyncio.run(R.reroll_once(cfg, FakeSink(), bk=bk))
    ok(res.get("ok") is False and "locked GOOD" in res.get("reason", ""),
       "reroll: matching locked GOOD boot refuses reboot")
    ok(bk.reboots == 0, "reroll: no device reboot command was issued")
    dry = asyncio.run(R.reroll_once(cfg, FakeSink(), bk=bk, dry_run=True))
    ok(dry.get("dry_run") is True and "diagnostics" in " ".join(dry["cmd"]),
       "reroll: dry-run prints the iPhone-only plan and touches nothing")


# ----------------------------------------------------------- hold proof
def _beacon_line(tag, stage, payload):
    return ("127.0.0.1 /beacon/%s/%s?%s 204 -\n"
            % (tag, stage, json.dumps(payload)))


def _write_hold_beacons(path, tag, include=("gates", "restored", "nc",
                                            "defuse", "budget", "sum")):
    with open(path, "w") as fh:
        fh.write(_beacon_line(tag, "pool", {"b": 1}))
        fh.write(_beacon_line(tag, "D", {"D": "0x123"}))
        if "gates" in include:
            fh.write(_beacon_line(tag, "aftrigger", {"fired": True}))
            fh.write(_beacon_line(tag, "pl/install", {"ret": True}))
            fh.write(_beacon_line(tag, "pl/selftest", {"ok": True}))
            fh.write(_beacon_line(tag, "pl/phasec", {"ok": True}))
        if "restored" in include:
            fh.write(_beacon_line(tag, "pl/restored", {"ph": "restored"}))
        if "nc" in include:
            fh.write(_beacon_line(tag, "nc/done", {"ok": True}))
        if "defuse" in include:
            fh.write(_beacon_line(tag, "defuse", {
                "ds": "0x10", "rt": "c", "cleared": 5, "rbf": 0,
                "r28after": "0x0", "mapafter": "0x0", "census": None}))
        if "budget" in include:
            fh.write(_beacon_line(tag, "budget", {"pops": 2}))
        if "sum" in include:
            fh.write(_beacon_line(tag, "sum", {"ok": True}))


def test_hold_proof_and_marker(tmp):
    data = os.path.join(tmp, "proofdata")
    os.makedirs(os.path.join(data, "state"))
    os.makedirs(os.path.join(data, "runs", "g1a"))
    bcn = os.path.join(data, "beacons.log")
    _write_hold_beacons(bcn, "g1a")
    proof = C.hold_verify_tag(data, "g1a", now=1000.0)
    ok(proof["ok"] and proof["script_verified"] and
       not proof["eval_verified"] and
       proof["verified_level"] == "script-verified",
       "proof: complete script evidence passes as script-verified")
    ok("window_sys" in proof["unverified"] and
       "halfboard" in proof["unverified"],
       "proof: missing eval is explicitly listed as unverified, never claimed")
    ok(C.hold_write_marker(data, proof, url="https://x/r/g1a",
                           boot="BOOT-A"),
       "proof: marker writes only for a passing proof")
    mk = C.hold_read_marker(data)
    ok(mk and mk["tag"] == "g1a" and mk["script_verified"] is True and
       mk["eval_verified"] is False,
       "proof: structured marker carries level/tag/boot/checks")
    C.hold_remove_marker(data)
    ok(C.hold_read_marker(data) is None, "proof: stale marker removal works")

    # fail closed: missing defuse/restored/nc
    data2 = os.path.join(tmp, "proofdata2")
    os.makedirs(os.path.join(data2, "state"))
    os.makedirs(os.path.join(data2, "runs", "g2a"))
    _write_hold_beacons(os.path.join(data2, "beacons.log"), "g2a",
                        include=("gates", "restored", "sum"))
    bad = C.hold_verify_tag(data2, "g2a")
    ok(bad["ok"] is False and not bad["script_verified"] and
       "defuse_all_clear" in bad["missing"] and
       "nc_done" in bad["missing"],
       "proof: missing defuse/nc fails closed and names the gap")
    ok(C.hold_write_marker(data2, bad) is False and
       C.hold_read_marker(data2) is None,
       "proof: no marker is written for an incomplete proof")

    # realistic nc/done is tag `nc`, included only after this tag's first row
    data3 = os.path.join(tmp, "proofdata3")
    os.makedirs(os.path.join(data3, "state"))
    os.makedirs(os.path.join(data3, "runs", "g3a"))
    bcn3 = os.path.join(data3, "beacons.log")
    with open(bcn3, "w") as fh:
        fh.write("2026-12-23T19:00:00Z 127.0.0.1 /beacon/nc%2Fdone?23 "
                 "204 -\n")
        fh.write("2026-12-23T20:00:00Z 127.0.0.1 /beacon/g3a/pool?%7B%22b%22"
                 "%3A1%7D 204 -\n")
        for st, pl in (("D", {"D": "0x123"}),
                       ("aftrigger", {"fired": True}),
                       ("pl/install", {"ret": True}),
                       ("pl/selftest", {"ok": True}),
                       ("pl/phasec", {"ok": True}),
                       ("pl/restored", {"ph": "restored"}),
                       ("defuse", {"ds": "0x1", "rt": "c", "cleared": 4,
                                   "rbf": 0, "r28after": "0x0",
                                   "mapafter": "0x0"}),
                       ("budget", {"pops": 1}),
                       ("sum", {"ok": True})):
            fh.write("2026-12-23T20:00:01Z 127.0.0.1 /beacon/g3a/%s?%s "
                     "204 -\n" % (st, json.dumps(pl)))
    stale = C.hold_verify_tag(data3, "g3a")
    ok(stale["ok"] is False and "nc_done" in stale["missing"],
       "proof: stale nc/done before the tag's first row is excluded")
    with open(bcn3, "a") as fh:
        fh.write("2026-12-23T20:00:02Z 127.0.0.1 /beacon/nc%2Fdone?23 "
                 "204 -\n")
    fresh = C.hold_verify_tag(data3, "g3a")
    ok(fresh["ok"] and fresh["checks"].get("nc_done") is True,
       "proof: nc-tagged nc/done after tag start satisfies nc_done")

    # eval-verified vs eval fail
    good_eval = {"sys": "object", "sysKeys": 3, "pgS": "0x10",
                 "chainCompleted": True, "anchor": "x", "connState": "y",
                 "halfHash": "0xabc"}
    pe = C.hold_verify_tag(data, "g1a", eval_fn=lambda t: good_eval)
    ok(pe["ok"] and pe["eval_verified"] and
       pe["verified_level"] == "eval-verified",
       "proof: read-only eval result promotes to eval-verified")
    bad_eval = dict(good_eval, pgS="0x0")
    pb = C.hold_verify_tag(data, "g1a", eval_fn=lambda t: bad_eval)
    ok(pb["ok"] is False and not pb["eval_verified"],
       "proof: eval failure fails closed even with script evidence")
    pr = C.hold_verify_tag(data, "g1a", require_eval=True)
    ok(pr["ok"] is False, "proof: require_eval without eval fails closed")

    fg = types.SimpleNamespace(ROOT=ROOT)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_holdcheck(fg, ["--data", data, "--tag", "g1a",
                                  "--json"])
    ok(rc == 0 and '"script_verified": true' in buf.getvalue(),
       "holdcheck CLI: passes with script evidence and prints JSON")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_holdcheck(fg, ["--data", data2, "--tag", "g2a"])
    ok(rc == 1 and "HOLDCHECK" in buf.getvalue() and
       "missing:" in buf.getvalue(),
       "holdcheck CLI: missing evidence exits 1")
    ok("location.reload" not in C.RECOVERY_EVAL_EXPR and
       "assign" not in C.RECOVERY_EVAL_EXPR,
       "holdcheck: eval expression is read-only (no reload/mutation)")

    # A later same-tag reload/no-fake run must invalidate the old hold proof
    # (the stale-marker incident): only the trailing document run counts.
    data4 = os.path.join(tmp, "proofdata4")
    os.makedirs(os.path.join(data4, "state"))
    os.makedirs(os.path.join(data4, "runs", "g4a"))
    bcn4 = os.path.join(data4, "beacons.log")
    _write_hold_beacons(bcn4, "g4a")
    with open(bcn4, "a") as fh:
        fh.write("2026-12-23T23:22:10Z 127.0.0.1 /beacon/g4a/probe?%7B%7D "
                 "204 -\n")
        fh.write("2026-12-23T23:25:56Z 127.0.0.1 /beacon/g4a/nofake?"
                 "%7B%22mism%22%3A0%7D 204 -\n")
        fh.write("2026-12-23T23:25:56Z 127.0.0.1 /beacon/g4a/done?"
                 "%7B%22err%22%3A%22no-fake%22%7D 204 -\n")
    stale_after_reload = C.hold_verify_tag(data4, "g4a")
    ok(stale_after_reload["ok"] is False and
       not stale_after_reload["script_verified"] and
       "gate_install" in stale_after_reload["missing"],
       "proof: post-HOLD_OK page reload/nofake invalidates stale proof")


# ----------------------------------------------------- recovery state machine
class _Clock(object):
    def __init__(self, t0=1000.0):
        self.t = float(t0)
        self.script = []
        self.i = 0

    def now(self):
        return self.t

    async def sleep(self, dt):
        self.t += float(dt)
        self.flush()

    def flush(self):
        while self.i < len(self.script) and \
                self.script[self.i][0] <= self.t:
            _t, fn = self.script[self.i]
            self.i += 1
            fn()


class _RecBk(object):
    def __init__(self, boot="BOOT-A"):
        self.boot = boot
        self.opened = []
        self.fq = []
        self.clean_starts = []
        self.reboots = 0
        self.crash_list = []

    async def bk_boot_id(self):
        return self.boot

    async def bk_open_url(self, url, run=None):
        self.opened.append(url)
        return {"ok": True, "verdict": "VERIFIED", "verified": True,
                "seen": True}

    async def bk_clean_start(self, tag, run=None, hold_released=False):
        # Keep legacy `fq` bookkeeping for restore-only assertions while
        # clean_starts records every mandatory pre-open clean start.
        self.clean_starts.append(tag)
        if self.opened:
            self.fq.append(tag)
        return {"ok": True, "verified": True, "tag": tag,
                "verdict": "VERIFIED",
                "epoch": 1000.0 + 0.001 * len(self.clean_starts),
                "safari_pids": ["1"], "webcontent_pids": []}

    async def bk_fresh(self, tag, run):
        self.fq.append(tag)
        return ("1", "1", "1", "1")

    async def bk_reboot(self):
        self.reboots += 1
        return (0, "", "")

    async def bk_crash_ls(self, out_path):
        with open(out_path, "w") as fh:
            for nm in self.crash_list:
                fh.write("/crash/%s\n" % nm)
        return 0

    async def bk_crash_pull(self, out_dir, match):
        import re as _re
        for nm in self.crash_list:
            if _re.match(match, nm):
                os.makedirs(out_dir, exist_ok=True)
                with open(os.path.join(out_dir, nm), "w") as fh:
                    fh.write("fake ips\n")
                return True
        return False


def _ok_gate_result(tag="pf-gate", d="0x111", boot="BOOT-A"):
    return {"verdict": "GOOD", "d": d, "tag": tag, "boot": boot,
            "history": [{"tag": tag, "verdict": "GOOD", "d": d,
                         "boot": boot}],
            "confirms": [d], "confirm_probes": 1, "rerolls": 0,
            "stop": False, "reason": "", "locked": True,
            "lock_conflict": False, "lock_invalidated": False,
            "unstable": False}


async def _ok_gate():
    return _ok_gate_result()


async def _ok_revalidate():
    return _ok_gate_result(tag="pf-reval")


def _new_runner(cfg, sink, opts, deps=None):
    """RecoveryRunner with deterministic default probe stubs for old tests.

    Production uses the real empirical probeD path; new revalidation tests
    override gate_fn/revalidate_fn/probe_fn explicitly.
    """
    deps = dict(deps or {})
    if deps.get("gate_fn") is None:
        deps["gate_fn"] = _ok_gate
    if deps.get("revalidate_fn") is None:
        deps["revalidate_fn"] = _ok_revalidate
    return C.RecoveryRunner(cfg, sink, opts, deps=deps)


def _rec_cfg(tmp, boot="BOOT-A", lock=True, lock_boot=None):
    data = os.path.join(tmp, "data")
    for d in (os.path.join(data, "state"), os.path.join(data, "runs")):
        os.makedirs(d, exist_ok=True)
    open(os.path.join(data, "beacons.log"), "a").close()
    open(os.path.join(data, "w18-events.jsonl"), "a").close()
    cfg = types.SimpleNamespace(
        data=data, state=os.path.join(data, "state"),
        runs=os.path.join(data, "runs"), root=ROOT, udid="UDID-TEST",
        pmd="pmd", page="w18-gcquiet4-gck-quiet2-pq.html",
        crash_base=os.path.join(data, "state", "crash-baseline.txt"),
        attach_server="https://example.test:8443", extra="", http=False,
        port=8443)
    if lock:
        R.BootLock(R.lock_path(cfg)).write(lock_boot or boot, draw="0x111",
                                           evidence=["pf1a"])
    return cfg


def _rec_opts(**over):
    d = dict(max_passes=1, poll_s=1.0, no_pool_s=10.0, load1_s=20.0,
             fired_s=30.0, restore_s=20.0, early_death_s=15.0,
             s1built_pool_grace_s=0.0,
             no_progress_s=1000.0, pass_timeout_s=100.0,
             proof_timeout_s=10.0, backoff_s=0.0, boot_check_s=100.0,
             active_window_s=1800.0, attach_base="https://example.test:8443",
             tag_base="gh", seed=1000, skip_boot_gate=False,
             skip_health=True, json=True, dry_run=False, verify_only=False,
             clear_hold=False,
             pre_open_settle_s=0.0, no_pre_open=False)
    d.update(over)
    return types.SimpleNamespace(**d)


def _run_rec(tmp, script, boot="BOOT-A", lock=True, lock_boot=None,
             opts_over=None, deps_over=None, bk=None):
    cfg = _rec_cfg(tmp, boot=boot, lock=lock, lock_boot=lock_boot)
    clock = _Clock()
    bk = bk or _RecBk(boot)
    clock.script = list(script)
    opts = _rec_opts(**(opts_over or {}))
    deps = {"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
            "health_fn": lambda b: {"ok": True}}
    deps.update(deps_over or {})
    runner = _new_runner(cfg, FakeSink(), opts, deps=deps)
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1] if runner.pass_records else None
    return rc, runner, rec, clock, bk, cfg


def _emit_fn(cfg, tag):
    def emit(stage, payload):
        with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
            fh.write(_beacon_line(tag, stage, payload))
    return emit


def _append_hop(cfg, tag, ts="1970-01-01T00:16:40.000Z"):
    with open(os.path.join(cfg.data, "w18-events.jsonl"), "a") as fh:
        fh.write(json.dumps({
            "ts": ts, "kind": "req", "path": "/r/" + tag, "tag": tag,
            "q": {"u": tag}, "method": "GET", "status": 302}) + "\n")


def _get_fn(cfg, tag):
    state = {"hop": False}

    def get():
        if not state["hop"]:
            state["hop"] = True
            _append_hop(cfg, tag)
        with open(os.path.join(cfg.data, "w18-events.jsonl"), "a") as fh:
            fh.write(json.dumps({
                "ts": "1970-01-01T00:16:40.000Z", "kind": "req",
                "path": "/w18-gcquiet4-gck-quiet2-pq.html", "tag": tag,
                "q": {"u": tag}, "method": "GET",
                "status": 200}) + "\n")
    return get


def test_recovery_hold_and_proof(tmp):
    script = []
    holder = {}

    def setup(cfg):
        tag = "gh1000a"
        emit = _emit_fn(cfg, tag)
        get = _get_fn(cfg, tag)

        def emit_nc(stage, payload):
            with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
                fh.write(_beacon_line("nc", stage, payload))

        holder.update(emit=emit, get=get, emit_nc=emit_nc)
        return [
            (1001.0, lambda: (get(), emit("pool", {"b": 1}),
                              emit_nc("st", "probe"))),
            (1002.0, lambda: emit("D", {"D": "0x1"})),
            (1003.0, lambda: (emit("aftrigger", {"fired": True}),
                              emit("pl/install", {"ret": True}),
                              emit("pl/selftest", {"ok": True}),
                              emit("pl/phasec", {"ok": True}))),
            (1004.0, lambda: (emit("pl/restored", {"ph": "restored"}),
                              emit_nc("done", 23),
                              emit("defuse", {"ds": "0x1", "rt": "c",
                                              "cleared": 4, "rbf": 0,
                                              "r28after": "0x0",
                                              "mapafter": "0x0",
                                              "census": None}),
                              emit("budget", {"pops": 1}),
                              emit("sum", {"ok": True}))),
        ]
    # build script after cfg exists: use a two-phase run via deps open_fn
    cfg = _rec_cfg(tmp, boot="BOOT-A")
    # regression: historical tag-empty GET rows must not look like reloads
    with open(os.path.join(cfg.data, "w18-events.jsonl"), "a") as fh:
        fh.write(json.dumps({
            "ts": "2026-12-14T09:53:23.515Z", "kind": "req",
            "path": "/w18-gcquiet4-gck-quiet2-pq.html", "tag": "",
            "status": 200}) + "\n")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    script2 = setup(cfg)
    clock.script = script2
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rc == 0 and rec["verdict"] == "HOLD_OK",
       "recover: full pass reaches HOLD_OK")
    ok(rec["proof"]["script_verified"] and
       rec["proof"]["verified_level"] == "script-verified",
       "recover: HOLD_OK requires the full hold proof")
    mk = C.hold_read_marker(cfg.data)
    ok(mk and mk["tag"] == "gh1000a" and mk["verified_level"] ==
       "script-verified" and mk["script_verified"] is True,
       "recover: structured marker written after proof")
    ok(os.path.isfile(os.path.join(cfg.state, C.RECOVERY_STATE_NAME)),
       "recover: structured state JSON written")
    ok(os.path.isfile(os.path.join(cfg.state, C.RECOVERY_PASSES_NAME)),
       "recover: per-pass JSONL ledger written")
    ok(bk.opened and
       bk.opened[0] == "https://example.test:8443/r/gh1000a?hdprobe=1",
       "recover: default attach URL is /r/<tag>?hdprobe=1 (canonical levers "
       "come from server defaults; high-D probe default on)")
    ok("nc" not in rec.get("proof", {}).get("missing", []) and
       rec["proof"]["checks"].get("nc_done") is True,
       "recover: nc-tagged glue beacon (nc/done) satisfies hold proof and "
       "does not trip the duplicate-tag guard")
    ok(bk.fq == [], "recover: no FQ restore on a normal pass")


def test_recovery_fail_fast_cases(tmp):
    # D=0x0 fast fail
    cfg = _rec_cfg(os.path.join(tmp, "d0"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    emit = _emit_fn(cfg, "gh1000a")
    clock.script = [
        (1001.0, lambda: emit("pool", {"b": 1})),
        (1002.0, lambda: emit("D", {"D": "0x0"})),
    ]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rec["verdict"] == "D_ZERO" and rec["elapsed_s"] < 30.0 and
       rc == C.EXIT_RETRIES_EXHAUSTED,
       "recover: D=0x0 fails fast (<30s simulated), bounded exit")
    ok(C.hold_read_marker(cfg.data) is None,
       "recover: D=0x0 writes no hold marker")
    an = rec.get("anomaly_dir")
    ok(an and os.path.isfile(os.path.join(an, "pass.json")) and
       os.path.isfile(os.path.join(an, "last_beacons.txt")) and
       os.path.isfile(os.path.join(an, "state.json")),
       "recover: terminal anomaly writes compact evidence bundle")

    # RELOAD detection (second top-level GET)
    cfg2 = _rec_cfg(os.path.join(tmp, "reload"), boot="BOOT-A")
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-A")
    emit2 = _emit_fn(cfg2, "gh1000a")
    get2 = _get_fn(cfg2, "gh1000a")
    clock2.script = [
        (1001.0, lambda: (get2(), emit2("pool", {"b": 1}))),
        (1002.0, lambda: get2()),
    ]
    runner2 = _new_runner(
        cfg2, FakeSink(), _rec_opts(),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "health_fn": lambda b: {"ok": True}})
    rc2 = asyncio.run(runner2.run())
    rec2 = runner2.pass_records[-1]
    ok(rec2["verdict"] == "RELOAD" and rec2["elapsed_s"] < 30.0 and
       bk2.fq == [],
       "recover: page reload/new GET fails fast, never FQ-reloads")
    ok(rc2 == C.EXIT_RETRIES_EXHAUSTED,
       "recover: reload is a bounded failed pass")

    # EARLY_DEATH: s1built without setup
    cfg3 = _rec_cfg(os.path.join(tmp, "early"), boot="BOOT-A")
    clock3 = _Clock()
    bk3 = _RecBk("BOOT-A")
    emit3 = _emit_fn(cfg3, "gh1000a")
    clock3.script = [(1001.0, lambda: emit3("s1built", {"bytes": 1}))]
    runner3 = _new_runner(
        cfg3, FakeSink(), _rec_opts(early_death_s=15.0, no_pool_s=100.0),
        deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
              "health_fn": lambda b: {"ok": True}})
    rc3 = asyncio.run(runner3.run())
    rec3 = runner3.pass_records[-1]
    ok(rec3["verdict"] == "EARLY_DEATH" and rec3["elapsed_s"] < 30.0,
       "recover: s1built without setup is EARLY_DEATH, not a long wait")

    # regression: normal Air s1built -> pool gap (~24s) must not trip
    # EARLY_DEATH while pool is starting; pool beacon clears the guard.
    cfg3p = _rec_cfg(os.path.join(tmp, "poolgap"), boot="BOOT-A")
    clock3p = _Clock()
    bk3p = _RecBk("BOOT-A")
    emit3p = _emit_fn(cfg3p, "gh1000a")
    clock3p.script = [
        (1001.0, lambda: emit3p("s1built", {"bytes": 1})),
        (1025.0, lambda: emit3p("pool", {"b": 0})),
        (1026.0, lambda: emit3p("D", {"D": "0x0"})),
    ]
    runner3p = _new_runner(
        cfg3p, FakeSink(),
        _rec_opts(early_death_s=15.0, s1built_pool_grace_s=60.0,
                  no_pool_s=100.0, load1_s=100.0, pass_timeout_s=100.0),
        deps={"now_fn": clock3p.now, "sleep_fn": clock3p.sleep, "bk": bk3p,
              "health_fn": lambda b: {"ok": True}})
    rc3p = asyncio.run(runner3p.run())
    rec3p = runner3p.pass_records[-1]
    ok(rec3p["verdict"] == "D_ZERO" and rec3p["elapsed_s"] >= 25.0,
       "recover: s1built->pool gap does not false EARLY_DEATH")

    # NO_POOL bounded
    cfg4 = _rec_cfg(os.path.join(tmp, "nopool"), boot="BOOT-A")
    clock4 = _Clock()
    bk4 = _RecBk("BOOT-A")
    runner4 = _new_runner(
        cfg4, FakeSink(), _rec_opts(no_pool_s=5.0),
        deps={"now_fn": clock4.now, "sleep_fn": clock4.sleep, "bk": bk4,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner4.run())
    rec4 = runner4.pass_records[-1]
    ok(rec4["verdict"] == "NO_POOL" and rec4["elapsed_s"] <= 7.0,
       "recover: no-pool first load times out at the bounded deadline")


def test_recovery_fq_same_tag_guard(tmp):
    # first nofake -> FQ restore same tag -> second load gates -> HOLD_OK
    cfg = _rec_cfg(os.path.join(tmp, "fq"), boot="BOOT-A")
    clock = _Clock()
    get = _get_fn(cfg, "gh1000a")

    class _FQBk(_RecBk):
        async def bk_clean_start(self, tag, run=None, hold_released=False):
            # no Safari session-restore GET here: the explicit reopen below
            # is the one allowed first load of the new epoch.
            return await _RecBk.bk_clean_start(self, tag, run, hold_released)

        async def bk_open_url(self, url, run=None):
            rec = await _RecBk.bk_open_url(self, url, run)
            if len(self.opened) >= 2:
                t = B.tag_of_url(url)
                _append_hop(cfg, t, "1970-01-01T00:16:43.000Z")
                get()   # explicit reopen of the same short URL
            return rec

    bk = _FQBk("BOOT-A")
    emit = _emit_fn(cfg, "gh1000a")
    clock.script = [
        (1001.0, lambda: (get(), emit("nofake", {"mism": 1}),
                          emit("done", {"err": "no-fake"}))),
        (1003.0, lambda: emit("pool", {"b": 1})),
        (1004.0, lambda: emit("D", {"D": "0x1"})),
        (1005.0, lambda: (emit("aftrigger", {"fired": True}),
                          emit("pl/install", {"ret": True}),
                          emit("pl/selftest", {"ok": True}),
                          emit("pl/phasec", {"ok": True}))),
        (1006.0, lambda: (emit("pl/restored", {"ph": "restored"}),
                          emit("nc/done", {"ok": True}),
                          emit("defuse", {"ds": "0x1", "rt": "c",
                                          "cleared": 4, "rbf": 0,
                                          "r28after": "0x0",
                                          "mapafter": "0x0",
                                          "census": None}),
                          emit("budget", {"pops": 1}),
                          emit("sum", {"ok": True}))),
    ]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rc == 0 and rec["verdict"] == "HOLD_OK" and bk.fq == [],
       "recover: nofake same-Safari reopen (no FQ) allows exactly one "
       "second same-tag GET and reaches HOLD_OK")
    ok(len(bk.opened) == 2
       and bk.opened[0].startswith("https://example.test:8443/r/gh1000a")
       and bk.opened[1].startswith("https://example.test:8443/r/gh1000a"),
       "recover: nofake reopens the same short /r/<tag> URL in-session "
       "(no different tag)")
    ok(rec.get("fq_order") == ["same_safari_reload"]
       and rec.get("fq_restore", {}).get("same_safari") is True
       and rec.get("nofake_reopen") is True,
       "recover: nofake restore ordering is same-Safari reload/reopen")
    ok(rec.get("counts") and rec["state"] == "HOLD_PROOF",
       "recover: same-tag reopen GET is not misclassified as RELOAD")
    ok(C.hold_read_marker(cfg.data)["tag"] == "gh1000a",
       "recover: marker names the same restored tag")

    # second nofake after FQ -> RESTORE_NOFAKE, never a second FQ
    cfg2 = _rec_cfg(os.path.join(tmp, "fq2"), boot="BOOT-A")
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-A")
    emit2 = _emit_fn(cfg2, "gh1000a")
    clock2.script = [
        (1001.0, lambda: (emit2("nofake", {"mism": 1}),
                          emit2("done", {"err": "no-fake"}))),
        (1002.0, lambda: (emit2("nofake", {"mism": 2}),
                          emit2("done", {"err": "no-fake"}))),
    ]
    runner2 = _new_runner(
        cfg2, FakeSink(), _rec_opts(),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner2.run())
    rec2 = runner2.pass_records[-1]
    ok(rec2["verdict"] == "RESTORE_NOFAKE" and bk2.fq == [],
       "recover: second-load nofake -> RESTORE_NOFAKE, no FQ")

    # held/fired page: nofake must NOT trigger FQ restore
    cfg3 = _rec_cfg(os.path.join(tmp, "held"), boot="BOOT-A")
    clock3 = _Clock()
    bk3 = _RecBk("BOOT-A")
    emit3 = _emit_fn(cfg3, "gh1000a")
    clock3.script = [
        (1001.0, lambda: (emit3("aftrigger", {"fired": True}),
                          emit3("nofake", {"mism": 1}))),
    ]
    runner3 = _new_runner(
        cfg3, FakeSink(), _rec_opts(),
        deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner3.run())
    rec3 = runner3.pass_records[-1]
    ok(rec3["verdict"] == "FQ_BLOCKED" and bk3.fq == [],
       "recover: nofake on a fired/held page is never FQ-reloaded")


def test_recovery_own_child_tags(tmp):
    # regression: chain child tags <tag>ab1/<tag>ab2 are part of our own
    # chain, not foreign concurrent tags.
    cfg = _rec_cfg(os.path.join(tmp, "ownchild"), boot="BOOT-A")
    t0 = time.time()
    clock = _Clock(t0)
    bk = _RecBk("BOOT-A")
    emit = _emit_fn(cfg, "gh1000a")

    def child_beacon(tag):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                              time.gmtime(time.time()))
        with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
            fh.write("%s 127.0.0.1 /beacon/%s/pool?{} 204 -\n"
                     % (stamp, tag))

    clock.script = [
        (t0 + 1.0, lambda: (child_beacon("gh1000ab1"),
                           child_beacon("gh1000ab2"))),
        (t0 + 2.0, lambda: emit("D", {"D": "0x0"})),
    ]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(poll_s=1.0,
                                   active_window_s=1800.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rec["verdict"] == "D_ZERO",
       "recover: own chain child tags do not trigger DUPLICATE_TAG (%s)"
       % rec.get("detail"))


def test_recovery_preopen_restore_residue(tmp):
    # regression: Safari relaunch restores the old URL/tag during pre-open;
    # its fresh beacons must not block the next pass as DUPLICATE_TAG.
    cfg = _rec_cfg(os.path.join(tmp, "restore"), boot="BOOT-A")
    t0 = time.time()
    clock = _Clock(t0)

    class RestoreBk(_RecBk):
        def __init__(self):
            _RecBk.__init__(self, "BOOT-A")
            self.fresh_calls = 0

        async def bk_clean_start(self, tag, run=None, hold_released=False):
            self.fresh_calls += 1
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                  time.gmtime(time.time()))
            with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
                fh.write("%s 127.0.0.1 /beacon/oldres1a/probe?{} 204 -\n"
                         % stamp)
            # Bounded restore policy exhausted: PARK + blocked (never
            # silently ignore a restored old tab).
            return {"ok": False, "verified": False, "tag": tag,
                    "verdict": "CLEAN_START_BLOCKED", "blocked": True,
                    "parked": {"safari": 0, "webcontent": 0},
                    "epoch": None,
                    "detail": "restored tabs persisted after bounded "
                              "clean-start cycles; Safari parked"}

    bk = RestoreBk()
    emit1 = _emit_fn(cfg, "gh1000a")
    emit2 = _emit_fn(cfg, "gh1001a")
    clock.script = [
        (t0 + 2.0, lambda: emit1("D", {"D": "0x0"})),
        (t0 + 4.0, lambda: emit2("D", {"D": "0x0"})),
    ]
    opts = _rec_opts(no_pre_open=False, pre_open_settle_s=1.0,
                     max_passes=2, seed=1000, poll_s=1.0,
                     active_window_s=60.0)
    runner = _new_runner(
        cfg, FakeSink(), opts,
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    verdicts = [r["verdict"] for r in runner.pass_records]
    ok(rc == C.EXIT_RETRIES_EXHAUSTED
       and verdicts == ["CLEAN_START_BLOCKED", "CLEAN_START_BLOCKED"]
       and len(bk.opened) == 0,
       "recover: restored old-tag tab blocks via bounded clean-start/PARK, "
       "never silently ignored and never opened")
    ok(not hasattr(runner, "ignored_tags")
       and not (runner.pass_records[0].get("pre_open_ignored_tags") or []),
       "recover: pass-wide ignored_tags removed; restored tab is a "
       "clean-start violation")


def test_recovery_guards_and_dry_run(tmp):
    # duplicate active tag aborts before open/pool
    cfg = _rec_cfg(os.path.join(tmp, "dup"), boot="BOOT-A")
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
        fh.write("%s 127.0.0.1 /beacon/old9a/pool?{\"b\":1} 204 -\n" % stamp)
    clock = _Clock(time.time())
    bk = _RecBk("BOOT-A")
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rc == C.EXIT_DUPLICATE_TAG and rec["verdict"] == "DUPLICATE_TAG"
       and bk.opened == [],
       "recover: duplicate active tag aborts before open/pool (exit 9)")

    # explicit historical tag is not refused by a full-log reuse scan
    cfgd = _rec_cfg(os.path.join(tmp, "dup2"), boot="BOOT-A")
    with open(os.path.join(cfgd.data, "beacons.log"), "a") as fh:
        fh.write("127.0.0.1 /beacon/used1a/pool?{\"b\":1} 204 -\n")
    clockd = _Clock()
    bkd = _RecBk("BOOT-A")
    runnerd = _new_runner(
        cfgd, FakeSink(), _rec_opts(tag="used1a"),
        deps={"now_fn": clockd.now, "sleep_fn": clockd.sleep, "bk": bkd,
              "health_fn": lambda b: {"ok": True}})
    rcd = asyncio.run(runnerd.run())
    ok(rcd != C.EXIT_DUPLICATE_TAG and bkd.opened and
       "used1a" in bkd.opened[0],
       "recover: explicit tag does not run a historical reuse scan")

    # boot mismatch before pass
    cfgb = _rec_cfg(os.path.join(tmp, "bootmm"), boot="BOOT-A")
    clockb = _Clock()
    bkb = _RecBk("BOOT-A")
    calls = {"n": 0}

    async def boot_seq():
        calls["n"] += 1
        return "BOOT-A" if calls["n"] == 1 else "BOOT-B"
    runnerb = _new_runner(
        cfgb, FakeSink(), _rec_opts(),
        deps={"now_fn": clockb.now, "sleep_fn": clockb.sleep, "bk": bkb,
              "boot_id_fn": boot_seq,
              "health_fn": lambda b: {"ok": True}})
    rcb = asyncio.run(runnerb.run())
    ok(rcb == C.EXIT_BOOT_MISMATCH and bkb.opened == [],
       "recover: boot moved after boot gate -> BOOT_MISMATCH (exit 7)")

    # listener down -> exit 2, no device calls
    cfgl = _rec_cfg(os.path.join(tmp, "down"), boot="BOOT-A")
    clockl = _Clock()
    bkl = _RecBk("BOOT-A")
    runnerl = _new_runner(
        cfgl, FakeSink(), _rec_opts(skip_health=False),
        deps={"now_fn": clockl.now, "sleep_fn": clockl.sleep, "bk": bkl,
              "health_fn": lambda b: {"ok": False, "error": "down"}})
    rcl = asyncio.run(runnerl.run())
    ok(rcl == C.EXIT_LISTENER_DOWN and bkl.opened == [],
       "recover: missing listener fails fast with exit 2")

    # boot gate stop (no lock, gate returns stop) -> exit 6
    cfgg = _rec_cfg(os.path.join(tmp, "gate"), boot="BOOT-B", lock=False)
    clockg = _Clock()
    bkg = _RecBk("BOOT-B")

    async def gate_stop():
        return {"verdict": "BAD-DRAW", "stop": True, "reason": "",
                "boot": "BOOT-B"}
    runner_g = _new_runner(
        cfgg, FakeSink(), _rec_opts(),
        deps={"now_fn": clockg.now, "sleep_fn": clockg.sleep, "bk": bkg,
              "gate_fn": gate_stop,
              "health_fn": lambda b: {"ok": True}})
    rcg = asyncio.run(runner_g.run())
    ok(rcg == C.EXIT_BOOT_GATE_STOP and bkg.opened == [],
       "recover: boot gate stop exits 6 without opening a pass")

    # matching GOOD BootLock no longer skips the empirical probe path
    cfgk = _rec_cfg(os.path.join(tmp, "lockfirst"), boot="BOOT-A")
    clockk = _Clock()
    bkk = _RecBk("BOOT-A")
    gate_calls = []

    async def gate_should_not_run():
        gate_calls.append(1)
        return {"verdict": "GOOD", "boot": "BOOT-A", "locked": True}
    runnerk = _new_runner(
        cfgk, FakeSink(), _rec_opts(skip_boot_gate=False),
        deps={"now_fn": clockk.now, "sleep_fn": clockk.sleep, "bk": bkk,
              "gate_fn": gate_should_not_run,
              "health_fn": lambda b: {"ok": True}})
    # one pass that immediately fails no-pool (bounded)
    asyncio.run(runnerk.run())
    ok(gate_calls == [1],
       "recover: matching GOOD BootLock no longer skips empirical probeD")

    # --no-probe (skip_boot_gate) skips the gate probes with an explicit warning
    cfgnp = _rec_cfg(os.path.join(tmp, "noprobe"), boot="BOOT-A")
    clocknp = _Clock()
    bknp = _RecBk("BOOT-A")
    gate_np_calls = []

    async def gate_np_should_not_run():
        gate_np_calls.append(1)
        return {"verdict": "GOOD", "boot": "BOOT-A", "locked": True}

    runner_np = _new_runner(
        cfgnp, FakeSink(), _rec_opts(skip_boot_gate=True),
        deps={"now_fn": clocknp.now, "sleep_fn": clocknp.sleep, "bk": bknp,
              "gate_fn": gate_np_should_not_run,
              "health_fn": lambda b: {"ok": True}})
    ev_np = asyncio.run(runner_np._boot_gate(None))
    blob_np = "\n".join(runner_np.events)
    ok(ev_np is None and gate_np_calls == [] and
       "BOOT-GATE SKIPPED (--no-probe)" in blob_np and
       "no probeD" in blob_np,
       "recover: --no-probe skips boot-gate probeD with explicit warning")

    # dry-run touches no device and writes no state/marker
    cfgd2 = _rec_cfg(os.path.join(tmp, "dry"), boot="BOOT-A")
    clockd2 = _Clock()
    bkd2 = _RecBk("BOOT-A")
    boot_calls = []

    class DryBk(_RecBk):
        async def bk_boot_id(self):
            boot_calls.append(1)
            return "BOOT-A"
    bkd2 = DryBk("BOOT-A")
    runner_d = _new_runner(
        cfgd2, FakeSink(), _rec_opts(dry_run=True),
        deps={"now_fn": clockd2.now, "sleep_fn": clockd2.sleep, "bk": bkd2,
              "health_fn": lambda b: {"ok": True}})
    rcd2 = asyncio.run(runner_d.run())
    ok(rcd2 == 0 and bkd2.opened == [] and bkd2.fq == [] and
       boot_calls == [],
       "recover: --dry-run does no device mutation")
    ok(not os.path.exists(os.path.join(cfgd2.state, C.RECOVERY_STATE_NAME))
       and C.hold_read_marker(cfgd2.data) is None,
       "recover: --dry-run writes no state/marker")

    # valid hold marker blocks live recover (before pre-open/marker removal);
    # read-only dry-run remains allowed.
    cfgm = _rec_cfg(os.path.join(tmp, "markerguard"), boot="BOOT-A")
    C.hold_write_marker(cfgm.data, {"ok": True, "tag": "held1a",
                                    "at": "2026-12-23T00:00:00Z"})
    clockm = _Clock()
    bkm = _RecBk("BOOT-A")
    runnerm = _new_runner(
        cfgm, FakeSink(), _rec_opts(skip_health=True),
        deps={"now_fn": clockm.now, "sleep_fn": clockm.sleep, "bk": bkm,
              "health_fn": lambda b: {"ok": True}})
    rcm = asyncio.run(runnerm.run())
    blobm = "\n".join(runnerm.events)
    ok(rcm == C.EXIT_ERROR and C.hold_read_marker(cfgm.data) is not None
       and os.path.exists(os.path.join(cfgm.state,
                                       C.HOLD_MARKER_TEXT_NAME))
       and bkm.opened == [] and bkm.fq == [],
       "recover: live recover refuses before pre-open/marker removal when "
       "a valid hold marker exists")
    ok("REFUSING live recover: valid hold marker exists" in blobm and
       "./pwn recover --clear-hold" in blobm and
       "operator approval" in blobm,
       "recover: hold-marker refusal tells exact --clear-hold command and "
       "requires operator approval")
    clockm2 = _Clock()
    bkm2 = _RecBk("BOOT-A")
    runnerm2 = _new_runner(
        cfgm, FakeSink(), _rec_opts(dry_run=True, skip_health=True),
        deps={"now_fn": clockm2.now, "sleep_fn": clockm2.sleep, "bk": bkm2,
              "health_fn": lambda b: {"ok": True}})
    with contextlib.redirect_stdout(io.StringIO()):
        rcm2 = asyncio.run(runnerm2.run())
    ok(rcm2 == 0 and C.hold_read_marker(cfgm.data) is not None,
       "recover: --dry-run remains allowed with a valid hold marker")

    # --dry-run + --clear-hold is still read-only: warn, do not remove marker.
    clockm3 = _Clock()
    bkm3 = _RecBk("BOOT-A")
    runnerm3 = _new_runner(
        cfgm, FakeSink(),
        _rec_opts(dry_run=True, clear_hold=True, skip_health=True),
        deps={"now_fn": clockm3.now, "sleep_fn": clockm3.sleep, "bk": bkm3,
              "health_fn": lambda b: {"ok": True}})
    with contextlib.redirect_stdout(io.StringIO()):
        rcm3 = asyncio.run(runnerm3.run())
    blobm3 = "\n".join(runnerm3.events)
    ok(rcm3 == 0 and C.hold_read_marker(cfgm.data) is not None and
       os.path.exists(os.path.join(cfgm.state, C.HOLD_MARKER_TEXT_NAME)) and
       bkm3.opened == [] and "--clear-hold ignored" in blobm3 and
       "NOT removed" in blobm3,
       "recover: --dry-run --clear-hold warns and does not silently clear "
       "the marker")

    # explicit --clear-hold removes json+txt after operator approval, logs
    # tag/epoch, and proceeds with live recovery in the same invocation.
    cfgmc = _rec_cfg(os.path.join(tmp, "markerclear"), boot="BOOT-A")
    C.hold_write_marker(cfgmc.data, {"ok": True, "tag": "held2a",
                                     "at": "2026-12-23T00:00:00Z"},
                        epoch=1700.0, verified=True)
    clockmc = _Clock()
    bkmc = _RecBk("BOOT-A")
    emitmc = _emit_fn(cfgmc, "gh1000a")
    clockmc.script = [(1001.0, lambda: emitmc("D", {"D": "0x0"}))]
    runnermc = _new_runner(
        cfgmc, FakeSink(), _rec_opts(clear_hold=True),
        deps={"now_fn": clockmc.now, "sleep_fn": clockmc.sleep, "bk": bkmc,
              "wc_fn": lambda: '{"pid":"7"}',
              "health_fn": lambda b: {"ok": True}})
    rcmc = asyncio.run(runnermc.run())
    blobmc = "\n".join(runnermc.events)
    ok(rcmc != C.EXIT_ERROR and C.hold_read_marker(cfgmc.data) is None and
       not os.path.exists(os.path.join(cfgmc.state,
                                       C.HOLD_MARKER_TEXT_NAME)) and
       len(bkmc.opened) == 1 and runnermc.pass_records and
       runnermc.pass_records[-1]["verdict"] == "D_ZERO" and
       "HOLD-MARKER cleared explicitly with --clear-hold" in blobmc and
       "operator approval" in blobmc and "tag=held2a" in blobmc and
       "epoch=1700.0" in blobmc,
       "recover: --clear-hold removes json+txt, logs tag/epoch + operator "
       "approval, and proceeds live in same invocation")

    # --clear-hold with no marker does not alter normal recovery behavior.
    cfgnm = _rec_cfg(os.path.join(tmp, "markernone"), boot="BOOT-A")
    clocknm = _Clock()
    bknm = _RecBk("BOOT-A")
    emitnm = _emit_fn(cfgnm, "gh1000a")
    clocknm.script = [(1001.0, lambda: emitnm("D", {"D": "0x0"}))]
    runnernm = _new_runner(
        cfgnm, FakeSink(), _rec_opts(clear_hold=True),
        deps={"now_fn": clocknm.now, "sleep_fn": clocknm.sleep, "bk": bknm,
              "health_fn": lambda b: {"ok": True}})
    rcnm = asyncio.run(runnernm.run())
    ok(rcnm != C.EXIT_ERROR and len(bknm.opened) == 1 and
       C.hold_read_marker(cfgnm.data) is None,
       "recover: --clear-hold with absent marker leaves normal recovery "
       "unchanged")

    # single instance guard
    cfgi = _rec_cfg(os.path.join(tmp, "busy"), boot="BOOT-A")
    import pwn_supervisor as S
    lease = S.LaneLease(cfgi.state, cfgi.udid)
    ok(lease.acquire(), "recover: test acquired lane lease")
    try:
        clocki = _Clock()
        bki = _RecBk("BOOT-A")
        runner_i = _new_runner(
            cfgi, FakeSink(), _rec_opts(),
            deps={"now_fn": clocki.now, "sleep_fn": clocki.sleep, "bk": bki,
                  "health_fn": lambda b: {"ok": True}})
        rci = asyncio.run(runner_i.run())
        ok(rci == C.EXIT_BUSY and bki.opened == [],
           "recover: second instance is refused with exit 3 (single-instance)")
    finally:
        lease.release()


def test_recovery_crash_pull_and_redaction(tmp):
    cfg = _rec_cfg(os.path.join(tmp, "crash"), boot="BOOT-A")
    with open(cfg.crash_base, "w") as fh:
        fh.write("/crash/WebContent-1.ips\n")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    bk.crash_list = ["WebContent-1.ips"]
    emit = _emit_fn(cfg, "gh1000a")

    def crash_and_d_zero():
        bk.crash_list.append("WebContent-2.ips")
        emit("D", {"D": "0x0"})
    clock.script = [(1001.0, crash_and_d_zero)]
    import pwn_supervisor as S
    old_ls, old_pull = S.CRASH_LS_RETRY_S, S.CRASH_PULL_RETRY_S
    S.CRASH_LS_RETRY_S, S.CRASH_PULL_RETRY_S = (0,), (0, 0, 0)
    try:
        fake_id = "0000" + "1234-" + ("0" * 16)
        runner = _new_runner(
            cfg, FakeSink(), _rec_opts(),
            deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
                  "health_fn": lambda b: {"ok": True,
                                          "ip": "192.0.2.7",
                                          "udid": fake_id}})
        asyncio.run(runner.run())
    finally:
        S.CRASH_LS_RETRY_S, S.CRASH_PULL_RETRY_S = old_ls, old_pull
    rec = runner.pass_records[-1]
    ok(rec["crash"].get("pulled") == ["WebContent-2.ips"],
       "recover: crash .ips name-diff pulls the new receipt before rotation")
    ok(os.path.isfile(os.path.join(cfg.runs, "gh1000a", "ips",
                                   "WebContent-2.ips")),
       "recover: new .ips archived under <run>/ips/")
    an = rec.get("anomaly_dir")
    blob = ""
    for root, _dirs, files in os.walk(an or ""):
        for name in files:
            blob += open(os.path.join(root, name), encoding="utf-8").read()
    ok("192.0.2.7" not in blob and
       fake_id not in blob and
       "<redacted>" in blob,
       "recover: anomaly bundle redacts device ID/IP values")


# ------------------------------------------------------ deploy / cert
def test_deploy_hash_and_cert(tmp):
    local = os.path.join(tmp, "local")
    os.makedirs(local)
    for name, body in (("pwn", "#!/bin/sh\n"), ("pwn_cli.py", "print(1)\n")):
        with open(os.path.join(local, name), "w") as fh:
            fh.write(body)
    lh = {"pwn": C._sha256_file(os.path.join(local, "pwn")),
          "pwn_cli.py": C._sha256_file(os.path.join(local, "pwn_cli.py"))}
    ok(C.parse_hash_output("%s  pwn\n%s  pwn_cli.py\n"
                           % (lh["pwn"], lh["pwn_cli.py"])) == lh,
       "deploy: shasum output parser maps paths to sha256")
    ok(C.compare_hashes(lh, lh)["ok"] is True,
       "deploy: matching hashes compare OK")
    bad = dict(lh, pwn="0" * 64)
    cmpres = C.compare_hashes(lh, bad)
    ok(cmpres["ok"] is False and cmpres["mismatch"] == ["pwn"],
       "deploy: hash mismatch is detected and named")
    miss = C.compare_hashes(lh, {"pwn": lh["pwn"]})
    ok(miss["ok"] is False and miss["missing"] == ["pwn_cli.py"],
       "deploy: missing remote file is detected")

    remote = {"content": {name: open(os.path.join(local, name)).read()
                          for name in lh},
              "backups": []}
    tmp_store = {}

    def _h(body):
        import hashlib as _h
        return _h.sha256(body.encode()).hexdigest()

    def fake_runner(argv):
        cmd = " ".join(argv)
        if argv[0] == "ssh":
            if "shasum -a 256" in cmd:
                if "--" in cmd:
                    rest = cmd.split("--", 1)[1].split()
                else:
                    rest = []
                out = []
                for p in rest:
                    p = p.strip("'\"")
                    name = p.split("ios/repo/")[-1] if "ios/repo/" in p else p
                    if name in remote["content"]:
                        out.append("%s  %s" % (
                            _h(remote["content"][name]), p))
                return 0, "\n".join(out) + ("\n" if out else ""), ""
            if "mkdir -p" in cmd:
                return 0, "", ""
            if "if [ -f" in cmd:
                m = re.search(r"cp -p (\S+) (\S+)", cmd)
                if m:
                    remote["backups"].append((m.group(1).strip("'"),
                                              m.group(2).strip("'")))
                return 0, "", ""
            if "mv " in cmd:
                m = re.search(r"mv (\S+) (\S+)", cmd)
                if m:
                    src = m.group(1).strip("'")
                    dst = m.group(2).strip("'")
                    if src in tmp_store:
                        remote["content"][dst] = tmp_store.pop(src)
                return 0, "", ""
        if argv[0] == "scp":
            src, dest = argv[1], argv[2]
            rel = dest.split(":", 1)[1]
            tmp_store[rel] = open(src).read()
            return 0, "", ""
        return 1, "", "unexpected %r" % (argv,)

    # read-only check with matching remote
    r = C.deploy_check("h", "ios/repo", local, files=list(lh),
                       runner=lambda argv: (0, "%s  pwn\n%s  pwn_cli.py\n"
                                            % (lh["pwn"], lh["pwn_cli.py"]),
                                            ""))
    ok(r["ok"] is True and r["checked"] == 2,
       "deploy-check: read-only hash comparison passes")
    ok("boringfail.py" in C.DEPLOY_FILES
       and "boringfail_embedded.py" in C.DEPLOY_FILES
       and "tools/filebrowser.html" in C.DEPLOY_FILES
       and "native-call/sys_extras.js" in C.DEPLOY_FILES,
       "deploy-check: runtime dependencies included in DEPLOY_FILES")
    # read-only check with mismatch
    rbad = C.deploy_check("h", "ios/repo", local, files=["pwn"],
                          runner=lambda argv: (0, "%s  pwn\n" % ("f" * 64),
                                               ""))
    ok(rbad["ok"] is False and rbad["mismatch"] == ["pwn"],
       "deploy-check: drifted remote hash fails")
    # deploy: backup + copy + sha256 verify
    rdep = C.deploy_check("h", "ios/repo", local, files=list(lh),
                          runner=fake_runner, deploy=True, stamp="T1")
    ok(rdep["ok"] is True and len(rdep["deployed"]) == 2 and
       remote["backups"],
       "deploy: explicit deploy backs up, copies and sha256-verifies")
    all_cmds = " ".join(" ".join(c) for c in rdep["commands"])
    ok("git pull" not in all_cmds and "git reset" not in all_cmds and
       "git checkout" not in all_cmds,
       "deploy: no git pull/reset/checkout on Air")
    # hash mismatch after copy -> failure + backup restore
    def mismatch_runner(argv):
        cmd = " ".join(argv)
        if argv[0] == "scp":
            return 0, "", ""
        if "mv " in cmd or "mkdir" in cmd or "if [ -f" in cmd:
            return 0, "", ""
        if "shasum" in cmd and "--" in cmd:
            return 0, "%s  %s\n" % ("0" * 64, cmd.split("--")[-1].strip()), ""
        return 0, "", ""
    rf = C.deploy_check("h", "ios/repo", local, files=["pwn"],
                        runner=mismatch_runner, deploy=True, stamp="T2")
    ok(rf["ok"] is False and rf["failed"] and
       rf["failed"][0]["reason"] == "sha256 mismatch",
       "deploy: post-copy sha256 mismatch fails the deploy")
    ok(any("cp -p" in " ".join(c) for c in rf["commands"][-1:]),
       "deploy: mismatch restores the backup")

    # cert provisioning checks (never reads key bytes)
    key = os.path.join(tmp, "key.pem")
    cert = os.path.join(tmp, "cert.pem")
    with open(key, "w") as fh:
        fh.write("dummy")
    os.chmod(key, 0o600)
    c = C.check_cert_provisioning(cert, key, "air.local")
    ok(c["checks"]["key_exists"] and c["checks"]["key_mode_600"] and
       not c["checks"]["cert_exists"],
       "cert: key exists/mode 600 checked; missing cert fails closed")
    os.chmod(key, 0o644)
    ok(C.check_cert_provisioning(cert, key)["checks"]["key_mode_600"] is False,
       "cert: key mode 644 is rejected")
    ok(C.cert_matches_host({"subjectAltName": [("DNS", "air.local")]},
                           "air.local") and
       C.cert_matches_host({"subjectAltName": [("DNS", "*.local")]},
                           "air.local") and
       not C.cert_matches_host({"subjectAltName": [("DNS", "other.local")]},
                               "air.local"),
       "cert: SAN match checks exact and wildcard host")
    fg = types.SimpleNamespace(ROOT=ROOT)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_deploy_check(fg, ["--cert", cert, "--key", key,
                                     "--hostname", "air.local"])
    ok(rc == 1 and '"ok": false' in buf.getvalue(),
       "deploy-check CLI: cert provisioning failure exits 1")



# ---------------------------------------------- attach health / CLI dry
def test_attach_health_and_cli(tmp):
    import http.server
    import threading as _th

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/status"):
                body = json.dumps({
                    "ok": True, "boot_mode": "good",
                    "stage": "asset", "tag": "g1a",
                    "listener": {"port": 8443, "scheme": "https",
                                 "tls_mode": "boringfail",
                                 "public_host":
                                     "web--169-254-178-70.bf.test"},
                }).encode()
            elif self.path.startswith("/params"):
                body = json.dumps({"ok": True, "levers": "cv=1"}).encode()
            else:
                body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    th = _th.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # loopback literal is ignored by check_secrets (127.*)
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        h = C.check_attach_health(base, timeout=2.0)
        ok(h["ok"] and h["status"] == 200 and h["has_levers"] and
           h["parsed"]["route"] == "ip",
           "attach health: GET /status + /params?json=1 proves listener up")
        ok(h["listener"]["port"] == 8443 and
           h["listener"]["scheme"] == "https" and
           h["listener"]["tls_mode"] == "boringfail" and
           h["listener"]["public_host"] ==
           "web--169-254-178-70.bf.test",
           "attach health: listener port/scheme/tls_mode/public_host parsed")
        ok(C.parse_attach_base("https://air.local:8443")["route"] == "mdns"
           and C.parse_attach_base("not-a-url") is None,
           "attach health: URL parser validates scheme/host/route")
        hbad = C.check_attach_health("http://127.0.0.1:1", timeout=0.2)
        ok(hbad["ok"] is False and hbad["error"],
           "attach health: dead listener fails with a clear error")
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)

    data = os.path.join(tmp, "clidata")
    os.makedirs(os.path.join(data, "state"))
    os.makedirs(os.path.join(data, "runs", "g1a"))
    _write_hold_beacons(os.path.join(data, "beacons.log"), "g1a")
    import pwn_foreground as F
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = C.cmd_recover(F, ["--data", data, "--tag", "g1a",
                               "--verify-only", "--json"])
    ok(rc == 0 and '"script_verified": true' in buf.getvalue(),
       "recover CLI: --verify-only is read-only and uses hold proof")


# ------------------------------------------ boringfail auto-derived attach
def test_attach_autoderive_and_verify(tmp):
    import server as S
    import boringfail as B
    import pwn_foreground as F
    saved_env = dict(os.environ)
    old_lip = S.local_ipv4s
    old_iface = S._iface_ipv4s
    old_run = S.subprocess.run
    old_make = C._make_cfg
    old_runner = C.RecoveryRunner
    old_derive = C.derive_attach_base
    try:
        for k in ("W18_BORINGFAIL_SUFFIX", "W18_PORT", "W18_BASE_URL",
                  "W18_ATTACH_SERVER"):
            os.environ.pop(k, None)

        # server.local_ipv4s itself prefers the USB link-local address.
        S._iface_ipv4s = lambda: {"en0": "192.0.2.4",
                                  "en5": "169.254.178.70"}
        class _R(object):
            def __init__(self, out):
                self.stdout = out
                self.stderr = ""

        def fake_run(cmd, **_kw):
            if cmd and cmd[0] == "networksetup":
                return _R("Hardware Port: Ethernet\nDevice: en0\n"
                          "Hardware Port: iPhone USB\nDevice: en5\n")
            if cmd[:2] == ["route", "-n"]:
                return _R("   interface: en0\n")
            return _R("")
        S.subprocess.run = fake_run
        ips = S.local_ipv4s()
        ok(ips[0] == "169.254.178.70",
           "derive: server.local_ipv4s prefers USB link-local IPv4")

        S.local_ipv4s = lambda: ["169.254.178.70", "192.0.2.4"]
        cfg_stub = types.SimpleNamespace(port=8443, port_explicit=False,
                                         boringfail_suffix="")
        ok(C.derive_attach_base(cfg_stub, 8443, "bf.test") ==
           "https://web--169-254-178-70.bf.test:8443",
           "derive: USB link-local + suffix + port -> https boringfail base")
        ok(C.derive_attach_base(None, None, None) ==
           "https://web--169-254-178-70.%s:8443" % B.DEFAULT_SUFFIX,
           "derive: default suffix and default port 8443")
        os.environ["W18_BORINGFAIL_SUFFIX"] = "env.test"
        ok(C.derive_attach_base(None, 9443, None) ==
           "https://web--169-254-178-70.env.test:9443",
           "derive: W18_BORINGFAIL_SUFFIX honored")
        ok(C.derive_attach_base(None, 9443, "cli.test") ==
           "https://web--169-254-178-70.cli.test:9443",
           "derive: explicit suffix overrides env")
        os.environ["W18_PORT"] = "9555"
        ok(C.derive_attach_base(None, None, "cli.test") ==
           "https://web--169-254-178-70.cli.test:9555",
           "derive: W18_PORT honored when no explicit port")
        ok(C.derive_attach_base(cfg_stub, 8443, "cli.test") ==
           "https://web--169-254-178-70.cli.test:8443",
           "derive: explicit port overrides W18_PORT")
        os.environ.pop("W18_PORT", None)
        os.environ.pop("W18_BORINGFAIL_SUFFIX", None)
        S.local_ipv4s = lambda: ["127.0.0.1"]
        ok(C.derive_attach_base(None, 8443, "bf.test") is None,
           "derive: loopback-only host fails closed (None)")

        S.local_ipv4s = lambda: ["169.254.178.70"]
        host = "web--169-254-178-70.bf.test"
        base = "https://" + host + ":8443"

        def mk_derived(name, health, **over):
            cfgx = _rec_cfg(os.path.join(tmp, name), boot="BOOT-A")
            cfgx.attach_server = ""
            sinkx = FakeSink()
            clockx = _Clock()
            bkx = _RecBk("BOOT-A")
            opts = _rec_opts(dry_run=True, skip_health=False,
                             attach_base=base, attach_derived=True,
                             attach_expected_host=host)
            for k, v in over.items():
                setattr(opts, k, v)
            calls = {"health": 0}

            def hfn(b):
                calls["health"] += 1
                return health
            runner = _new_runner(
                cfgx, sinkx, opts,
                deps={"now_fn": clockx.now, "sleep_fn": clockx.sleep,
                      "bk": bkx, "health_fn": hfn})
            with contextlib.redirect_stdout(io.StringIO()):
                rc = asyncio.run(runner.run())
            return rc, sinkx, bkx, calls

        healthy = {"ok": True, "listener": {
            "port": 8443, "scheme": "https", "tls_mode": "boringfail",
            "public_host": host}}
        rc, sinkx, bkx, calls = mk_derived("ad_ok", healthy)
        ok(rc == 0 and calls["health"] == 1 and bkx.opened == [],
           "recover derive: healthy /status boringfail public_host match "
           "passes")
        ca = {"ok": True, "listener": {
            "port": 8443, "scheme": "https", "tls_mode": "ca",
            "public_host": None}}
        rc, sinkx, bkx, _c = mk_derived("ad_ca", ca)
        blob = " ".join(t for _k, t in sinkx.lines)
        ok(rc == C.EXIT_ERROR and bkx.opened == [] and
           "ATTACH MISMATCH" in blob and "--attach-server" in blob and
           "air.local" in blob,
           "recover derive: CA/fallback server fails closed with operator "
           "message")
        wrong = {"ok": True, "listener": {
            "port": 8443, "scheme": "https", "tls_mode": "boringfail",
            "public_host": "web--169-254-1-2.bf.test"}}
        rc, sinkx, bkx, _c = mk_derived("ad_wrong", wrong)
        blob = " ".join(t for _k, t in sinkx.lines)
        ok(rc == C.EXIT_ERROR and bkx.opened == [] and
           "ATTACH MISMATCH" in blob and "--attach-server" in blob,
           "recover derive: TLS public_host mismatch fails closed")
        legacy = {"ok": True}
        rc, sinkx, bkx, _c = mk_derived("ad_legacy", legacy)
        blob = " ".join(t for _k, t in sinkx.lines)
        ok(rc == C.EXIT_ERROR and bkx.opened == [] and
           "legacy" in blob and "--attach-server" in blob,
           "recover derive: legacy /status without listener fails closed")
        rc, sinkx, bkx, calls = mk_derived(
            "ad_underived", {"ok": True}, attach_base="",
            attach_derive_error="no USB IPv4")
        blob = " ".join(t for _k, t in sinkx.lines)
        ok(rc == C.EXIT_ERROR and calls["health"] == 0 and
           "unable to derive" in blob and "--attach-server" in blob,
           "recover derive: unable-to-derive fails closed before health/device")

        # CLI paths: integrated self-contained default + explicit attach
        # preservation (mocked cfg/server/runner; no device/network).
        captured = []
        served = {"n": 0, "stopped": 0, "pid_seen": False}
        host2 = "web--169-254-178-70.bf.test"

        class _FakeRunner(object):
            def __init__(self, cfg, sink, opts):
                self.cfg = cfg
                self.opts = opts
                self.deps = {}
                captured.append((cfg, opts))
                served["pid_seen"] = os.path.exists(
                    os.path.join(cfg.state, "pwn.pid"))

            async def run(self):
                return 0

        class _Handle(object):
            def __init__(self, port):
                self.port = port

            def stop(self):
                served["stopped"] += 1

        def fake_serve(cfg, sink, srv):
            served["n"] += 1
            cfg.ip = "169.254.178.70"
            cfg.public_host = host2
            cfg.tls_mode = "boringfail"
            return _Handle(cfg.port)

        def fake_cfg(ns):
            d = os.path.join(tmp, "cli_cfg")
            os.makedirs(d, exist_ok=True)
            port = ns.port if ns.port is not None else int(
                os.environ.get("W18_PORT") or 8443)
            return types.SimpleNamespace(
                data=d, state=os.path.join(d, "state"),
                runs=os.path.join(d, "runs"), root=ROOT, udid="UDID-TEST",
                verbose=0, color="never", utc=False, attach_server="",
                base_url="", boringfail_suffix="bf.test", port=port,
                port_explicit=ns.port is not None, extra="",
                page="w18-gcquiet4-gck-quiet2-pq.html", http=False,
                ip="", public_host=None, tls_mode="ca")
        old_sync_int = getattr(C, "_sync_integrated_server", None)
        C._sync_integrated_server = lambda cfg, srv: None
        C._make_cfg = lambda fg, ns: fake_cfg(ns)
        C.RecoveryRunner = _FakeRunner
        fg = types.SimpleNamespace(ROOT=ROOT, serve_in_thread=fake_serve)

        def cli(args, env_set=None):
            for k in ("W18_BASE_URL", "W18_ATTACH_SERVER", "W18_PORT",
                      "W18_BORINGFAIL_SUFFIX"):
                os.environ.pop(k, None)
            for k, v in (env_set or {}).items():
                os.environ[k] = v
            captured[:] = []
            served.update({"n": 0, "stopped": 0, "pid_seen": False})
            rc = C.cmd_recover(fg, args)
            return rc, (captured[-1] if captured else (None, None))

        rc, (cfg, opts) = cli(["--dry-run"])
        ok(rc == 0 and served["n"] == 1 and served["stopped"] == 1 and
           served["pid_seen"] is True and
           not os.path.exists(os.path.join(cfg.state, "pwn.pid")) and
           opts.attach_base == "https://%s:8443" % host2 and
           opts.attach_derived is True and
           opts.attach_expected_host == host2 and
           opts.attach_explicit is False and opts.integrated is True and
           opts.hold_after_ok is True and opts.dry_run is True and
           cfg.attach_server == opts.attach_base and
           cfg.base_url == opts.attach_base,
           "recover CLI: --dry-run starts in-process server, serves derived "
           "origin, closes listener/pid")
        rc, (cfg, opts) = cli(["--once"])
        ok(rc == 0 and served["n"] == 1 and served["stopped"] == 1 and
           opts.attach_base == "https://%s:8443" % host2 and
           opts.max_passes == 1 and opts.attach_derived is True and
           opts.hold_after_ok is True,
           "recover CLI: --once self-contained without --attach-server")
        rc, (cfg, opts) = cli([])
        ok(rc == 0 and served["n"] == 1 and served["stopped"] == 1 and
           opts.attach_base == "https://%s:8443" % host2 and
           opts.max_passes is None and opts.attach_derived is True,
           "recover CLI: bare recover self-contained without --attach-server")
        rc, (cfg, opts) = cli(["--port", "9443", "--dry-run"])
        ok(opts.attach_base == "https://%s:9443" % host2,
           "recover CLI: --port used for integrated origin")
        rc, (cfg, opts) = cli(["--dry-run"], {"W18_PORT": "9555"})
        ok(opts.attach_base == "https://%s:9555" % host2,
           "recover CLI: W18_PORT used for integrated origin")
        rc, (cfg, opts) = cli(["--verify-only"])
        ok(served["n"] == 0 and opts.attach_base == "" and
           opts.attach_derived is False,
           "recover CLI: --verify-only needs no listener/origin")
        rc, (cfg, opts) = cli(["--dry-run", "--hold-for", "0.25"])
        ok(rc == 0 and opts.hold_for == 0.25,
           "recover CLI: --hold-for bounded hold option wired")

        def no_derive(*_a, **_k):
            raise AssertionError("derive must not run for explicit override")
        C.derive_attach_base = no_derive
        rc, (cfg, opts) = cli(["--attach-server",
                               "https://override.test:9443", "--dry-run"])
        ok(served["n"] == 0 and opts.attach_base == "https://override.test:9443"
           and opts.attach_derived is False and opts.attach_explicit is True
           and opts.hold_after_ok is False,
           "recover CLI: --attach-server explicit override stays external, "
           "no local listener")
        rc, (cfg, opts) = cli(
            ["--dry-run"], {"W18_BASE_URL": "https://env.test:8443"})
        ok(served["n"] == 0 and opts.attach_base == "https://env.test:8443"
           and opts.attach_derived is False,
           "recover CLI: W18_BASE_URL explicit override stays external")
        rc, (cfg, opts) = cli(
            ["--dry-run"], {"W18_ATTACH_SERVER": "https://env2.test:8443"})
        ok(served["n"] == 0 and opts.attach_base == "https://env2.test:8443"
           and opts.attach_derived is False,
           "recover CLI: W18_ATTACH_SERVER explicit override stays external")
        if old_sync_int is not None:
            C._sync_integrated_server = old_sync_int

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                C.cmd_recover(fg, ["--help"])
            except SystemExit:
                pass
        help_text = buf.getvalue()
        ok("--once" in help_text and "--dry-run" in help_text and
           "--clear-hold" in help_text and
           "--poll-s" not in help_text and "--skip-health" not in help_text,
           "recover CLI: normal help shows simple commands, hides test/timing "
           "knobs")
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        S.local_ipv4s = old_lip
        S._iface_ipv4s = old_iface
        S.subprocess.run = old_run
        C._make_cfg = old_make
        C.RecoveryRunner = old_runner
        C.derive_attach_base = old_derive


def test_recovery_integrated_lifecycle(tmp):
    import server as S
    import pwn_foreground as F
    import pwn_supervisor as SUP

    # The integrated HOLD_OK keeps the runner/lease/server live until stopped
    # (bounded or interrupt), then releases pid/lease state cleanly.
    data = os.path.join(tmp, "inthold", "data")
    os.makedirs(os.path.join(data, "state"), exist_ok=True)
    os.makedirs(os.path.join(data, "runs"), exist_ok=True)
    open(os.path.join(data, "beacons.log"), "a").close()
    open(os.path.join(data, "w18-events.jsonl"), "a").close()
    cfg = types.SimpleNamespace(
        data=data, state=os.path.join(data, "state"),
        runs=os.path.join(data, "runs"), root=ROOT, udid="UDID-TEST",
        pmd="pmd", page="w18-gcquiet4-gck-quiet2-pq.html",
        crash_base=os.path.join(data, "state", "crash-baseline.txt"),
        attach_server="https://web--169-254-178-70.bf.test:8443",
        extra="", http=False, port=8443)
    R.BootLock(R.lock_path(cfg)).write("BOOT-A", draw="0x111",
                                       evidence=["pf1a"])
    sink = FakeSink()
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    tag = "gh1000a"
    emit = _emit_fn(cfg, tag)
    clock.script = [
        (1001.0, lambda: emit("pool", {"b": 1})),
        (1002.0, lambda: emit("D", {"D": "0x1"})),
        (1003.0, lambda: (emit("aftrigger", {"fired": True}),
                          emit("pl/install", {"ret": True}),
                          emit("pl/selftest", {"ok": True}),
                          emit("pl/phasec", {"ok": True}))),
        (1004.0, lambda: (emit("pl/restored", {"ph": "restored"}),
                          emit("nc/done", {"ok": True}),
                          emit("defuse", {"ds": "0x1", "rt": "c",
                                          "cleared": 4, "rbf": 0,
                                          "r28after": "0x0",
                                          "mapafter": "0x0",
                                          "census": None}),
                          emit("budget", {"pops": 1}),
                          emit("sum", {"ok": True}))),
    ]

    async def hold_until_stop():
        stop = asyncio.Event()
        opts = _rec_opts(hold_after_ok=True, stop_event=stop)
        runner = _new_runner(
            cfg, sink, opts,
            deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
                  "health_fn": lambda b: {"ok": True}, "stop_event": stop})
        task = asyncio.create_task(runner.run())
        for _ in range(100):
            if runner.holding:
                break
            await asyncio.sleep(0.005)
        held = runner.holding and not task.done()
        state = json.load(open(os.path.join(
            cfg.state, C.RECOVERY_STATE_NAME), encoding="utf-8"))
        lanes = [n for n in os.listdir(cfg.state) if n.startswith("lane-")]
        marker = C.hold_read_marker(cfg.data)
        stop.set()
        rc = await asyncio.wait_for(task, 2.0)
        return (held, rc, state, lanes, marker, runner, list(sink.lines))

    held, rc, state, lanes, marker, runner, lines = asyncio.run(
        hold_until_stop())
    blob = " ".join(t for _k, t in lines)
    ok(held and rc == 0 and state.get("verdict") == "HOLD_OK" and
       bool(lanes) and marker and marker.get("tag") == tag and
       not os.path.exists(os.path.join(cfg.state, lanes[0])),
       "recover integrated: HOLD_OK stays holding with lease/state/marker "
       "until stop, then cleans lease")
    ok("HOLD_OK" in blob and "live hold active" in blob and
       "listener still serving" in blob,
       "recover integrated: HOLD_OK prints explicit live hold/state")

    # Bounded hold (no stop_event) exits 0 by itself.
    cfg_b = _rec_cfg(os.path.join(tmp, "intbounded"), boot="BOOT-A")
    clock_b = _Clock()
    bk_b = _RecBk("BOOT-A")
    emit_b = _emit_fn(cfg_b, "gh1000a")
    clock_b.script = list(clock.script)
    clock_b.script = [
        (1001.0, lambda: emit_b("pool", {"b": 1})),
        (1002.0, lambda: emit_b("D", {"D": "0x1"})),
        (1003.0, lambda: (emit_b("aftrigger", {"fired": True}),
                          emit_b("pl/install", {"ret": True}),
                          emit_b("pl/selftest", {"ok": True}),
                          emit_b("pl/phasec", {"ok": True}))),
        (1004.0, lambda: (emit_b("pl/restored", {"ph": "restored"}),
                          emit_b("nc/done", {"ok": True}),
                          emit_b("defuse", {"ds": "0x1", "rt": "c",
                                            "cleared": 4, "rbf": 0,
                                            "r28after": "0x0",
                                            "mapafter": "0x0",
                                            "census": None}),
                          emit_b("budget", {"pops": 1}),
                          emit_b("sum", {"ok": True}))),
    ]
    runner_b = _new_runner(
        cfg_b, FakeSink(), _rec_opts(hold_after_ok=True, hold_for=0.01),
        deps={"now_fn": clock_b.now, "sleep_fn": clock_b.sleep, "bk": bk_b,
              "health_fn": lambda b: {"ok": True}})
    rc_b = asyncio.run(runner_b.run())
    ok(rc_b == 0 and not runner_b.holding,
       "recover integrated: bounded --hold-for exits cleanly after HOLD_OK")

    # Never clobber another live pwn pid file (e.g. an existing serve/screen).
    other_state = os.path.join(tmp, "intpid", "state")
    os.makedirs(other_state, exist_ok=True)
    other_cfg = types.SimpleNamespace(state=other_state)
    other_pid_path = os.path.join(other_state, "pwn.pid")
    with open(other_pid_path, "w", encoding="utf-8") as fh:
        fh.write("%d\n" % os.getppid())
    wrote = C._write_recover_pid(other_cfg)
    still = open(other_pid_path, encoding="utf-8").read().strip()
    ok(wrote is None and still == str(os.getppid()),
       "recover integrated: live external pwn.pid is never clobbered")

    # LaneLease release removes its lock file.
    lease = SUP.LaneLease(cfg.state, "UDID-TEST")
    ok(lease.acquire() and os.path.exists(lease.path),
       "recover integrated: lane lease file acquired")
    lease.release()
    ok(not os.path.exists(lease.path),
       "recover integrated: lane lease file removed on release")

    # Full CLI integrated lifecycle: signal stops a live hold, closes the
    # in-process listener, and removes pid/lease state; terminal failure
    # returns its existing code after the same cleanup.
    calls = {"serve": 0, "stop": 0, "stop_signal": None}
    pid_checks = {"held": False, "gone": False}

    class _HoldRunner(object):
        def __init__(self, cfgx, sinkx, opts):
            self.cfg = cfgx
            self.opts = opts
            self.deps = {}
            self.holding = False
            pid_checks["held"] = os.path.exists(
                os.path.join(cfgx.state, "pwn.pid"))

        async def run(self):
            self.holding = True
            ev = self.deps.get("stop_event")
            calls["entered"].set()
            await ev.wait()
            self.holding = False
            return 0

    class _Handle(object):
        def __init__(self, port):
            self.port = port

        def stop(self):
            calls["stop"] += 1

    def fake_serve(cfgx, sinkx, srv):
        calls["serve"] += 1
        cfgx.ip = "169.254.178.70"
        cfgx.public_host = "web--169-254-178-70.bf.test"
        cfgx.tls_mode = "boringfail"
        return _Handle(cfgx.port)

    def fake_cfg(ns):
        d = os.path.join(tmp, "intcli", "data")
        for sub in ("state", "runs"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        port = ns.port if ns.port is not None else 8443
        return types.SimpleNamespace(
            data=d, state=os.path.join(d, "state"),
            runs=os.path.join(d, "runs"), root=ROOT, udid="UDID-TEST",
            verbose=0, color="never", utc=False, attach_server="",
            base_url="", boringfail_suffix="bf.test", port=port,
            port_explicit=ns.port is not None, extra="",
            page="w18-gcquiet4-gck-quiet2-pq.html", http=False,
            ip="", public_host=None, tls_mode="ca")

    old_make = C._make_cfg
    old_runner = C.RecoveryRunner
    old_sync = C._sync_integrated_server
    old_sigint = signal.getsignal(signal.SIGINT)
    try:
        C._make_cfg = lambda fg, ns: fake_cfg(ns)
        C._sync_integrated_server = lambda cfgx, srv: None
        C.RecoveryRunner = _HoldRunner
        calls["entered"] = threading.Event()
        fg = types.SimpleNamespace(ROOT=ROOT, serve_in_thread=fake_serve)

        def send_int():
            calls["entered"].wait(3.0)
            time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGINT)
        th = threading.Thread(target=send_int, daemon=True)
        th.start()
        rc = C.cmd_recover(fg, [])
        th.join(timeout=2.0)
        pid_checks["gone"] = not os.path.exists(os.path.join(
            tmp, "intcli", "data", "state", "pwn.pid"))
        ok(rc == 0 and calls["serve"] == 1 and calls["stop"] == 1 and
           pid_checks["held"] and pid_checks["gone"],
           "recover CLI integrated: SIGINT ends live hold, closes listener, "
           "removes pid")

        class _FailRunner(object):
            def __init__(self, cfgx, sinkx, opts):
                self.deps = {}
            async def run(self):
                return C.EXIT_HID_FAIL

        C.RecoveryRunner = _FailRunner
        calls.update({"serve": 0, "stop": 0})
        rc = C.cmd_recover(fg, ["--udid", "UDID-TEST"])
        ok(rc == C.EXIT_HID_FAIL and calls["serve"] == 1 and
           calls["stop"] == 1 and not os.path.exists(os.path.join(
               tmp, "intcli", "data", "state", "pwn.pid")),
           "recover CLI integrated: terminal failure closes listener/pid and "
           "keeps existing exit code")

        def bind_fail(cfgx, sinkx, srv):
            raise OSError(48, "Address already in use")
        fg2 = types.SimpleNamespace(ROOT=ROOT, serve_in_thread=bind_fail)
        rc = C.cmd_recover(fg2, ["--udid", "UDID-TEST"])
        ok(rc == C.EXIT_LISTENER_DOWN and calls["stop"] == 1,
           "recover CLI integrated: bind failure exits LISTENER_DOWN code 2")
    finally:
        C._make_cfg = old_make
        C.RecoveryRunner = old_runner
        C._sync_integrated_server = old_sync
        signal.signal(signal.SIGINT, old_sigint)

    # Real in-process TLS server + recover dry-run in a fresh process: binds
    # one listener, passes health against itself, exits cleanly with no
    # leftover pid/listener.
    import subprocess as _sp
    d2 = os.path.join(tmp, "intreal")
    os.makedirs(d2, exist_ok=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    free_port = s.getsockname()[1]
    s.close()
    cmd = [sys.executable, "-u", "-B",
           os.path.join(ROOT, "pwn_foreground.py"), "recover", "--dry-run",
           "--udid", "UDID-TEST", "--data", d2, "--port", str(free_port),
           "--no-boringfail", "--json"]
    p = _sp.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        refused = probe.connect_ex(("127.0.0.1", free_port)) != 0
    finally:
        probe.close()
    ok(p.returncode == 0 and '"dry_run": true' in p.stdout and
       '"has_levers": true' in p.stdout and refused and
       os.path.exists(os.path.join(d2, "beacons.log")) and
       not os.path.exists(os.path.join(d2, "state", "pwn.pid")),
       "recover integrated real server: binds, health-checks itself, uses "
       "Config data/port, exits with listener/pid closed")


def test_recovery_live_hold_watchdog(tmp):
    """A held page that reloads/nofakes after HOLD_OK is detected, its stale
    marker cleared, and the unbounded runner continues to a fresh HOLD_OK."""
    cfg = _rec_cfg(os.path.join(tmp, "livewatch"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    tag1 = "gh9999a"
    e1 = _emit_fn(cfg, tag1)
    seen = {}

    def _last_open_tag():
        import urllib.parse
        pu = urllib.parse.urlsplit(bk.opened[-1])
        if pu.path.startswith("/r/"):
            return pu.path[3:].split("/", 1)[0]
        q = urllib.parse.parse_qs(pu.query)
        return (q.get("u") or [""])[0]

    def emit_open(stage, payload):
        _emit_fn(cfg, _last_open_tag())(stage, payload)

    def complete_pass(emit):
        emit("pl/restored", {"ph": "restored"})
        emit("nc/done", {"ok": True})
        emit("defuse", {"ds": "0x1", "rt": "c", "cleared": 4, "rbf": 0,
                        "r28after": "0x0", "mapafter": "0x0",
                        "census": None})
        emit("budget", {"pops": 1})
        emit("sum", {"ok": True})

    def reload_tag1():
        seen["reload_t"] = clock.t
        e1("probe", {"touch": "function"})
        e1("build", {"key": "27.0"})
        e1("nofake", {"mism": 0})
        e1("done", {"err": "no-fake"})

    clock.script = [
        (1001.0, lambda: e1("pool", {"b": 1})),
        (1002.0, lambda: e1("D", {"D": "0x123"})),
        (1003.0, lambda: (e1("aftrigger", {"fired": True}),
                          e1("pl/install", {"ret": True}),
                          e1("pl/selftest", {"ok": True}),
                          e1("pl/phasec", {"ok": True}))),
        (1004.0, lambda: complete_pass(e1)),
        (1008.0, reload_tag1),
        (1011.0, lambda: emit_open("pool", {"b": 1})),
        (1012.0, lambda: emit_open("D", {"D": "0x456"})),
        (1013.0, lambda: (emit_open("aftrigger", {"fired": True}),
                          emit_open("pl/install", {"ret": True}),
                          emit_open("pl/selftest", {"ok": True}),
                          emit_open("pl/phasec", {"ok": True}))),
        (1014.0, lambda: complete_pass(lambda st, pl: emit_open(st, pl))),
    ]

    async def run_until_second_hold():
        stop = asyncio.Event()
        opts = _rec_opts(max_passes=2, hold_after_ok=True, hold_watch_s=1.0,
                         tag=tag1, seed=1000)
        runner = _new_runner(
            cfg, FakeSink(), opts,
            deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
                  "health_fn": lambda b: {"ok": True}, "stop_event": stop})
        task = asyncio.create_task(runner.run())
        for _ in range(500):
            if (runner.holding and len(runner.pass_records) >= 2):
                break
            await asyncio.sleep(0.002)
        marker = C.hold_read_marker(cfg.data)
        state = json.load(open(os.path.join(
            cfg.state, C.RECOVERY_STATE_NAME), encoding="utf-8"))
        stop.set()
        rc = await asyncio.wait_for(task, 2.0)
        return rc, runner, marker, state, list(runner.events)

    rc, runner, marker, state, events = asyncio.run(run_until_second_hold())
    verdicts = [r.get("verdict") for r in runner.pass_records]
    blob = "\n".join(events)
    ok(seen.get("reload_t") == 1008.0 and
       verdicts == ["HOLD_OK", "HOLD_OK"] and len(runner.pass_records) == 2 and
       runner.pass_records[0].get("tag") == tag1 and
       runner.pass_records[1].get("tag") == "gh1000a" and
       rc == 0 and marker and marker.get("tag") == "gh1000a" and
       state.get("verdict") == "HOLD_OK" and state.get("tag") == "gh1000a",
       "recover live watchdog: post-HOLD_OK reload clears stale marker and "
       "continues to a new-tag HOLD_OK")
    ok("HOLD_LOST tag=%s" % tag1 in blob and
       "stale marker cleared; resuming recovery" in blob and
       "live watchdog every 1.0s" in blob,
       "recover live watchdog: logs HOLD_LOST/stale-clear and watchdog rate")


# ------------------------------------------ named incident replay slices
def test_recovery_replay_incidents(tmp):
    """Replay the incident shapes from the autonomy review (no wall sleeps)."""
    # gh1798013982a: normal pass -> HOLD_OK
    cfg = _rec_cfg(os.path.join(tmp, "rp1"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    tag = "gh1798013982a"
    emit = _emit_fn(cfg, tag)
    clock.script = [
        (1001.0, lambda: emit("pool", {"b": 1})),
        (1002.0, lambda: emit("D", {"D": "0x123"})),
        (1003.0, lambda: (emit("aftrigger", {"fired": True}),
                          emit("pl/install", {"ret": True}),
                          emit("pl/selftest", {"ok": True}),
                          emit("pl/phasec", {"ok": True}))),
        (1004.0, lambda: (emit("pl/restored", {"ph": "restored"}),
                          emit("nc/done", {"ok": True}),
                          emit("defuse", {"ds": "0x1", "rt": "c",
                                          "cleared": 4, "rbf": 0,
                                          "r28after": "0x0",
                                          "mapafter": "0x0",
                                          "census": None}),
                          emit("budget", {"pops": 1}),
                          emit("sum", {"ok": True}))),
    ]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(seed=1798013982, tag_base="gh"),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    ok(rc == 0 and runner.pass_records[-1]["verdict"] == "HOLD_OK",
       "replay gh1798013982a: full pass HOLD_OK")

    # gh1798025791a: fired then D=0x0 -> fast fail, no 900s wait
    cfg2 = _rec_cfg(os.path.join(tmp, "rp2"), boot="BOOT-A")
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-A")
    tag2 = "gh1798025791a"
    emit2 = _emit_fn(cfg2, tag2)
    clock2.script = [
        (1001.0, lambda: (emit2("pool", {"b": 1}),
                          emit2("aftrigger", {"fired": True}))),
        (1002.0, lambda: emit2("D", {"D": "0x0"})),
    ]
    runner2 = _new_runner(
        cfg2, FakeSink(), _rec_opts(seed=1798025791, tag_base="gh"),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner2.run())
    rec2 = runner2.pass_records[-1]
    ok(rec2["verdict"] == "D_ZERO" and rec2["elapsed_s"] < 30.0,
       "replay gh1798025791a: fired D=0x0 fails fast (<30s simulated)")

    # gh1798022141a: fresh page GET reload -> RELOAD, no FQ
    cfg3 = _rec_cfg(os.path.join(tmp, "rp3"), boot="BOOT-A")
    clock3 = _Clock()
    bk3 = _RecBk("BOOT-A")
    tag3 = "gh1798022141a"
    get3 = _get_fn(cfg3, tag3)
    clock3.script = [(1001.0, lambda: get3()), (1002.0, lambda: get3())]
    runner3 = _new_runner(
        cfg3, FakeSink(), _rec_opts(seed=1798022141, tag_base="gh"),
        deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner3.run())
    ok(runner3.pass_records[-1]["verdict"] == "RELOAD" and bk3.fq == [],
       "replay gh1798022141a: reload detected, never FQ-reloaded")

    # gh1798013913a: concurrent stale active tag -> duplicate abort
    cfg4 = _rec_cfg(os.path.join(tmp, "rp4"), boot="BOOT-A")
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(cfg4.data, "beacons.log"), "a") as fh:
        fh.write("%s 127.0.0.1 /beacon/gh1798013913a/pool?{\"b\":1} "
                 "204 -\n" % stamp)
    clock4 = _Clock(time.time())
    bk4 = _RecBk("BOOT-A")
    runner4 = _new_runner(
        cfg4, FakeSink(), _rec_opts(seed=1798013982, tag_base="gh"),
        deps={"now_fn": clock4.now, "sleep_fn": clock4.sleep, "bk": bk4,
              "health_fn": lambda b: {"ok": True}})
    rc4 = asyncio.run(runner4.run())
    ok(rc4 == C.EXIT_DUPLICATE_TAG and bk4.opened == [],
       "replay gh1798013913a: duplicate active tag aborts before pool")

    # gh1798028630a: no pool yet -> bounded NO_POOL (not infinite)
    cfg5 = _rec_cfg(os.path.join(tmp, "rp5"), boot="BOOT-A")
    clock5 = _Clock()
    bk5 = _RecBk("BOOT-A")
    runner5 = _new_runner(
        cfg5, FakeSink(), _rec_opts(no_pool_s=5.0, seed=1798028630,
                                    tag_base="gh"),
        deps={"now_fn": clock5.now, "sleep_fn": clock5.sleep, "bk": bk5,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner5.run())
    ok(runner5.pass_records[-1]["verdict"] == "NO_POOL",
       "replay gh1798028630a: no-pool pass bounded, not infinite")


# ------------------------------------------ empirical probeD boot revalidation
def _seq_probe(results):
    """probe_fn returning scripted (verdict, D) rows with fresh probe tags."""
    seq = list(results)
    calls = []

    def probe_fn(cfg, sink, alloc, extra=None, timeout=None, boot_expect=""):
        prefix = alloc.alloc(P.PROBE_TAG_BASE)
        alloc.note_used(prefix)
        tag = prefix + "a"
        verdict_, d = seq.pop(0)
        calls.append({"tag": tag, "boot": boot_expect,
                      "verdict": verdict_, "d": d})
        R.BootLedger(cfg.state).append_probe(tag, boot_expect, d or "none",
                                             verdict_)

        async def _done():
            return {"tag": tag, "prefix": prefix, "rc": 0, "d": d,
                    "verdict": verdict_, "boot": boot_expect}
        return _done()
    probe_fn.calls = calls
    return probe_fn


def _emit_to(cfg, tag, stage, payload):
    with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
        fh.write(_beacon_line(tag, stage, payload))


def test_recovery_empirical_probe_revalidation(tmp):
    # 1) matching GOOD lock no longer skips probeD: real run_gate probes,
    #    confirm-2/settle applies, and the lock is refreshed with new evidence.
    cfg = _rec_cfg(os.path.join(tmp, "emp_lock"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    probe_fn = _seq_probe([("GOOD", "0x111"), ("GOOD", "0x222")])
    sleeps = []

    async def sleep_fn(dt):
        sleeps.append(dt)
        clock.t += float(dt)
    runner = C.RecoveryRunner(
        cfg, FakeSink(), _rec_opts(
            max_passes=1, confirm_probes=2, settle=7.5, no_pool_s=1.0),
        deps={"now_fn": clock.now, "sleep_fn": sleep_fn, "bk": bk,
              "probe_fn": probe_fn,
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    lock = R.BootLock(R.lock_path(cfg)).read()
    blob = "\n".join(runner.events)
    ok(len(probe_fn.calls) == 2 and
       [c["boot"] for c in probe_fn.calls] == ["BOOT-A", "BOOT-A"],
       "recover empirical probe: lock-first no longer skips probeD")
    ok(7.5 in sleeps, "recover empirical probe: confirm-2 uses the settle gap")
    ok(lock.get("mode") == "good" and lock.get("draw") == "0x222" and
       lock.get("evidence") == ["pf1000a", "pf1001a"],
       "recover empirical probe: confirmed GOOD refreshes GOOD lock/evidence")
    ok(runner.boot_gate_probe and
       runner.boot_gate_probe.get("D") == "0x222" and
       runner.boot_gate_probe.get("confirms") == ["0x111", "0x222"] and
       "PROBE-EVIDENCE phase=boot-gate" in blob and
       "lock-first trust removed" in blob,
       "recover empirical probe: probeD evidence is logged/visible")
    ok(rc == C.EXIT_RETRIES_EXHAUSTED and runner.pass_records and
       runner.pass_records[-1].get("probeD") == "0x222",
       "recover empirical probe: pass record carries boot probeD evidence")

    # 2) UNKNOWN reprobes the same boot and never reboots.
    cfg2 = _rec_cfg(os.path.join(tmp, "emp_unknown"), boot="BOOT-A")
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-A")
    probe2 = _seq_probe([("UNKNOWN", ""), ("GOOD", "0x555")])
    rerolls = []

    async def reroll_fn(*a, **k):
        rerolls.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B",
                "reason": ""}
    runner2 = C.RecoveryRunner(
        cfg2, FakeSink(), _rec_opts(
            max_passes=1, confirm_probes=1, settle=0, no_pool_s=1.0,
            reroll=True, max_probes=3),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "probe_fn": probe2, "reroll_fn": reroll_fn,
              "health_fn": lambda b: {"ok": True}})
    rc2 = asyncio.run(runner2.run())
    ok(len(probe2.calls) == 2 and rerolls == [] and bk2.reboots == 0 and
       probe2.calls[1]["boot"] == "BOOT-A",
       "recover empirical probe: UNKNOWN reprobes same boot, no reboot")
    ok(R.BootLock(R.lock_path(cfg2)).read().get("draw") == "0x555",
       "recover empirical probe: GOOD after UNKNOWN locks the confirmed draw")

    # 3) BAD-DRAW under a matching GOOD lock is lock-conflict/unstable; no
    #    reboot is issued and the lock is invalidated to degraded.
    cfg3 = _rec_cfg(os.path.join(tmp, "emp_badlock"), boot="BOOT-A")
    R.BootLock(R.lock_path(cfg3)).write("BOOT-A", draw="0xaaa",
                                        evidence=["pf0a"])
    clock3 = _Clock()
    bk3 = _RecBk("BOOT-A")
    probe3 = _seq_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")])
    sink3 = FakeSink()
    runner3 = C.RecoveryRunner(
        cfg3, sink3, _rec_opts(
            max_passes=1, confirm_probes=1, settle=0, reroll=False,
            max_probes=2),
        deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
              "probe_fn": probe3, "health_fn": lambda b: {"ok": True}})
    rc3 = asyncio.run(runner3.run())
    lk3 = R.BootLock(R.lock_path(cfg3)).read()
    ok(rc3 == C.EXIT_BOOT_GATE_STOP and bk3.reboots == 0 and
       bk3.opened == [],
       "recover empirical probe: BAD-DRAW under lock stops without reboot")
    ok(lk3.get("mode") == "degraded" and lk3.get("draw") == "0x0" and
       any("LOCK-CONFLICT" in t for _k, t in sink3.lines) and
       any("LOCK-INVALIDATED" in t for _k, t in sink3.lines),
       "recover empirical probe: BAD-DRAW under lock conflict/degraded")

    # 4) in-chain D=0x0 is a landing miss, not a boot measurement: no probeD
    #    revalidation cycle, GOOD lock retained, retry with a fresh tag.
    cfg4 = _rec_cfg(os.path.join(tmp, "emp_dzero_ok"), boot="BOOT-A")
    clock4 = _Clock()
    bk4 = _RecBk("BOOT-A")
    probe4 = _seq_probe([("GOOD", "0x111"), ("GOOD", "0x222")])
    emit4 = _emit_fn(cfg4, "gh1001a")
    clock4.script = [
        (1001.0, lambda: emit4("pool", {"b": 1})),
        (1002.0, lambda: emit4("D", {"D": "0x0"})),
    ]
    runner4 = C.RecoveryRunner(
        cfg4, FakeSink(), _rec_opts(
            max_passes=1, confirm_probes=1, settle=0, poll_s=1.0),
        deps={"now_fn": clock4.now, "sleep_fn": clock4.sleep, "bk": bk4,
              "probe_fn": probe4, "health_fn": lambda b: {"ok": True}})
    rc4 = asyncio.run(runner4.run())
    rec4 = runner4.pass_records[-1]
    blob4 = "\n".join(runner4.events)
    ok(len(probe4.calls) == 1 and
       [c["boot"] for c in probe4.calls] == ["BOOT-A"] and
       rec4["verdict"] == "D_ZERO" and
       rec4.get("boot_revalidated_good") is None and
       rec4.get("revalidation") is None and
       rec4.get("probeD") == "0x111",
       "recover revalidate: D_ZERO landing miss skips probeD revalidation")
    ok("no probeD revalidation" in blob4,
       "recover revalidate: landing miss logs GOOD lock retained")
    ok(R.BootLock(R.lock_path(cfg4)).read().get("draw") == "0x111",
       "recover revalidate: landing miss keeps the original GOOD lock")

    # 5) stage/uc1 + stage/pe bad boot class (bucket and no-class) triggers
    #    same-boot revalidation; child-tag stage beacons are parsed/tracked.
    for name, uc1x, pex, expect_cls in (
            ("bucket", "0x1234", "0x0", "bad(bucket)"),
            ("noclass", "0x0", "0x0", "bad(no-class)")):
        cfgs = _rec_cfg(os.path.join(tmp, "emp_stage_" + name),
                        boot="BOOT-A")
        clocks = _Clock()
        bks = _RecBk("BOOT-A")
        emit_child = lambda st, pl, c=cfgs: _emit_to(
            c, "gh1000ab0", st, pl)
        calls = []

        async def reval_stage(*a, **k):
            calls.append(1)
            return _ok_gate_result(tag="pf-stage", d="0x777",
                                   boot="BOOT-A")
        clocks.script = [
            (1001.0, lambda: _emit_to(cfgs, "gh1000a", "pool", {"b": 1})),
            (1002.0, lambda: _emit_to(cfgs, "gh1000a", "D",
                                      {"D": "0x123"})),
            (1003.0, lambda: emit_child(
                "stage/uc1", {"st": "uc1", "n": 1,
                              "dump": {"clientX": uc1x}})),
            (1004.0, lambda: emit_child(
                "stage/pe", {"st": "pe", "n": 1,
                             "dump": {"clientX": pex}})),
        ]
        runner_s = _new_runner(
            cfgs, FakeSink(), _rec_opts(max_passes=1, poll_s=1.0),
            deps={"now_fn": clocks.now, "sleep_fn": clocks.sleep,
                  "bk": bks, "revalidate_fn": reval_stage,
                  "health_fn": lambda b: {"ok": True}})
        asyncio.run(runner_s.run())
        recs = runner_s.pass_records[-1]
        ok(recs["verdict"] == "STAGE_BAD" and len(calls) == 1 and
           recs.get("stage_probe", {}).get("class") == expect_cls and
           recs.get("revalidation", {}).get("verdict") == "GOOD",
           "recover revalidate: stage/uc1+pe %s triggers probeD revalidation"
           % expect_cls)

    # 5b) gate failure/veto (even after a fired trigger) triggers same-boot
    #     probeD revalidation; nonzero probeD keeps retrying.
    for name, stage, payload, expect_verdict in (
            ("install_false", "pl/install", {"ret": False}, "GATE_FAIL"),
            ("veto", "veto", {"why": "bad"}, "GATE_FAIL")):
        cfgg = _rec_cfg(os.path.join(tmp, "emp_gate_" + name),
                        boot="BOOT-A")
        clockg = _Clock()
        bkg = _RecBk("BOOT-A")
        reval_g = []

        async def reval_gate(*a, **k):
            reval_g.append(1)
            return _ok_gate_result(tag="pf-gate-fail", d="0x999",
                                   boot="BOOT-A")
        emitg = _emit_fn(cfgg, "gh1000a")
        clockg.script = [
            (1001.0, lambda: emitg("pool", {"b": 1})),
            (1002.0, lambda: emitg("aftrigger", {"fired": True})),
            (1003.0, lambda: emitg(stage, payload)),
        ]
        runnerg = _new_runner(
            cfgg, FakeSink(), _rec_opts(max_passes=1, poll_s=1.0),
            deps={"now_fn": clockg.now, "sleep_fn": clockg.sleep,
                  "bk": bkg, "revalidate_fn": reval_gate,
                  "health_fn": lambda b: {"ok": True}})
        asyncio.run(runnerg.run())
        recg = runnerg.pass_records[-1]
        ok(recg["verdict"] == expect_verdict and len(reval_g) == 1 and
           recg.get("revalidation", {}).get("verdict") == "GOOD" and
           recg.get("boot_revalidated_good") is True,
           "recover revalidate: gate failure/veto (%s) triggers same-boot "
           "probeD revalidation" % name)

    # 6) probeD nonzero after D_ZERO keeps retrying into the next pass.
    cfg6 = _rec_cfg(os.path.join(tmp, "emp_retry"), boot="BOOT-A")
    clock6 = _Clock()
    bk6 = _RecBk("BOOT-A")
    emit6a = _emit_fn(cfg6, "gh1000a")
    emit6b = _emit_fn(cfg6, "gh1001a")
    reval_calls6 = []

    async def reval_good6(*a, **k):
        reval_calls6.append(1)
        return _ok_gate_result(tag="pf-retry", d="0x888", boot="BOOT-A")
    clock6.script = [
        (1001.0, lambda: emit6a("pool", {"b": 1})),
        (1002.0, lambda: emit6a("D", {"D": "0x0"})),
        (1004.0, lambda: emit6b("pool", {"b": 1})),
        (1005.0, lambda: emit6b("D", {"D": "0x456"})),
        (1006.0, lambda: (emit6b("aftrigger", {"fired": True}),
                          emit6b("pl/install", {"ret": True}),
                          emit6b("pl/selftest", {"ok": True}),
                          emit6b("pl/phasec", {"ok": True}))),
        (1007.0, lambda: (emit6b("pl/restored", {"ph": "restored"}),
                          emit6b("nc/done", {"ok": True}),
                          emit6b("defuse", {"ds": "0x1", "rt": "c",
                                           "cleared": 4, "rbf": 0,
                                           "r28after": "0x0",
                                           "mapafter": "0x0",
                                           "census": None}),
                          emit6b("budget", {"pops": 1}),
                          emit6b("sum", {"ok": True}))),
    ]
    runner6 = _new_runner(
        cfg6, FakeSink(), _rec_opts(max_passes=2, poll_s=1.0, seed=1000,
                                    backoff_s=0.0),
        deps={"now_fn": clock6.now, "sleep_fn": clock6.sleep, "bk": bk6,
              "revalidate_fn": reval_good6,
              "health_fn": lambda b: {"ok": True}})
    rc6 = asyncio.run(runner6.run())
    ok(rc6 == 0 and [r["verdict"] for r in runner6.pass_records] ==
       ["D_ZERO", "HOLD_OK"] and reval_calls6 == [] and
       runner6.pass_records[0].get("boot_revalidated_good") is None,
       "recover revalidate: landing miss retries next pass without probeD")

    # 7) independent probeD 0x0 on a revalidated non-landing failure marks the
    #    boot empirically degraded/bad, invalidates the GOOD lock and stops
    #    without any reboot (landing misses themselves never revalidate).
    cfg7 = _rec_cfg(os.path.join(tmp, "emp_degraded"), boot="BOOT-A")
    clock7 = _Clock()
    bk7 = _RecBk("BOOT-A")
    probe7 = _seq_probe([("GOOD", "0x111"), ("BAD-DRAW", "0x0"),
                         ("BAD-DRAW", "0x0")])
    emit7 = _emit_fn(cfg7, "gh1001a")
    clock7.script = [
        (1001.0, lambda: emit7("pool", {"b": 1})),
        (1002.0, lambda: emit7("aftrigger", {"fired": True})),
        (1003.0, lambda: emit7("pl/install", {"ret": False})),
    ]
    runner7 = C.RecoveryRunner(
        cfg7, FakeSink(), _rec_opts(
            max_passes=1, confirm_probes=1, settle=0, poll_s=1.0,
            reroll=False),
        deps={"now_fn": clock7.now, "sleep_fn": clock7.sleep, "bk": bk7,
              "probe_fn": probe7, "health_fn": lambda b: {"ok": True}})
    rc7 = asyncio.run(runner7.run())
    rec7 = runner7.pass_records[-1]
    lock7 = R.BootLock(R.lock_path(cfg7)).read()
    state7 = json.load(open(os.path.join(
        cfg7.state, C.RECOVERY_STATE_NAME), encoding="utf-8"))
    blob7 = "\n".join(runner7.events)
    ok(rc7 == C.EXIT_BOOT_GATE_STOP and bk7.reboots == 0 and
       rec7["verdict"] == "BOOT_DEGRADED" and
       rec7.get("boot_degraded") is True and
       rec7.get("probeD") == "0x0" and
       rec7.get("revalidation", {}).get("verdict") == "BAD-DRAW",
       "recover revalidate: probeD 0x0 marks boot degraded/bad, no reboot")
    ok(lock7.get("mode") == "degraded" and lock7.get("draw") == "0x0" and
       state7.get("verdict") == "BOOT_DEGRADED" and
       state7.get("probeD") == "0x0" and
       "PROBE-REVALIDATE BAD-DRAW" in blob7 and
       "BOOT_DEGRADED" in blob7,
       "recover revalidate: degraded lock/state/probeD clearly recorded")

    # 8) valid hold marker / held page: no probe and no reload ever.
    cfg8 = _rec_cfg(os.path.join(tmp, "emp_held"), boot="BOOT-A")
    C.hold_write_marker(cfg8.data, {"ok": True, "tag": "held1a",
                                    "at": "2026-12-23T00:00:00Z"})
    clock8 = _Clock()
    bk8 = _RecBk("BOOT-A")
    gate_calls8, reval_calls8 = [], []

    async def gate8(*a, **k):
        gate_calls8.append(1)
        return _ok_gate_result()

    async def reval8(*a, **k):
        reval_calls8.append(1)
        return _ok_gate_result()
    runner8 = C.RecoveryRunner(
        cfg8, FakeSink(), _rec_opts(skip_health=True),
        deps={"now_fn": clock8.now, "sleep_fn": clock8.sleep, "bk": bk8,
              "gate_fn": gate8, "revalidate_fn": reval8,
              "health_fn": lambda b: {"ok": True}})
    rc8 = asyncio.run(runner8.run())
    ok(rc8 == C.EXIT_ERROR and gate_calls8 == [] and reval_calls8 == [] and
       bk8.opened == [] and bk8.fq == [] and
       C.hold_read_marker(cfg8.data) is not None,
       "recover held marker: no probeD/gate/open/reload while held")

    # marker appearing mid-pass also blocks revalidation (and the next pass).
    cfg9 = _rec_cfg(os.path.join(tmp, "emp_held_mid"), boot="BOOT-A")
    clock9 = _Clock(time.time())
    bk9 = _RecBk("BOOT-A")
    reval_calls9 = []

    async def reval9(*a, **k):
        reval_calls9.append(1)
        return _ok_gate_result()
    t9 = clock9.t
    emit9 = _emit_fn(cfg9, "gh1000a")

    def mark_held():
        C.hold_write_marker(cfg9.data, {"ok": True, "tag": "gh1000a",
                                        "at": "2026-12-23T00:00:00Z"})
        emit9("pl/install", {"ret": False})
    clock9.script = [(t9 + 1.0, mark_held)]
    runner9 = _new_runner(
        cfg9, FakeSink(), _rec_opts(
            max_passes=2, poll_s=1.0, active_window_s=1800.0),
        deps={"now_fn": clock9.now, "sleep_fn": clock9.sleep, "bk": bk9,
              "revalidate_fn": reval9,
              "health_fn": lambda b: {"ok": True}})
    rc9 = asyncio.run(runner9.run())
    blob9 = "\n".join(runner9.events)
    ok(rc9 == C.EXIT_ERROR and reval_calls9 == [] and
       len(bk9.opened) == 1 and bk9.fq == [] and
       "PROBE-REVALIDATE skipped" in blob9,
       "recover held marker: mid-pass marker blocks probeD revalidation")


def test_geometry_reroll_rule(tmp):
    import pwn_reroll as R
    cfg = _rec_cfg(os.path.join(tmp, "geo"), boot="BOOT-A")
    R.BootLock(R.lock_path(cfg)).write("BOOT-A", draw="0x111",
                                       evidence=["pf0a"])
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    rerolls = []

    async def fake_reroll(cfgx, sinkx, **kw):
        rerolls.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B",
                "reason": ""}

    runner = C.RecoveryRunner(
        cfg, FakeSink(), _rec_opts(max_passes=1, poll_s=1.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "reroll_fn": fake_reroll,
              "health_fn": lambda b: {"ok": True}})
    calls = []

    async def fake_gate(alloc):
        calls.append(1)
        return None

    runner._boot_gate = fake_gate
    for i in range(11):
        rec = {"verdict": "D_ZERO", "D": "0x0", "D_A": "0x111c868a0",
               "boot": "BOOT-A", "tag": "gh%da" % i, "pass": i + 1}
        runner._record_landing(rec)
        ok(asyncio.run(runner._geometry_reroll(rec, None)) is None,
           "geometry-reroll: landing %d does not reroll before threshold"
           % (i + 1))
    rec12 = {"verdict": "D_ZERO", "D": "0x0", "D_A": "0x111c868a0",
             "boot": "BOOT-A", "tag": "gh11a", "pass": 12}
    runner._record_landing(rec12)
    ok(asyncio.run(runner._geometry_reroll(rec12, None)) == "continue" and
       calls == [1] and rerolls == [1] and
       R.BootLock(R.lock_path(cfg)).read().get("mode") == "degraded",
       "geometry-reroll: 12th zero-normal landing degrades lock, forces "
       "iPhone reroll and re-enters gate")
    cfg2 = _rec_cfg(os.path.join(tmp, "geo2"), boot="BOOT-B")
    R.BootLock(R.lock_path(cfg2)).write("BOOT-B", draw="0x222",
                                        evidence=["pf0b"])
    runner2 = C.RecoveryRunner(
        cfg2, FakeSink(), _rec_opts(max_passes=1, poll_s=1.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "reroll_fn": fake_reroll,
              "health_fn": lambda b: {"ok": True}})
    runner2._boot_gate = fake_gate
    for i in range(12):
        rec = {"verdict": "D_ZERO" if i < 11 else "RELOAD",
               "D": "0x0" if i < 11 else "0x111d00000",
               "D_A": "0x111c868a0", "boot": "BOOT-B",
               "tag": "gh%da" % i, "pass": i + 1}
        runner2._record_landing(rec)
        ok(asyncio.run(runner2._geometry_reroll(rec, None)) is None,
           "geometry-reroll: normal landing suppresses reroll")
    ok(R.BootLock(R.lock_path(cfg2)).read().get("mode") == "good" and
       rerolls == [1],
       "geometry-reroll: GOOD lock retained and no reroll with normal landing")


def test_boot_gate_lock_conflict_auto_reroll(tmp):
    cfg = _rec_cfg(os.path.join(tmp, "gate_auto"), boot="BOOT-A")
    R.BootLock(R.lock_path(cfg)).write("BOOT-A", draw="0x111",
                                       evidence=["pf0a"])
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    calls = []

    async def gate_fn():
        calls.append(1)
        if len(calls) == 1:
            R.BootLock(R.lock_path(cfg)).invalidate(
                session="BOOT-A", draw="0x0", evidence=["pf0a", "pf1a"],
                reason="re-observed BAD-DRAW")
            return {"verdict": "BAD-DRAW", "stop": True,
                    "lock_conflict": True, "lock_invalidated": True,
                    "confirm_bad": 2, "boot": "BOOT-A", "rerolls": 0,
                    "history": []}
        bk.boot = "BOOT-B"
        R.BootLock(R.lock_path(cfg)).write("BOOT-B", draw="0x222",
                                           evidence=["pf1b", "pf2b"])
        return {"verdict": "GOOD", "stop": False, "boot": "BOOT-B",
                "confirms": ["0x222", "0x222"], "rerolls": 1,
                "history": [], "attach_base": ""}

    runner = C.RecoveryRunner(
        cfg, FakeSink(), _rec_opts(max_passes=1, poll_s=1.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "gate_fn": gate_fn,
              "health_fn": lambda b: {"ok": True}})
    res = asyncio.run(runner._boot_gate(None))
    blob = "\n".join(runner.events)
    lk = R.BootLock(R.lock_path(cfg)).read()
    ok(res is None and calls == [1, 1] and
       lk.get("mode") == "good" and lk.get("session") == "BOOT-B" and
       "re-entering boot gate" in blob,
       "boot-gate: BAD-DRAW lock conflict degrades lock, re-enters gate "
       "once and locks the rerolled GOOD boot")


# ----------------------------------------------------- server telemetry
def test_server_status_telemetry(tmp):
    import server as S
    old = (S.DATA, S.LOG, S.EVENTS, S.DECODED, S.PORT, S.TLS_MODE,
           S.PUBLIC_HOST, S._EV_CACHE.get("stamp"),
           list(S._EV_CACHE.get("rows") or []),
           dict(S._EV_CACHE.get("by_tag") or {}))
    data = os.path.join(tmp, "srvdata")
    os.makedirs(os.path.join(data, "state"))
    S.DATA = data
    S.LOG = os.path.join(data, "beacons.log")
    S.EVENTS = os.path.join(data, "w18-events.jsonl")
    S.DECODED = os.path.join(data, "beacons-decoded.log")
    S.PORT = 8443
    S.TLS_MODE = "boringfail"
    S.PUBLIC_HOST = "web--169-254-178-70.bf.test"
    S._EV_CACHE.update({"stamp": None, "rows": [], "by_tag": {}})
    try:
        old_stall = os.environ.get("W18_STALL_MS")
        try:
            os.environ.pop("W18_STALL_MS", None)
            ok(S._stall_ms() == 500 and S._is_decoy("/stall?f=1") and
               S._is_decoy("/stallfast?f=1"),
               "server: /stall* decoy defaults to a 500 ms font stall")
            os.environ["W18_STALL_MS"] = "0"
            ok(S._stall_ms() == 0,
               "server: W18_STALL_MS=0 overrides the stall delay")
            os.environ["W18_STALL_MS"] = "bad"
            ok(S._stall_ms() == 500,
               "server: invalid W18_STALL_MS falls back to 500 ms")
        finally:
            if old_stall is None:
                os.environ.pop("W18_STALL_MS", None)
            else:
                os.environ["W18_STALL_MS"] = old_stall
        with open(os.path.join(data, "state", "boot-lock.json"), "w") as fh:
            json.dump({"session": "BOOT-TELEM", "mode": "good",
                       "draw": "0x123", "udid": "SHOULD-NOT-LEAK"}, fh)
        now0 = time.time()
        with open(S.LOG, "w") as fh:
            for i, (st, payload) in enumerate([
                    ("probe", {"x": 1}), ("s1built", {"bytes": 1}),
                    ("setup", {"ok": True}), ("probeD", {"D": "0x123"}),
                    ("D", {"D": "0x123"}),
                    ("pl/install", {"ret": True}),
                    ("pl/selftest", {"ok": True}),
                    ("pl/phasec", {"ok": True})]):
                stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                      time.gmtime(now0 - 100 + i))
                fh.write("%s 127.0.0.1 /beacon/g1a/%s?%s 204 -\n"
                         % (stamp, st, json.dumps(payload)))
        with open(S.EVENTS, "w") as fh:
            for i, tag in enumerate(("g1a", "g1a", "old9a")):
                stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z",
                                      time.gmtime(now0 - 90 + i))
                fh.write(json.dumps({
                    "ts": stamp, "kind": "req",
                    "port": 8443, "path":
                    "/w18-gcquiet4-gck-quiet2-pq.html", "q": {"u": tag},
                    "status": 200, "bytes": 1000, "tag": tag,
                    "stage": "asset", "verdict": "ok",
                    "critical": False}) + "\n")
        ok(not hasattr(S, "_rebuild") and not hasattr(S, "_load_events"),
           "server: historical startup rebuild/replay code removed")
        tel = S._recovery_telemetry("g1a")
        ok(tel["boot_session"] == "BOOT-TELEM" and
           tel["boot_lock_mode"] == "good",
           "status telemetry: boot session/mode exposed from boot lock")
        ok(tel["probe_phase"] == "gates" and tel["probeD"] == "0x123" and
           tel["first_req_s"] is not None and
           tel["s1built_s"] is not None and tel["setup_s"] is not None and
           tel["age_s"] is not None and
           (tel.get("probeD_evidence") or {}).get("D") == "0x123",
           "status telemetry: probe phase/first_req/s1built/setup/probeD/age")
        ok(tel["page_gets"] == 2 and tel["reloads"] == 1,
           "status telemetry: page GET/reload count derived from events")
        ok("old9a" in tel["active_tags"] and
           len(tel["duplicate_tags"]) >= 1,
           "status telemetry: duplicate active tags are surfaced")
        ok(tel["listener"]["port"] == 8443 and
           tel["listener"]["scheme"] == "https" and
           tel["listener"]["tls_mode"] == "boringfail" and
           tel["listener"]["public_host"] ==
           "web--169-254-178-70.bf.test" and
           "SHOULD-NOT-LEAK" not in json.dumps(tel) and
           "PRIVATE KEY" not in json.dumps(tel),
           "status telemetry: listener health/public_host exposed, no "
           "sensitive leak")
        vf = S._verdict_fields("g1a")
        ok(vf["boot_mode"] == "good" and
           vf["probe"].get("no_automation") is True,
           "status: no-automation gates + nonzero D yields meaningful "
           "boot_mode=good")
        # _status doc includes additive telemetry
        old_params = S.params_doc
        S.params_doc = lambda: {"ok": True, "levers": "cv=1"}
        try:
            grab = B.DocGrab()
            S.Handler._status(grab)
            doc = json.loads(grab.body.decode())
        finally:
            S.params_doc = old_params
        ok(doc.get("boot_session") == "BOOT-TELEM" and
           "telemetry" in doc and doc.get("listener", {}).get("port") == 8443
           and doc.get("listener", {}).get("public_host") ==
           "web--169-254-178-70.bf.test"
           and "SHOULD-NOT-LEAK" not in grab.body.decode(),
           "status: /status JSON includes additive recovery telemetry")
    finally:
        (S.DATA, S.LOG, S.EVENTS, S.DECODED, S.PORT, S.TLS_MODE,
         S.PUBLIC_HOST, stamp, rows, by_tag) = old
        S._EV_CACHE.update({"stamp": stamp, "rows": rows, "by_tag": by_tag})


def test_hold_marker_epoch_and_reconcile(tmp):
    data = os.path.join(tmp, "markrec", "data")
    os.makedirs(os.path.join(data, "state"), exist_ok=True)
    proof = {"ok": True, "tag": "held1a", "verified_level": "script-verified",
             "script_verified": True, "checks": {}, "gates": {}}
    ok(C.hold_write_marker(data, proof, url="https://x/r/held1a",
                           epoch=1000.0, verified=True),
       "marker: extended structured marker writes")
    mk = C.hold_read_marker(data)
    ok(mk.get("epoch") == 1000.0 and mk.get("verified") is True,
       "marker: existing recovery-HOLD-OK.json carries epoch/verified "
       "(no parallel marker)")
    now = 2000.0
    r = C.hold_reconcile_marker(data, mk, wc_pids="", now=now)
    ok(r["action"] == "release",
       "marker reconcile: no WebContent + no fresh beacons => auto-release")
    r = C.hold_reconcile_marker(data, mk, wc_pids='{"pid":"7"}', now=now)
    ok(r["action"] == "block" and r["reason"] == "webcontent-live",
       "marker reconcile: live WebContent blocks for operator")
    with open(os.path.join(data, "beacons.log"), "a") as fh:
        fh.write("1990-01-01T00:20:00Z 1.2.3.4 /beacon/held1a/probe?{} 204 -\n")
    r = C.hold_reconcile_marker(data, mk, wc_pids="", now=now)
    ok(r["action"] == "block" and r["reason"] == "fresh-beacons-for-epoch",
       "marker reconcile: fresh beacon for epoch blocks for operator")
    old = dict(mk)
    old.pop("epoch")
    r = C.hold_reconcile_marker(data, old, wc_pids="", now=now)
    ok(r["action"] == "block",
       "marker reconcile: legacy marker without epoch blocks (no blind "
       "release)")
    # runner auto-releases strong-death stale marker, never kills/navigates
    cfg = _rec_cfg(os.path.join(tmp, "markauto"), boot="BOOT-A")
    C.hold_write_marker(cfg.data, {"ok": True, "tag": "heldold",
                                   "at": "2026-12-23T00:00:00Z"},
                        epoch=900.0, verified=True)
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    emit = _emit_fn(cfg, "gh1000a")
    clock.script = [(1001.0, lambda: emit("D", {"D": "0x0"}))]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "wc_fn": lambda: "", "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    ok(C.hold_read_marker(cfg.data) is None and
       runner.pass_records[-1]["verdict"] == "D_ZERO" and
       len(bk.opened) == 1 and
       any("STALE-HOLD-MARKER auto-released" in e for e in runner.events),
       "marker reconcile: runner auto-releases stale marker on strong death "
       "evidence and proceeds; held page is not touched")


def test_recovery_transaction_contract(tmp):
    # legacy prepare_fn bypass (tuple) is fail-closed, never a clean start
    cfg = _rec_cfg(os.path.join(tmp, "txn_bypass"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "prepare_fn": lambda tag, run: ("1", "1", "1", "1"),
              "health_fn": lambda b: {"ok": True}})
    rc = asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rec["verdict"] == "FQ_UNVERIFIED" and bk.opened == [] and
       bk.clean_starts == [],
       "transaction: prepare_fn legacy bypass rejected fail-closed "
       "(verified clean-start contract required)")
    # W18_SKIP_FQ / unverified clean_start result rejected
    cfg2 = _rec_cfg(os.path.join(tmp, "txn_skip"), boot="BOOT-A")
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-A")
    runner2 = _new_runner(
        cfg2, FakeSink(), _rec_opts(),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "clean_start_fn": lambda tag, run: {
                  "ok": False, "verified": False, "epoch": None,
                  "verdict": "FQ_SKIP_UNVERIFIED",
                  "detail": "W18_SKIP_FQ diagnostic"},
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner2.run())
    rec2 = runner2.pass_records[-1]
    ok(rec2["verdict"] == "FQ_UNVERIFIED" and bk2.opened == [],
       "transaction: unverified W18_SKIP_FQ clean start rejected")
    # --no-pre-open is diagnostic only; clean_start still mandatory
    cfg3 = _rec_cfg(os.path.join(tmp, "txn_nopre"), boot="BOOT-A")
    clock3 = _Clock()
    bk3 = _RecBk("BOOT-A")
    emit3 = _emit_fn(cfg3, "gh1000a")
    clock3.script = [(1001.0, lambda: emit3("D", {"D": "0x0"}))]
    runner3 = _new_runner(
        cfg3, FakeSink(), _rec_opts(no_pre_open=True),
        deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner3.run())
    rec3 = runner3.pass_records[-1]
    ok(rec3.get("pre_open_bypass_rejected") is True and
       bk3.clean_starts == ["gh1000a"],
       "transaction: --no-pre-open cannot bypass verified clean_start")
    # held marker appearing before nofake FQ blocks clean_start/explicit open
    cfg4 = _rec_cfg(os.path.join(tmp, "txn_heldfq"), boot="BOOT-A")
    clock4 = _Clock()
    bk4 = _RecBk("BOOT-A")
    emit4 = _emit_fn(cfg4, "gh1000a")

    def mark_and_nofake():
        C.hold_write_marker(cfg4.data, {"ok": True, "tag": "gh1000a",
                                        "at": "2026-12-23T00:00:00Z"})
        emit4("nofake", {"mism": 1})
        emit4("done", {"err": "no-fake"})
    clock4.script = [(1001.0, mark_and_nofake)]
    runner4 = _new_runner(
        cfg4, FakeSink(), _rec_opts(),
        deps={"now_fn": clock4.now, "sleep_fn": clock4.sleep, "bk": bk4,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner4.run())
    rec4 = runner4.pass_records[-1]
    ok(rec4["verdict"] == "FQ_BLOCKED" and len(bk4.opened) == 1 and
       len(bk4.clean_starts) == 1 and
       C.hold_read_marker(cfg4.data) is not None,
       "transaction: held marker blocks FQ clean_start and explicit reopen")
    # stale marker runner: touched page only after release above (already)


def test_recovery_phase_reload_and_dhigh(tmp):
    def ts(epoch, ms=False):
        s = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch))
        return s + (".000Z" if ms else "Z")

    def add_get(cfg, tag, epoch):
        with open(os.path.join(cfg.data, "w18-events.jsonl"), "a") as fh:
            fh.write(json.dumps({
                "ts": ts(epoch, True), "kind": "req",
                "path": "/w18-gcquiet4-gck-quiet2-pq.html", "tag": tag,
                "q": {"u": tag}, "method": "GET", "status": 200}) + "\n")

    def emit_ts(cfg, tag, epoch, stage, payload):
        with open(os.path.join(cfg.data, "beacons.log"), "a") as fh:
            fh.write("%s 127.0.0.1 /beacon/%s/%s?%s 204 -\n"
                     % (ts(epoch), tag, stage, json.dumps(payload)))

    # 1) low-D post-trigger reload is detected immediately via
    #    reload_after_trigger, not left in POOL2 until FIRED_TIMEOUT.
    cfg = _rec_cfg(os.path.join(tmp, "phase_trig"), boot="BOOT-A")
    clock = _Clock()
    tag = "gh1000a"

    class _PhaseBk(_RecBk):
        async def bk_open_url(self, url, run=None):
            rec = await _RecBk.bk_open_url(self, url, run)
            if len(self.opened) == 1:
                _append_hop(cfg, tag, ts(clock.now(), True))
                add_get(cfg, tag, clock.now())
            return rec

        async def bk_reload_page(self, tag=""):
            add_get(cfg, tag, clock.now())
            return {"ok": True, "mode": "eval-reload", "tag": tag,
                    "page_id": "1", "detail": "ok"}

    bk = _PhaseBk("BOOT-A")
    clock.script = [
        (1001.0, lambda: (emit_ts(cfg, tag, 1001.0, "nofake",
                                  {"mism": 0}),
                          emit_ts(cfg, tag, 1001.0, "done",
                                  {"err": "no-fake"}))),
        (1002.0, lambda: emit_ts(cfg, tag, 1002.0, "pool", {"b": 1})),
        (1003.0, lambda: emit_ts(cfg, tag, 1003.0, "D",
                                 {"D": "0x111578850"})),
        (1004.0, lambda: emit_ts(cfg, tag, 1004.0, "aftrigger",
                                 {"fired": True, "lists": 80})),
        (1005.0, lambda: add_get(cfg, tag, 1005.0)),
    ]
    runner = _new_runner(
        cfg, FakeSink(), _rec_opts(poll_s=1.0, restore_s=100.0,
                                   fired_s=900.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    ok(rec["verdict"] == "RELOAD" and rec["elapsed_s"] < 30.0 and
       "after trigger/landing" in (rec.get("detail") or ""),
       "reload-phase: post-trigger low-D reload is immediate RELOAD "
       "(not FIRED_TIMEOUT)")

    # 2) eval reload emits 1 GET; once the short grace window expires the
    #    allowance locks to observed counts and a later GET is RELOAD.
    cfg2 = _rec_cfg(os.path.join(tmp, "phase_grace"), boot="BOOT-A")
    clock2 = _Clock()
    tag2 = "gh1000a"

    class _PhaseBk2(_RecBk):
        async def bk_open_url(self, url, run=None):
            rec = await _RecBk.bk_open_url(self, url, run)
            if len(self.opened) == 1:
                _append_hop(cfg2, tag2, ts(clock2.now(), True))
                add_get(cfg2, tag2, clock2.now())
            return rec

        async def bk_reload_page(self, tag=""):
            add_get(cfg2, tag, clock2.now())
            return {"ok": True, "mode": "eval-reload", "tag": tag,
                    "page_id": "1", "detail": "ok"}

    bk2 = _PhaseBk2("BOOT-A")
    clock2.script = [
        (1001.0, lambda: (emit_ts(cfg2, tag2, 1001.0, "nofake",
                                  {"mism": 0}),
                          emit_ts(cfg2, tag2, 1001.0, "done",
                                  {"err": "no-fake"}))),
        (1002.0, lambda: emit_ts(cfg2, tag2, 1002.0, "pool", {"b": 1})),
        (1007.0, lambda: add_get(cfg2, tag2, 1007.0)),
    ]
    runner2 = _new_runner(
        cfg2, FakeSink(), _rec_opts(poll_s=1.0, restore_s=100.0),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner2.run())
    rec2 = runner2.pass_records[-1]
    ok(rec2["verdict"] == "RELOAD" and rec2["elapsed_s"] < 30.0 and
       "page reload/new GET" in (rec2.get("detail") or ""),
       "reload-phase: grace expires then extra GET is immediate RELOAD")

    # 3) high D fails fast as D_HIGH when hdprobe is disabled (W18_HDPROBE=0)
    old_hd3 = os.environ.get("W18_HDPROBE")
    os.environ["W18_HDPROBE"] = "0"
    try:
        cfg3 = _rec_cfg(os.path.join(tmp, "dhigh"), boot="BOOT-A")
        clock3 = _Clock()
        bk3 = _RecBk("BOOT-A")
        emit3 = _emit_fn(cfg3, "gh1000a")
        clock3.script = [
            (1001.0, lambda: emit3("pool", {"b": 1})),
            (1002.0, lambda: emit3("D", {"D": "0x74f93a44f0"})),
        ]
        runner3 = _new_runner(
            cfg3, FakeSink(), _rec_opts(poll_s=1.0),
            deps={"now_fn": clock3.now, "sleep_fn": clock3.sleep, "bk": bk3,
                  "health_fn": lambda b: {"ok": True}})
        asyncio.run(runner3.run())
        rec3 = runner3.pass_records[-1]
        ok(rec3["verdict"] == "D_HIGH" and rec3["elapsed_s"] < 30.0 and
           rec3.get("revalidation") is None and
           "hdprobe=1" not in (rec3.get("url") or "") and
           C.hold_read_marker(cfg3.data) is None,
           "d-high: abnormal 0x74... D fails fast as D_HIGH when hdprobe off")
    finally:
        if old_hd3 is None:
            os.environ.pop("W18_HDPROBE", None)
        else:
            os.environ["W18_HDPROBE"] = old_hd3

    # 4) low-band D near A (overlap band) and explicit /Dbad fail fast as D_BAD;
    #    far-below-A low-band D is allowed through and a-phase die fails fast.
    cfg4 = _rec_cfg(os.path.join(tmp, "dbad"), boot="BOOT-A")
    clock4 = _Clock()
    bk4 = _RecBk("BOOT-A")
    emit4 = _emit_fn(cfg4, "gh1000a")
    clock4.script = [
        (1001.0, lambda: emit4("pool", {"b": 1})),
        (1002.0, lambda: emit4("D", {"D": "0x111c86800",
                                     "A": "0x111c868a0"})),
    ]
    runner4 = _new_runner(
        cfg4, FakeSink(), _rec_opts(poll_s=1.0),
        deps={"now_fn": clock4.now, "sleep_fn": clock4.sleep, "bk": bk4,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner4.run())
    rec4 = runner4.pass_records[-1]
    ok(rec4["verdict"] == "D_BAD" and rec4["elapsed_s"] < 30.0 and
       rec4.get("revalidation") is None,
       "d-bad: near-A low-band D<=A geometry fails fast as D_BAD")
    cfg4a = _rec_cfg(os.path.join(tmp, "dbad_above"), boot="BOOT-A")
    clock4a = _Clock()
    bk4a = _RecBk("BOOT-A")
    emit4a = _emit_fn(cfg4a, "gh1000a")
    clock4a.script = [
        (1001.0, lambda: emit4a("pool", {"b": 1})),
        (1002.0, lambda: emit4a("D", {"D": "0x111c869a0",
                                      "A": "0x111c868a0"})),
    ]
    runner4a = _new_runner(
        cfg4a, FakeSink(), _rec_opts(poll_s=1.0),
        deps={"now_fn": clock4a.now, "sleep_fn": clock4a.sleep, "bk": bk4a,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner4a.run())
    rec4a = runner4a.pass_records[-1]
    ok(rec4a["verdict"] == "D_BAD" and rec4a["elapsed_s"] < 30.0,
       "d-bad: near-above-A low-band D fails fast as D_BAD")
    cfg4b = _rec_cfg(os.path.join(tmp, "dbad_far"), boot="BOOT-A")
    clock4b = _Clock()
    bk4b = _RecBk("BOOT-A")
    emit4b = _emit_fn(cfg4b, "gh1000a")
    clock4b.script = [
        (1001.0, lambda: emit4b("pool", {"b": 1})),
        (1002.0, lambda: emit4b("D", {"D": "0x111578850",
                                      "A": "0x111c868a0"})),
        (1003.0, lambda: emit4b("cont/die", {
            "why": "a3", "D": "0x111578850", "A": "0x111c868a0",
            "Bprop": "0x74aabbcc00"})),
    ]
    runner4b = _new_runner(
        cfg4b, FakeSink(), _rec_opts(poll_s=1.0),
        deps={"now_fn": clock4b.now, "sleep_fn": clock4b.sleep, "bk": bk4b,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner4b.run())
    rec4b = runner4b.pass_records[-1]
    ok(rec4b["verdict"] == "A_PHASE_DIE" and rec4b["elapsed_s"] < 30.0 and
       "a3" in (rec4b.get("detail") or "") and
       "Bprop" in (rec4b.get("detail") or ""),
       "a-die: far D<=A passes D gate and /cont/die fails fast with payload")
    cfg5 = _rec_cfg(os.path.join(tmp, "dbad2"), boot="BOOT-A")
    clock5 = _Clock()
    bk5 = _RecBk("BOOT-A")
    emit5 = _emit_fn(cfg5, "gh1000a")
    clock5.script = [
        (1001.0, lambda: emit5("pool", {"b": 1})),
        (1002.0, lambda: emit5("Dbad", {"D": "0x111578850",
                                       "A": "0x111c868a0", "why": "le"})),
    ]
    runner5 = _new_runner(
        cfg5, FakeSink(), _rec_opts(poll_s=1.0),
        deps={"now_fn": clock5.now, "sleep_fn": clock5.sleep, "bk": bk5,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner5.run())
    rec5 = runner5.pass_records[-1]
    ok(rec5["verdict"] == "D_BAD" and rec5["elapsed_s"] < 30.0 and
       "why=le" in (rec5.get("detail") or ""),
       "d-bad: explicit /Dbad beacon fails fast as D_BAD with why")
    cfg5b = _rec_cfg(os.path.join(tmp, "die_held"), boot="BOOT-A")
    clock5b = _Clock()
    bk5b = _RecBk("BOOT-A")
    emit5b = _emit_fn(cfg5b, "gh1000a")
    clock5b.script = [
        (1001.0, lambda: emit5b("pool", {"b": 1})),
        (1002.0, lambda: emit5b("aftrigger", {"fired": True, "lists": 80})),
        (1003.0, lambda: emit5b("cont/die", {"why": "a3"})),
        (1004.0, lambda: emit5b("pl/install", {"ret": False})),
    ]
    runner5b = _new_runner(
        cfg5b, FakeSink(), _rec_opts(poll_s=1.0),
        deps={"now_fn": clock5b.now, "sleep_fn": clock5b.sleep, "bk": bk5b,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner5b.run())
    rec5b = runner5b.pass_records[-1]
    ok(rec5b["verdict"] == "A_PHASE_DIE",
       "a-die: /cont/die after fired/landing still fails fast A_PHASE_DIE")
    cfg5c = _rec_cfg(os.path.join(tmp, "die_hd"), boot="BOOT-A")
    clock5c = _Clock()
    bk5c = _RecBk("BOOT-A")
    emit5c = _emit_fn(cfg5c, "gh1000a")
    clock5c.script = [
        (1001.0, lambda: emit5c("pool", {"b": 1})),
        (1002.0, lambda: emit5c("D", {"D": "0x74f93a44f0",
                                      "A": "0x113c36f20"})),
        (1003.0, lambda: emit5c("hdprobe", {
            "D": "0x74f93a44f0", "A": "0x113c36f20", "Wel": "0x113c36f40",
            "r1": True, "nt": 3, "ctor": "Text", "rooted": True})),
        (1004.0, lambda: emit5c("cont/die", {"why": "a3"})),
    ]
    old_hd5c = os.environ.get("W18_HDPROBE")
    os.environ.pop("W18_HDPROBE", None)
    try:
        runner5c = _new_runner(
            cfg5c, FakeSink(), _rec_opts(poll_s=1.0),
            deps={"now_fn": clock5c.now, "sleep_fn": clock5c.sleep,
                  "bk": bk5c, "health_fn": lambda b: {"ok": True}})
        asyncio.run(runner5c.run())
        rec5c = runner5c.pass_records[-1]
        ok(rec5c["verdict"] == "D_HIGH_PROBE",
           "a-die: hdprobe_seen still wins over /cont/die")
    finally:
        if old_hd5c is None:
            os.environ.pop("W18_HDPROBE", None)
        else:
            os.environ["W18_HDPROBE"] = old_hd5c

    # 5) high-D probe is default ON (unset W18_HDPROBE): high D is allowed
    #    through to /hdprobe and recorded as D_HIGH_PROBE.
    old_hd = os.environ.get("W18_HDPROBE")
    os.environ.pop("W18_HDPROBE", None)
    try:
        cfg6 = _rec_cfg(os.path.join(tmp, "hdprobe"), boot="BOOT-A")
        clock6 = _Clock()
        bk6 = _RecBk("BOOT-A")
        emit6 = _emit_fn(cfg6, "gh1000a")
        clock6.script = [
            (1001.0, lambda: emit6("pool", {"b": 1})),
            (1002.0, lambda: emit6("D", {"D": "0x74f93a44f0",
                                         "A": "0x113c36f20"})),
            (1003.0, lambda: emit6("hdprobe", {
                "D": "0x74f93a44f0", "A": "0x113c36f20",
                "Wel": "0x113c36f40", "r1": True, "nt": 3,
                "ctor": "Text", "pops": 9, "tops": 0,
                "rooted": True})),
        ]
        runner6 = _new_runner(
            cfg6, FakeSink(), _rec_opts(poll_s=1.0),
            deps={"now_fn": clock6.now, "sleep_fn": clock6.sleep,
                  "bk": bk6, "health_fn": lambda b: {"ok": True}})
        asyncio.run(runner6.run())
        rec6 = runner6.pass_records[-1]
        ok(rec6["verdict"] == "D_HIGH_PROBE" and
           "hdprobe=1" in (rec6.get("url") or "") and
           rec6.get("revalidation") is None and
           "Wel=0x113c36f40" in (rec6.get("detail") or ""),
           "hdprobe: default high-D probe records D_HIGH_PROBE")
    finally:
        if old_hd is None:
            os.environ.pop("W18_HDPROBE", None)
        else:
            os.environ["W18_HDPROBE"] = old_hd


def test_gate_confirm_bad(tmp):
    async def fake_sleep(t):
        pass
    # BAD then GOOD then GOOD: one false BAD is tolerated, no reboot, and
    # two fresh consecutive GOODs still lock the boot.
    cfg = fake_cfg(os.path.join(tmp, "cb1"))
    os.makedirs(cfg.data)
    calls = []

    async def reroll_fn(*a, **k):
        calls.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B", "reason": ""}
    sink = FakeSink()
    res = asyncio.run(P.run_gate(
        cfg, sink, max_probes=4, seed=9700, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-A"]), confirm_probes=2, confirm_bad=2,
        settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("GOOD", "0x111"),
                              ("GOOD", "0x222")]),
        reroll_fn=reroll_fn))
    ok(calls == [] and res["verdict"] == "GOOD" and
       res["confirms"] == ["0x111", "0x222"] and res["rerolls"] == 0,
       "confirm-bad: BAD,GOOD,GOOD tolerates one BAD and locks with no reboot")
    ok(any("BAD-TOLERATED" in t for _k, t in sink.lines),
       "confirm-bad: tolerated BAD is logged")

    # GOOD then BAD then GOOD,GOOD: GOOD streak clears but no reboot/degrade
    cfg2 = fake_cfg(os.path.join(tmp, "cb2"))
    os.makedirs(cfg2.data)
    calls2 = []

    async def reroll_fn2(*a, **k):
        calls2.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B", "reason": ""}
    res2 = asyncio.run(P.run_gate(
        cfg2, FakeSink(), max_probes=5, seed=9710, reroll=True,
        reroll_max=2, bk=FakeBk(["BOOT-A"]), confirm_probes=2,
        confirm_bad=2, settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("GOOD", "0x1"), ("BAD-DRAW", "0x0"),
                              ("GOOD", "0x2"), ("GOOD", "0x3")]),
        reroll_fn=reroll_fn2))
    ok(calls2 == [] and res2["verdict"] == "GOOD" and
       res2["confirms"] == ["0x2", "0x3"] and res2["rerolls"] == 0,
       "confirm-bad: GOOD,BAD,GOOD,GOOD keeps probing same boot, no reboot")

    # BAD,UNKNOWN,BAD: UNKNOWN does not erase BAD evidence -> confirmed BAD
    cfg3 = fake_cfg(os.path.join(tmp, "cb3"))
    os.makedirs(cfg3.data)
    calls3 = []
    boots3 = ["BOOT-A", "BOOT-B"]

    class BootBk3(object):
        async def bk_boot_id(self):
            return boots3[min(len(calls3), 1)]

    async def reroll_fn3(*a, **k):
        calls3.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B", "reason": ""}
    res3 = asyncio.run(P.run_gate(
        cfg3, FakeSink(), max_probes=5, seed=9720, reroll=True,
        reroll_max=2, bk=BootBk3(), confirm_probes=1, confirm_bad=2,
        settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("UNKNOWN", ""),
                              ("BAD-DRAW", "0x0"), ("GOOD", "0x9")]),
        reroll_fn=reroll_fn3))
    ok(len(calls3) == 1 and res3["verdict"] == "GOOD" and
       res3["boot"] == "BOOT-B" and res3["rerolls"] == 1,
       "confirm-bad: BAD,UNKNOWN,BAD confirms BAD and rerolls once")

    # a single BAD with no budget left is inconclusive: no reboot/degrade
    cfg4 = fake_cfg(os.path.join(tmp, "cb4"))
    os.makedirs(cfg4.data)
    calls4 = []

    async def reroll_fn4(*a, **k):
        calls4.append(1)
        return {"ok": True, "old": "BOOT-A", "new": "BOOT-B", "reason": ""}
    res4 = asyncio.run(P.run_gate(
        cfg4, FakeSink(), max_probes=1, seed=9730, reroll=True,
        reroll_max=2, bk=FakeBk(["BOOT-A"]), confirm_probes=1,
        confirm_bad=2, settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0")]),
        reroll_fn=reroll_fn4))
    ok(calls4 == [] and res4["verdict"] == "UNCONFIRMED" and
       res4["rerolls"] == 0 and res4["stop"] is True and
       not os.path.exists(res4["lock_path"]),
       "confirm-bad: lone BAD at budget end is UNCONFIRMED, no reboot/lock")

    # revalidation BAD,GOOD keeps the GOOD lock (no degrade on one BAD)
    cfg5 = fake_cfg(os.path.join(tmp, "cb5"))
    os.makedirs(cfg5.data)
    R.BootLock(R.lock_path(cfg5)).write("BOOT-A", draw="0xaaa",
                                        evidence=["pf0a"])
    res5 = asyncio.run(P.run_gate(
        cfg5, FakeSink(), max_probes=4, seed=9740, reroll=False,
        bk=FakeBk(["BOOT-A"]), confirm_probes=1, confirm_bad=2,
        settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("GOOD", "0xbbb")])))
    lk5 = R.BootLock(res5["lock_path"]).read()
    ok(res5["verdict"] == "GOOD" and res5["rerolls"] == 0 and
       lk5.get("mode") == "good" and lk5.get("draw") == "0xbbb",
       "confirm-bad: revalidation BAD,GOOD keeps GOOD lock and refreshes draw")


def test_recover_boot_degraded_reentry(tmp):
    cfg = _rec_cfg(os.path.join(tmp, "rec_deg_reentry"), boot="BOOT-A")
    clock = _Clock()
    bk = _RecBk("BOOT-A")
    sink = FakeSink()
    rerolls = []

    async def reroll_fn(cfg_, sink_, bk=None, unlock=False):
        old = bk.boot
        bk.boot = "BOOT-B"
        rerolls.append((old, bk.boot))
        sink_.emit("BOOT", "REROLL iPhone only udid=%s old-boot=%s cmd=%s"
                   % (cfg_.udid, old, " ".join(R.reboot_plan(cfg_))), 0)
        return {"ok": True, "old": old, "new": bk.boot, "reason": ""}

    probe = _seq_probe([("GOOD", "0x111"),
                        ("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                        ("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                        ("GOOD", "0x222")])
    emit = _emit_fn(cfg, "gh1001a")
    clock.script = [
        (1001.0, lambda: emit("pool", {"b": 1})),
        (1002.0, lambda: emit("aftrigger", {"fired": True})),
        (1003.0, lambda: emit("pl/install", {"ret": False})),
    ]
    runner = C.RecoveryRunner(
        cfg, sink, _rec_opts(
            max_passes=1, confirm_probes=1, settle=0, poll_s=1.0),
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "probe_fn": probe, "reroll_fn": reroll_fn,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner.run())
    rec = runner.pass_records[-1]
    blob = "\n".join(runner.events + [t for _k, t in sink.lines])
    lk = R.BootLock(R.lock_path(cfg)).read()
    ok(rec["verdict"] == "BOOT_DEGRADED" and len(rerolls) == 1 and
       rerolls[0] == ("BOOT-A", "BOOT-B") and
       "re-entering boot gate" in blob,
       "boot-degraded: confirmed two-BAD degrade re-enters boot gate and "
       "rerolls iPhone only")
    ok(lk.get("mode") == "good" and lk.get("session") == "BOOT-B" and
       lk.get("draw") == "0x222",
       "boot-degraded: re-entry locks the new GOOD boot after reroll")


def test_gate_unbounded_reroll(tmp):
    # BAD-DRAW across more than --max boots keeps rebooting until GOOD/2.
    cfg = fake_cfg(os.path.join(tmp, "unb"))
    os.makedirs(cfg.data)
    state = {"boot": "BOOT-0"}
    calls = []

    class BootBk(object):
        async def bk_boot_id(self):
            return state["boot"]

    async def reroll_fn(cfg, sink, bk=None, unlock=False):
        old = state["boot"]
        n = len(calls) + 1
        state["boot"] = "BOOT-%d" % n
        calls.append((old, state["boot"]))
        return {"ok": True, "old": old, "new": state["boot"], "reason": ""}

    async def fake_sleep(t):
        pass

    sink = FakeSink()
    results = [("BAD-DRAW", "0x0")] * 16 + [("GOOD", "0xaaa"),
                                            ("GOOD", "0xbbb")]
    res = asyncio.run(P.run_gate(
        cfg, sink, max_probes=2, seed=9100, reroll=True, reroll_max=0,
        bk=BootBk(), confirm_probes=2, settle=0, sleep=fake_sleep,
        probe_fn=_fake_probe(results), reroll_fn=reroll_fn))
    ok(len(calls) == 8 and res["rerolls"] == 8 and
       res["unbounded_reroll"] is True and res["reroll_max"] == 0,
       "unbounded: BAD-DRAW pairs loop across >6 boots and count every reroll")
    ok(res["verdict"] == "GOOD" and res["confirms"] == ["0xaaa", "0xbbb"] and
       res["boot"] == "BOOT-8" and res["locked"] is True,
       "unbounded: confirmed GOOD/2 locks the final boot")
    ok(len(res["history"]) == 18 and
       [h["verdict"] for h in res["history"]] ==
       ["BAD-DRAW"] * 16 + ["GOOD", "GOOD"],
       "unbounded: probe history spans every boot")
    lock = R.BootLock(res["lock_path"]).read()
    ok(lock.get("session") == "BOOT-8" and lock.get("draw") == "0xbbb",
       "unbounded: lock names the post-reroll boot and confirmed draw")
    blob = "\n".join(t for _k, t in sink.lines)
    ok("BAD-DRAW detected" in blob and "REROLL iPhone only" in blob and
       "REROLL 8/unbounded" in blob and "BOOT new=BOOT-8" in blob and
       "re-probe" in blob,
       "unbounded: logs attest BAD-DRAW -> REROLL -> new boot -> re-probe")

    # GOOD alone never triggers a reroll even with auto/unbounded enabled.
    cfg2 = fake_cfg(os.path.join(tmp, "unb_good"))
    os.makedirs(cfg2.data)
    good_calls = []

    async def reroll_good(*a, **k):
        good_calls.append(1)
        return {"ok": True, "old": "BOOT-G", "new": "BOOT-H", "reason": ""}
    res2 = asyncio.run(P.run_gate(
        cfg2, FakeSink(), max_probes=3, seed=9200, reroll=True,
        reroll_max=0, bk=FakeBk(["BOOT-G"]), confirm_probes=2, settle=0,
        sleep=fake_sleep, probe_fn=_fake_probe([("GOOD", "0x1"),
                                                ("GOOD", "0x2")]),
        reroll_fn=reroll_good))
    ok(good_calls == [] and res2["rerolls"] == 0 and
       res2["verdict"] == "GOOD" and res2["boot"] == "BOOT-G",
       "unbounded: GOOD draw never calls reroll")

    # UNKNOWN stays same-boot bounded and never rerolls.
    cfg3 = fake_cfg(os.path.join(tmp, "unb_unk"))
    os.makedirs(cfg3.data)
    unk_calls = []

    async def reroll_unk(*a, **k):
        unk_calls.append(1)
        return {"ok": True, "old": "BOOT-U", "new": "BOOT-V", "reason": ""}
    res3 = asyncio.run(P.run_gate(
        cfg3, FakeSink(), max_probes=2, seed=9300, reroll=True, reroll_max=0,
        bk=FakeBk(["BOOT-U"]), confirm_probes=1,
        probe_fn=_fake_probe([("UNKNOWN", ""), ("UNKNOWN", "")]),
        reroll_fn=reroll_unk))
    ok(unk_calls == [] and res3["rerolls"] == 0 and
       res3["verdict"] == "UNKNOWN" and res3["boot_undecided"] is True and
       len(res3["history"]) == 2,
       "unbounded: UNKNOWN reprobes same boot, bounded, never rerolls")

    # Matching GOOD lock + BAD-DRAW: lock conflict, no reboot, no reroll count.
    cfg4 = fake_cfg(os.path.join(tmp, "unb_lock"))
    os.makedirs(cfg4.data)
    lock_path = R.lock_path(cfg4)
    R.BootLock(lock_path).write("BOOT-L", draw="0xaaa", evidence=["pf0a"])
    lk_calls = []

    async def reroll_locked(cfg, sink, bk=None, unlock=False):
        lk_calls.append(1)
        return {"ok": False, "old": "BOOT-L", "new": "",
                "reason": "boot BOOT-L is locked GOOD (draw=0xaaa) -- no reboot"}
    sink4 = FakeSink()
    res4 = asyncio.run(P.run_gate(
        cfg4, sink4, max_probes=2, seed=9400, reroll=True, reroll_max=0,
        bk=FakeBk(["BOOT-L"]), confirm_probes=1,
        probe_fn=_fake_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")]),
        reroll_fn=reroll_locked))
    ok(res4["verdict"] == "BAD-DRAW" and res4["rerolls"] == 0 and
       res4["lock_conflict"] is True and res4["reason"] == "lock-conflict" and
       len(res4["history"]) == 2,
       "unbounded: BAD-DRAW under matching GOOD lock refuses reboot")
    ok(R.BootLock(lock_path).read().get("mode") == "degraded",
       "unbounded: matching lock invalidated to degraded, never rebooted")
    blob4 = "\n".join(t for _k, t in sink4.lines)
    ok("REROLL refused (no reboot)" in blob4 and
       "REROLL iPhone only udid=" not in blob4 and
       "BOOT new=" not in blob4,
       "unbounded: lock conflict logs refusal, never a reboot/new boot")
    plan = R.reboot_plan(fake_cfg(tmp))
    ok(plan == ["pymobiledevice3", "diagnostics", "restart", "--udid",
                "UDID-TEST"] and
       not any(x in " ".join(plan).lower()
               for x in ("host", "mac", "ssh", "shutdown", "halt")),
       "reroll: host is never rebooted; plan is diagnostics restart --udid "
       "device only")


def test_recover_reroll_defaults(tmp):
    fg = importlib.import_module("pwn_foreground")
    import argparse
    p = C._add_gate_opts(argparse.ArgumentParser())
    ok(p.parse_args([]).reroll is False,
       "recover parser: shared gate opts default stays False (preflight)")
    seen = {}
    orig_int = C._cmd_recover_integrated
    orig_runner = C.RecoveryRunner

    def fake_integrated(fg_, cfg_, sink_, opts_, ns_):
        seen["reroll"] = opts_.reroll
        seen["reroll_max"] = opts_.reroll_max
        seen["clear_hold"] = opts_.clear_hold
        seen["skip_boot_gate"] = opts_.skip_boot_gate
        return 0

    class FakeRunner(object):
        def __init__(self, cfg, sink, opts, deps=None):
            seen["reroll"] = opts.reroll
            seen["reroll_max"] = opts.reroll_max
            seen["clear_hold"] = opts.clear_hold
            seen["skip_boot_gate"] = opts.skip_boot_gate

        async def run(self):
            return 0
    C._cmd_recover_integrated = fake_integrated
    C.RecoveryRunner = FakeRunner
    try:
        data = os.path.join(tmp, "rec_parser", "data")
        os.makedirs(os.path.join(data, "state"), exist_ok=True)
        os.makedirs(os.path.join(data, "runs"), exist_ok=True)
        rc = C.cmd_recover(fg, ["--data", data, "--no-log"])
        ok(rc == 0 and seen.get("reroll") is True and
           seen.get("reroll_max") is None,
           "recover parser: bare default enables auto reroll (unbounded)")
        seen.clear()
        rc2 = C.cmd_recover(fg, ["--data", data, "--no-log", "--no-reroll"])
        ok(rc2 == 0 and seen.get("reroll") is False,
           "recover parser: --no-reroll disables auto reroll")
        seen.clear()
        rc3 = C.cmd_recover(fg, ["--data", data, "--no-log",
                                 "--reroll-max", "3"])
        ok(rc3 == 0 and seen.get("reroll") is True and
           seen.get("reroll_max") == 3,
           "recover parser: explicit --reroll-max bounds auto reroll")
        seen.clear()
        rc4 = C.cmd_recover(fg, ["--data", data, "--no-log",
                                 "--clear-hold"])
        ok(rc4 == 0 and seen.get("clear_hold") is True,
           "recover parser: explicit --clear-hold wired to opts")
        seen.clear()
        rc5 = C.cmd_recover(fg, ["--data", data, "--no-log", "--no-probe"])
        ok(rc5 == 0 and seen.get("skip_boot_gate") is True,
           "recover parser: explicit --no-probe wired to skip_boot_gate")
    finally:
        C._cmd_recover_integrated = orig_int
        C.RecoveryRunner = orig_runner


def test_recover_bad_draw_auto_reroll(tmp):
    cfg = _rec_cfg(os.path.join(tmp, "rec_reroll"), boot="BOOT-0",
                   lock=False)
    clock = _Clock()
    bk = _RecBk("BOOT-0")
    sink = FakeSink()
    reroll_calls = []

    async def reroll_fn(cfg_, sink_, bk=None, unlock=False):
        old = bk.boot
        n = len(reroll_calls) + 1
        bk.boot = "BOOT-%d" % n
        reroll_calls.append((old, bk.boot))
        sink_.emit("BOOT", "REROLL iPhone only udid=%s old-boot=%s cmd=%s"
                   % (cfg_.udid, old, " ".join(R.reboot_plan(cfg_))), 0)
        return {"ok": True, "old": old, "new": bk.boot, "reason": ""}

    probe = _seq_probe([("BAD-DRAW", "0x0")] * 14 +
                       [("GOOD", "0x111"), ("GOOD", "0x222")])
    opts = _rec_opts(max_passes=1, confirm_probes=2, settle=0, max_probes=2,
                     no_pool_s=1.0, seed=1000)
    # No explicit reroll attr: recover boot gate defaults to auto reroll.
    runner = C.RecoveryRunner(
        cfg, sink, opts,
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "probe_fn": probe, "reroll_fn": reroll_fn,
              "health_fn": lambda b: {"ok": True}})
    asyncio.run(runner.run())
    ev = runner.boot_gate_probe or {}
    blob = "\n".join(runner.events + [t for _k, t in sink.lines])
    ok(len(reroll_calls) == 7 and ev.get("rerolls") == 7 and
       ev.get("unbounded_reroll") is True,
       "recover auto-reroll: default gate rerolls BAD-DRAW pairs across 7 boots")
    ok(ev.get("verdict") == "GOOD" and ev.get("D") == "0x222" and
       ev.get("boot") == "BOOT-7" and
       ev.get("confirms") == ["0x111", "0x222"] and
       len(ev.get("history") or []) == 16,
       "recover auto-reroll: confirmed GOOD/2 locks after >6 boots")
    lk = R.BootLock(R.lock_path(cfg)).read()
    ok(lk.get("session") == "BOOT-7" and lk.get("draw") == "0x222",
       "recover auto-reroll: GOOD lock names new boot + draw")
    ok("BAD-DRAW detected" in blob and "REROLL iPhone only udid=" in blob and
       "BOOT new=BOOT-7" in blob and "re-probe" in blob,
       "recover auto-reroll: logs attest BAD-DRAW -> REROLL -> new boot")
    state_path = os.path.join(cfg.state, C.RECOVERY_STATE_NAME)
    st = json.load(open(state_path)) if os.path.exists(state_path) else {}
    bp = st.get("boot_probe") or {}
    ok(bp.get("rerolls") == 7 and len(bp.get("history") or []) == 16,
       "recover auto-reroll: state doc carries rerolls + probe history")

    # Matching GOOD lock + BAD-DRAW in default recover mode still refuses
    # reboot (real reroll_once guard, no bk_reboot call).
    cfg2 = _rec_cfg(os.path.join(tmp, "rec_reroll_lock"), boot="BOOT-L")
    R.BootLock(R.lock_path(cfg2)).write("BOOT-L", draw="0xaaa",
                                        evidence=["pf0a"])
    clock2 = _Clock()
    bk2 = _RecBk("BOOT-L")
    probe2 = _seq_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0")])
    sink2 = FakeSink()
    runner2 = C.RecoveryRunner(
        cfg2, sink2, _rec_opts(max_passes=1, confirm_probes=1, settle=0,
                               max_probes=2, no_pool_s=1.0, seed=1001,
                               reroll=False),
        deps={"now_fn": clock2.now, "sleep_fn": clock2.sleep, "bk": bk2,
              "probe_fn": probe2, "health_fn": lambda b: {"ok": True}})
    rc2 = asyncio.run(runner2.run())
    ev2 = runner2.boot_gate_probe or {}
    blob2 = "\n".join(runner2.events + [t for _k, t in sink2.lines])
    ok(rc2 == C.EXIT_BOOT_GATE_STOP and bk2.reboots == 0 and
       ev2.get("rerolls") == 0 and ev2.get("lock_conflict") is True and
       R.BootLock(R.lock_path(cfg2)).read().get("mode") == "degraded",
       "recover auto-reroll: matching GOOD lock BAD-DRAW never reboots")
    ok("LOCK-CONFLICT" in blob2 and "LOCK-INVALIDATED" in blob2 and
       "REROLL refused (no reboot)" in blob2 and
       "REROLL iPhone only udid=" not in blob2,
       "recover auto-reroll: lock conflict refusal logged, no reboot plan")
    ok(R.reboot_plan(cfg) == [cfg.pmd, "diagnostics", "restart",
                              "--udid", cfg.udid],
       "recover auto-reroll: reboot plan is device diagnostics restart only")


def test_gate_rebind_after_reroll(tmp):
    old_base = "https://web--169-254-14-203.bf.test:8443"
    new_base = "https://web--169-254-199-54.bf.test:8443"
    cfg = fake_cfg(os.path.join(tmp, "rebind"))
    os.makedirs(cfg.data)
    sink = FakeSink()
    state = {"boot": "BOOT-1"}
    events = []

    class BootBk(object):
        async def bk_boot_id(self):
            return state["boot"]

    async def reroll_fn(cfg_, sink_, bk=None, unlock=False):
        old = state["boot"]
        state["boot"] = "BOOT-2"
        events.append("reroll")
        return {"ok": True, "old": old, "new": state["boot"], "reason": ""}

    async def rebind_fn():
        events.append("rebind")
        return new_base

    seen = []
    results = [("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
               ("GOOD", "0x111"), ("GOOD", "0x222")]
    old_probe = P.run_probe_attach

    async def fake_probe_attach(c, s, a, **kw):
        seen.append(kw.get("attach_base"))
        events.append("probe")
        prefix = a.alloc(P.PROBE_TAG_BASE)
        a.note_used(prefix)
        tag = prefix + "a"
        verdict_, d = results.pop(0)
        try:
            R.BootLedger(c.state).append_probe(
                tag, kw.get("boot_expect", ""), d or "none", verdict_)
        except OSError:
            pass
        return {"tag": tag, "prefix": prefix, "rc": 0, "d": d,
                "verdict": verdict_, "boot": kw.get("boot_expect", "")}

    async def fake_sleep(t):
        pass

    try:
        P.run_probe_attach = fake_probe_attach
        res = asyncio.run(P.run_gate(
            cfg, sink, max_probes=4, seed=9500, reroll=True, reroll_max=2,
            bk=BootBk(), confirm_probes=2, settle=0, sleep=fake_sleep,
            attach_base=old_base, reroll_fn=reroll_fn, rebind_fn=rebind_fn))
    finally:
        P.run_probe_attach = old_probe
    ok(events == ["probe", "probe", "reroll", "rebind", "probe", "probe"],
       "rebind: BAD-DRAW pair -> reroll -> rebind -> next probe ordering")
    ok(seen == [old_base, old_base, new_base, new_base],
       "rebind: probes after reroll use the new attach_base host")
    ok(res["verdict"] == "GOOD" and res["rerolls"] == 1 and
       res["boot"] == "BOOT-2" and res["confirms"] == ["0x111", "0x222"] and
       res["attach_base"] == new_base and
       R.BootLock(res["lock_path"]).read().get("session") == "BOOT-2",
       "rebind: confirmed GOOD/2 locks the new boot after rebind")
    blob = "\n".join(t for _k, t in sink.lines)
    ok("REBIND attach_base %s -> %s" % (old_base, new_base) in blob,
       "rebind: logs old -> new attach_base")

    # GOOD and UNKNOWN paths never call rebind_fn.
    rebinds = []

    async def rebind_noop():
        rebinds.append(1)
        return new_base

    cfg2 = fake_cfg(os.path.join(tmp, "rebind_good"))
    os.makedirs(cfg2.data)
    res2 = asyncio.run(P.run_gate(
        cfg2, FakeSink(), max_probes=2, seed=9501, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-G"]), confirm_probes=1, settle=0,
        attach_base=old_base, probe_fn=_fake_probe([("GOOD", "0x9")]),
        rebind_fn=rebind_noop))
    cfg3 = fake_cfg(os.path.join(tmp, "rebind_unk"))
    os.makedirs(cfg3.data)
    res3 = asyncio.run(P.run_gate(
        cfg3, FakeSink(), max_probes=2, seed=9502, reroll=True, reroll_max=2,
        bk=FakeBk(["BOOT-U"]), confirm_probes=1,
        attach_base=old_base,
        probe_fn=_fake_probe([("UNKNOWN", ""), ("UNKNOWN", "")]),
        rebind_fn=rebind_noop))
    ok(rebinds == [] and res2["verdict"] == "GOOD" and
       res3["verdict"] == "UNKNOWN",
       "rebind: GOOD and UNKNOWN paths never call rebind_fn")

    # Rebind exception and None return keep the old base and fail closed.
    for label, fail_fn in (
            ("raise", "raise"), ("none", "none")):
        cfgn = fake_cfg(os.path.join(tmp, "rebind_fail_" + label))
        os.makedirs(cfgn.data)
        fstate = {"boot": "BOOT-1"}

        class FailBk(object):
            async def bk_boot_id(self):
                return fstate["boot"]

        async def reroll_fail(cfg_, sink_, bk=None, unlock=False):
            old = fstate["boot"]
            fstate["boot"] = "BOOT-2"
            return {"ok": True, "old": old, "new": "BOOT-2", "reason": ""}

        if fail_fn == "raise":
            async def rebind_fail():
                raise RuntimeError("bind failed")
        else:
            async def rebind_fail():
                return None

        fail_seen = []
        fail_results = [("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                        ("UNKNOWN", "")]
        old_probe = P.run_probe_attach

        async def fake_fail_probe(c, s, a, **kw):
            fail_seen.append(kw.get("attach_base"))
            prefix = a.alloc(P.PROBE_TAG_BASE)
            a.note_used(prefix)
            tag = prefix + "a"
            verdict_, d = fail_results.pop(0)
            return {"tag": tag, "prefix": prefix, "rc": 0, "d": d,
                    "verdict": verdict_, "boot": kw.get("boot_expect", "")}

        sinkn = FakeSink()
        try:
            P.run_probe_attach = fake_fail_probe
            resn = asyncio.run(P.run_gate(
                cfgn, sinkn, max_probes=3, seed=9503, reroll=True,
                reroll_max=2, bk=FailBk(), confirm_probes=1, settle=0,
                attach_base=old_base, reroll_fn=reroll_fail,
                rebind_fn=rebind_fail))
        finally:
            P.run_probe_attach = old_probe
        blobn = "\n".join(t for _k, t in sinkn.lines)
        ok(fail_seen == [old_base, old_base, old_base] and
           resn["verdict"] == "UNKNOWN" and resn["stop"] is True and
           resn["attach_base"] == old_base and
           ("REBIND failed after REROLL 1" in blobn or
            "REBIND unavailable after REROLL 1" in blobn) and
           "keeping attach_base" in blobn,
           "rebind: %s failure logs, keeps old base, next probe fails "
           "closed" % label)


def test_recover_boot_gate_rebind(tmp):
    old_host = "web--169-254-14-203.bf.test"
    new_host = "web--169-254-199-54.bf.test"
    old_base = "https://%s:8443" % old_host
    new_base = "https://%s:8443" % new_host
    cfg = _rec_cfg(os.path.join(tmp, "rec_rebind"), boot="BOOT-0",
                   lock=False)
    cfg.public_host = old_host
    clock = _Clock()
    bk = _RecBk("BOOT-0")
    sink = FakeSink()
    probe = _seq_probe([("BAD-DRAW", "0x0"), ("BAD-DRAW", "0x0"),
                        ("GOOD", "0x111")])
    rebinds = []

    async def reroll_fn(cfg_, sink_, bk=None, unlock=False):
        old = bk.boot
        bk.boot = "BOOT-1"
        return {"ok": True, "old": old, "new": "BOOT-1", "reason": ""}

    async def rebind_fn():
        rebinds.append(1)
        cfg.public_host = new_host
        return new_base

    def health_fn(base):
        parsed = C.parse_attach_base(base) or {}
        return {"ok": True, "listener": {
            "tls_mode": "boringfail",
            "public_host": parsed.get("host")}}

    opts = _rec_opts(
        max_passes=1, confirm_probes=1, settle=0, max_probes=3,
        no_pool_s=1.0, seed=1100, skip_health=False,
        attach_base=old_base, attach_derived=True,
        attach_expected_host=old_host, attach_explicit=False)
    runner = C.RecoveryRunner(
        cfg, sink, opts,
        deps={"now_fn": clock.now, "sleep_fn": clock.sleep, "bk": bk,
              "probe_fn": probe, "reroll_fn": reroll_fn,
              "rebind_fn": rebind_fn, "health_fn": health_fn})
    asyncio.run(runner.run())
    ev = runner.boot_gate_probe or {}
    blob = "\n".join(runner.events + [t for _k, t in sink.lines])
    ok(rebinds == [1] and ev.get("verdict") == "GOOD" and
       ev.get("boot") == "BOOT-1",
       "recover boot-gate rebind: reroll triggers rebind and gate locks "
       "new boot")
    ok(runner.attach_base == new_base and
       runner.attach_expected_host == new_host and
       runner.attach_derived is True and runner.attach_explicit is False and
       opts.attach_base == new_base and opts.attach_expected_host == new_host,
       "recover boot-gate rebind: runner/opts attach_base + expected_host "
       "updated to new host")
    ok(runner.pass_records and
       runner.pass_records[-1]["url"].startswith(new_base + "/r/"),
       "recover boot-gate rebind: post-gate pass opens URL on new host")
    healthy = {"ok": True, "listener": {
        "tls_mode": "boringfail", "public_host": new_host}}
    ok(runner._derived_listener_error(healthy) == "" and
       "REBIND attach_base %s -> %s" % (old_base, new_base) in blob,
       "recover boot-gate rebind: derived listener check expects new "
       "public_host")


def test_integrated_rebind_after_device_reboot(tmp):
    import server as S
    saved_lip = S.local_ipv4s
    saved_ph = S.PUBLIC_HOST
    saved_tm = S.TLS_MODE
    old_make = C._make_cfg
    old_runner = C.RecoveryRunner
    old_sync = C._sync_integrated_server
    old_sink = C._sink
    observed = {}
    old_host = "web--169-254-14-203.bf.test"
    new_host = "web--169-254-199-54.bf.test"
    old_base = "https://%s:8443" % old_host
    new_base = "https://%s:8443" % new_host
    try:
        seq = iter(["169.254.14.203", "169.254.199.54"])
        S.local_ipv4s = lambda: [next(seq, "169.254.199.54")]
        events = []
        handles = []
        captured = {}

        class _Handle(object):
            def __init__(self, port, n):
                self.port = port
                self.n = n
                self.stops = 0

            def stop(self):
                self.stops += 1
                events.append(("stop", self.n))

        hosts = {"169.254.14.203": old_host,
                 "169.254.199.54": new_host}

        def fake_serve(cfgx, sinkx, srv):
            events.append(("serve", cfgx.ip))
            cfgx.public_host = hosts.get(cfgx.ip, "")
            cfgx.tls_mode = "boringfail"
            h = _Handle(cfgx.port, len(handles))
            handles.append(h)
            return h

        class _RebindRunner(object):
            def __init__(self, cfgx, sinkx, opts):
                self.cfg = cfgx
                self.sink = sinkx
                self.opts = opts
                self.deps = {}
                captured["runner"] = self

            async def run(self):
                fn = self.deps.get("rebind_fn")
                captured["has_rebind"] = callable(fn)
                self.new_origin = await fn()
                return 0

        def fake_cfg(ns):
            d = os.path.join(tmp, "intrebind", "data")
            for sub in ("state", "runs"):
                os.makedirs(os.path.join(d, sub), exist_ok=True)
            return types.SimpleNamespace(
                data=d, state=os.path.join(d, "state"),
                runs=os.path.join(d, "runs"), root=ROOT, udid="UDID-TEST",
                verbose=0, color="never", utc=False, attach_server="",
                base_url="", boringfail_suffix="bf.test", port=8443,
                port_explicit=False, extra="",
                page="w18-gcquiet4-gck-quiet2-pq.html", http=False,
                ip="", public_host=None, tls_mode="ca")

        C._sync_integrated_server = lambda cfgx, srv: None
        C._make_cfg = lambda fg, ns: fake_cfg(ns)
        C.RecoveryRunner = _RebindRunner
        logsink = FakeSink()
        C._sink = lambda cfgx: logsink
        fg = types.SimpleNamespace(ROOT=ROOT, serve_in_thread=fake_serve)
        rc = C.cmd_recover(fg, ["--dry-run"])
        observed["public_host"] = S.PUBLIC_HOST
        observed["tls_mode"] = S.TLS_MODE
    finally:
        S.local_ipv4s = saved_lip
        S.PUBLIC_HOST = saved_ph
        S.TLS_MODE = saved_tm
        C._make_cfg = old_make
        C.RecoveryRunner = old_runner
        C._sync_integrated_server = old_sync
        C._sink = old_sink
    runner = captured.get("runner")
    cfgx = getattr(runner, "cfg", None)
    optsx = getattr(runner, "opts", None)
    ok(rc == 0 and captured.get("has_rebind") is True and
       events == [("serve", "169.254.14.203"), ("stop", 0),
                  ("serve", "169.254.199.54"), ("stop", 1)] and
       len(handles) == 2 and handles[0].stops == 1 and
       handles[1].stops == 1 and handles[0].port == handles[1].port == 8443,
       "integrated rebind: old listener stopped before same-port single "
       "listener rebind, final cleanup stops new handle")
    ok(getattr(runner, "new_origin", "") == new_base and
       cfgx.ip == "169.254.199.54" and cfgx.public_host == new_host and
       cfgx.attach_server == new_base and cfgx.base_url == new_base and
       optsx.attach_base == new_base and
       optsx.attach_expected_host == new_host and
       optsx.attach_derived is True and optsx.attach_explicit is False,
       "integrated rebind: cfg/opts/ip/public_host/origin updated for new "
       "link-local host")
    blob = "\n".join(t for _k, t in logsink.lines)
    kinds = "\n".join(k for k, _t in logsink.lines)
    ok(observed.get("public_host") == new_host and
       observed.get("tls_mode") == "boringfail" and
       "REBIND integrated listener after device reboot: host %s -> %s"
       % (old_host, new_host) in blob and
       "SESSION" in kinds and "SERVER" in kinds and
       "REBIND attach_base %s -> %s" % (old_base, new_base) in blob,
       "integrated rebind: server PUBLIC_HOST/TLS synced and SERVER/SESSION "
       "old->new host logged")
    ok(old_base != new_base,
       "integrated rebind: test exercised a real host change")


def test_probe_transaction_and_automation(tmp):
    data = os.path.join(tmp, "probefq", "data")
    os.makedirs(os.path.join(data, "state"))
    os.makedirs(os.path.join(data, "runs"))
    open(os.path.join(data, "beacons.log"), "w").close()
    open(os.path.join(data, "w18-events.jsonl"), "w").close()
    cfg = fake_cfg(os.path.join(tmp, "probefq"))
    cfg.data = data
    cfg.state = os.path.join(data, "state")
    cfg.runs = os.path.join(data, "runs")
    cfg.attach_server = "https://example.test:8443"
    cfg.crash_base = os.path.join(cfg.state, "crash-baseline.txt")
    cfg.page = "w18-gcquiet4-gck-quiet2-pq.html"
    cfg.extra = ""
    cfg.http = False
    cfg.port = 8443
    alloc = P.TagAllocator(data, seed=2200)
    bk = _AttachBk(os.path.join(data, "beacons.log"),
                   lambda tag: [("probeD", {"D": "0x123"})])
    res = asyncio.run(P.run_probe_attach(
        cfg, FakeSink(), alloc, extra="probe=1&skippool=1", timeout=5,
        attach_base=cfg.attach_server, bk=bk,
        sleep=lambda t: asyncio.sleep(0), now_fn=lambda: 1000.0,
        poll_s=0.01))
    evs = [json.loads(x) for x in open(
        os.path.join(data, "w18-events.jsonl")) if x.strip()]
    ok(res["verdict"] == "GOOD" and bk.clean == [res["tag"]] and
       res.get("epoch") is not None and
       any(e.get("kind") == "fq" and e.get("tag") == res["tag"] and
           e.get("verified") is True for e in evs),
       "probe transaction: run_probe_attach uses its own clean_start/epoch "
       "before open")
    # unverified clean_start fails the probe before any open
    class BadCleanBk(_AttachBk):
        async def bk_clean_start(self, tag, run=None, hold_released=False):
            return {"ok": False, "verified": False, "epoch": None,
                    "verdict": "FQ_SKIP_UNVERIFIED",
                    "detail": "W18_SKIP_FQ diagnostic"}
    alloc2 = P.TagAllocator(data, seed=2300)
    bk2 = BadCleanBk(os.path.join(data, "beacons.log"),
                     lambda tag: [("probeD", {"D": "0x123"})])
    res2 = asyncio.run(P.run_probe_attach(
        cfg, FakeSink(), alloc2, extra="probe=1&skippool=1", timeout=5,
        attach_base=cfg.attach_server, bk=bk2,
        sleep=lambda t: asyncio.sleep(0), now_fn=lambda: 1000.0))
    ok(res2.get("reason") == "fq-unverified" and bk2.opened == [],
       "probe transaction: unverified clean_start rejected before open")
    # held marker blocks probe clean_start/open
    with open(os.path.join(cfg.state, "recovery-HOLD-OK.json"), "w") as fh:
        json.dump({"v": 1, "ok": True, "tag": "held1a"}, fh)
    alloc3 = P.TagAllocator(data, seed=2400)
    bk3 = _AttachBk(os.path.join(data, "beacons.log"),
                    lambda tag: [("probeD", {"D": "0x123"})])
    sink3 = FakeSink()
    res3 = asyncio.run(P.run_probe_attach(
        cfg, sink3, alloc3, extra="probe=1&skippool=1", timeout=5,
        attach_base=cfg.attach_server, bk=bk3,
        sleep=lambda t: asyncio.sleep(0), now_fn=lambda: 1000.0))
    blob3 = "\n".join(t for _k, t in sink3.lines)
    ok(res3.get("reason") == "hold-marker" and bk3.clean == [] and
       bk3.opened == [] and "./pwn recover --clear-hold" in blob3 and
       "operator approval" in blob3,
       "probe transaction: held marker blocks FQ/tap/nav and logs exact "
       "--clear-hold hint")
    os.unlink(os.path.join(cfg.state, "recovery-HOLD-OK.json"))

    # W18_AUTOMATION propagated to the detached preflight probe child
    old = dict(os.environ)
    try:
        os.environ["W18_AUTOMATION"] = "1"
        out = os.path.join(tmp, "probe-aut.env")
        script = ("import os;open(%r,'w').write("
                  "os.environ.get('W18_AUTOMATION',''))" % out)
        cfgA = fake_cfg(os.path.join(tmp, "probe_child"))
        cfgA.data = os.path.join(tmp, "probe_child", "data")
        cfgA.state = os.path.join(tmp, "probe_child", "data", "state")
        cfgA.runs = os.path.join(tmp, "probe_child", "data", "runs")
        cfgA.attach_server = ""
        for d in (cfgA.data, cfgA.state, cfgA.runs):
            os.makedirs(d, exist_ok=True)
        cfgA.w18_automation = False
        alloc4 = P.TagAllocator(cfgA.data, seed=2501)
        asyncio.run(P.run_probe(
            cfgA, FakeSink(), alloc4, extra="probe=1&skippool=1",
            timeout=2, evidence_root=os.path.join(tmp, "probe_child", "ev"),
            pwn_argv=[sys.executable, "-c", script],
            sleep=lambda t: asyncio.sleep(0.02), poll_s=0.02))
        ok(open(out).read() == "0",
           "probe child: W18_AUTOMATION=0 propagated from cfg (preflight "
           "matches no-automation mode)")
    finally:
        os.environ.clear()
        os.environ.update(old)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_allocator(tmp)
        test_probe_parse(tmp)
        test_gate(tmp)
        test_gate_unknown_and_lock_conflict(tmp)
        test_gate_confirm(tmp)
        test_eval(tmp)
        test_defuse(tmp)
        test_defuse_nested(tmp)
        test_status(tmp)
        test_help_and_dispatch()
        test_beacon_tail_and_tags(tmp)
        test_attach_probe_no_child(tmp)
        test_boot_lock_and_reroll(tmp)
        test_hold_proof_and_marker(tmp)
        test_recovery_hold_and_proof(tmp)
        test_recovery_fail_fast_cases(tmp)
        test_recovery_fq_same_tag_guard(tmp)
        test_recovery_own_child_tags(tmp)
        test_recovery_preopen_restore_residue(tmp)
        test_recovery_guards_and_dry_run(tmp)
        test_recovery_crash_pull_and_redaction(tmp)
        test_deploy_hash_and_cert(tmp)
        test_attach_health_and_cli(tmp)
        test_attach_autoderive_and_verify(tmp)
        test_recovery_integrated_lifecycle(tmp)
        test_recovery_live_hold_watchdog(tmp)
        test_recovery_replay_incidents(tmp)
        test_recovery_empirical_probe_revalidation(tmp)
        test_geometry_reroll_rule(tmp)
        test_boot_gate_lock_conflict_auto_reroll(tmp)
        test_recovery_phase_reload_and_dhigh(tmp)
        test_gate_confirm_bad(tmp)
        test_recover_boot_degraded_reentry(tmp)
        test_gate_unbounded_reroll(tmp)
        test_recover_reroll_defaults(tmp)
        test_recover_bad_draw_auto_reroll(tmp)
        test_gate_rebind_after_reroll(tmp)
        test_recover_boot_gate_rebind(tmp)
        test_integrated_rebind_after_device_reboot(tmp)
        test_hold_marker_epoch_and_reconcile(tmp)
        test_recovery_transaction_contract(tmp)
        test_probe_transaction_and_automation(tmp)
        test_server_status_telemetry(tmp)
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
