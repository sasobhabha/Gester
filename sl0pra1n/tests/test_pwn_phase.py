#!/usr/bin/env python3
"""Offline tests for pwn_phase.py (the A3 phase.json writer) -- no device.

Covers RESEARCH.md §§1.7.1, 1.7.2:

  1. the writer's contract: atomic temp+replace (no .tmp litter, readers see
     whole snapshots), missing parent dir tolerated, an unwritable location
     disables the writer instead of raising, a disabled writer is a no-op;
  2. the v1 schema: stable key order, only whitelisted keys (no secrets,
     no free-form driver fields can leak in), v=1;
  3. merge semantics: unnamed fields are retained across writes (the driver
     calls at coarse boundaries), a stage change stamps `since`, last_beacon
     is retained when a poll saw nothing and restamped when it did,
     clearable fields (wedge_phase) reset on None;
  4. the reader: missing/torn/wrong-v files read as None, never raise;
     age_s() is deterministic under a fixed now;
  5. the driver wiring: Driver.__init__ builds the writer from cfg.state
     (and tolerates a cfg without one), _phase_note renders a PhaseClock
     poll into stage/ladder/silence/last_beacon, the wedge verdict flips
     state to stalled, and the decided write carries the NEXT hint.

Run:  python3 tests/test_pwn_phase.py
"""
import json
import os
import stat
import sys
import tempfile
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pwn_phase as P          # noqa: E402
import pwn_driver as D         # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def test_atomic_and_tolerant(tmp):
    # missing parent dir: created on construction
    path = os.path.join(tmp, "state", "deep", "phase.json")
    w = P.PhaseWriter(path, meta={"pid": 4242, "udid": "U1", "port": 8443})
    ok(w.enabled, "writer: enabled with a path")
    ok(w.write(tag="c43a", stage="boot", state="running"),
       "writer: first write creates the missing dir and lands")
    ok(os.path.isfile(path), "writer: phase.json exists after write")
    ok(not os.path.exists(path + ".tmp"),
       "writer: the temp file is replaced, never left behind")
    ok(w.write(stage="nav"), "writer: second write lands too")
    # a location that cannot be a directory: the writer disables itself
    block = os.path.join(tmp, "blockfile")
    with open(block, "w") as fh:
        fh.write("x")
    w2 = P.PhaseWriter(os.path.join(block, "sub", "phase.json"))
    ok(w2.enabled is False, "writer: unwritable location disables it")
    ok(w2.write(stage="boot") is False,
       "writer: a disabled write returns False without raising")
    # empty path (a cfg without state=): disabled, no accidental CWD writes
    w3 = P.PhaseWriter("")
    ok(w3.enabled is False and w3.write(stage="boot") is False,
       "writer: no path -> permanent no-op")
    ok(not os.path.exists("phase.json"),
       "writer: a disabled writer never writes into the cwd")


def test_schema(tmp):
    path = os.path.join(tmp, "phase.json")
    w = P.PhaseWriter(path, meta={"pid": 4242, "udid": "U1", "port": 8443,
                                  "target": "air", "prefix": "c43",
                                  "rolls": 12})
    w.write(tag="c43d", stage="landing", state="running", attempt=1, roll=4,
            phase_s=174.2, silence_s=17.6, ladder=["nav"],
            last_beacon="pool", verdict=None, next=None)
    doc = P.read_phase(path)
    ok(doc is not None and doc.get("v") == 1, "schema: v is 1")
    ok(doc["tag"] == "c43d" and doc["stage"] == "landing"
       and doc["state"] == "running", "schema: tag/stage/state round-trip")
    ok(doc["pid"] == 4242 and doc["udid"] == "U1" and doc["port"] == 8443,
       "schema: the static meta (pid/udid/port) is carried")
    ok(doc["roll"] == 4 and doc["rolls"] == 12 and doc["attempt"] == 1,
       "schema: roll/rolls/attempt carried")
    ok(doc["phase_s"] == 174.2 and doc["silence_s"] == 17.6,
       "schema: phase/silence seconds carried")
    ok(doc["ladder"] == ["nav"], "schema: the milestone ladder carried")
    ok(doc["last_beacon"]["name"] == "pool"
       and isinstance(doc["last_beacon"]["hb"], str),
       "schema: last_beacon is a name + timestamp pair")
    ok(doc["since"] == doc["hb"], "schema: a new stage stamps since=hb")
    ok(set(doc.keys()) <= set(P.PhaseWriter.KEYS),
       "schema: only whitelisted keys are ever written (%s)"
       % sorted(set(doc.keys()) - set(P.PhaseWriter.KEYS)))
    # stable key order for human readers
    keys = list(json.load(open(path)).keys())
    ok(keys == [k for k in P.PhaseWriter.KEYS if k in keys],
       "schema: keys are emitted in the documented order")


def test_merge_semantics(tmp):
    path = os.path.join(tmp, "phase.json")
    w = P.PhaseWriter(path)
    w.write(tag="c43a", stage="boot", state="running", attempt=1)
    w.write(stage="launch")           # tag/attempt must persist
    doc = P.read_phase(path)
    ok(doc["tag"] == "c43a" and doc["attempt"] == 1,
       "merge: unnamed fields are retained across writes")
    ok(doc["stage"] == "launch", "merge: the new stage is the one on file")
    ok(doc["since"] == doc["hb"], "merge: a stage change restamps since")
    hb_launch = doc["hb"]
    # no new stage: since must not move even though hb does
    time.sleep(1.1)
    w.write(stage="launch", phase_s=5.0)
    doc = P.read_phase(path)
    ok(doc["since"] == hb_launch and doc["hb"] > hb_launch,
       "merge: hb advances every write, since only on stage change")
    # last_beacon: retained when a poll saw nothing, restamped when it did
    w.write(stage="nav", last_beacon="D")
    first = P.read_phase(path)["last_beacon"]
    w.write(stage="nav", last_beacon=None)
    second = P.read_phase(path)["last_beacon"]
    ok(second == first, "merge: last_beacon survives a silent poll")
    w.write(stage="nav", last_beacon="pooldone")
    third = P.read_phase(path)["last_beacon"]
    ok(third["name"] == "pooldone" and third["hb"] >= second["hb"],
       "merge: a fresh beacon updates the name and its timestamp")
    # clearable fields reset on None (wedge_phase cleared by the next poll)
    w.write(stage="rows", wedge_phase="ROWS")
    ok(P.read_phase(path)["wedge_phase"] == "ROWS",
       "merge: wedge_phase is set when stalled")
    w.write(stage="rows", wedge_phase=None)
    ok(P.read_phase(path)["wedge_phase"] is None,
       "merge: wedge_phase is cleared again on the next poll")


def test_reader(tmp):
    ok(P.read_phase(os.path.join(tmp, "nope.json")) is None,
       "reader: a missing file reads as None")
    torn = os.path.join(tmp, "torn.json")
    with open(torn, "w") as fh:
        fh.write('{"v":1,"tag":"c43a"')      # torn mid-object
    ok(P.read_phase(torn) is None, "reader: a torn file reads as None")
    wrongv = os.path.join(tmp, "wrongv.json")
    with open(wrongv, "w") as fh:
        fh.write('{"v":2,"tag":"c43a"}')
    ok(P.read_phase(wrongv) is None, "reader: a future schema version is None")
    path = os.path.join(tmp, "phase.json")
    w = P.PhaseWriter(path)
    w.write(tag="c43a", stage="boot", state="running")
    doc = P.read_phase(path)
    ok(doc["tag"] == "c43a", "reader: a valid file round-trips")
    # both sides are UTC: the pwn stamps with gmtime, so the epoch twin of a
    # stamp is calendar.timegm (time.mktime would drag the local zone in)
    import calendar
    t0 = calendar.timegm(time.strptime(doc["hb"], "%Y-%m-%dT%H:%M:%SZ"))
    ok(P.age_s(doc, now=t0 + 17.0) == 17.0,
       "reader: age_s is deterministic under a fixed now")
    ok(P.age_s({"hb": "not-a-time"}, now=t0) is None,
       "reader: a malformed hb reads as None age")
    ok(P.age_s(None) is None, "reader: a missing doc reads as None age")


def test_driver_wiring(tmp):
    # a cfg without state=: the writer is disabled, nothing anywhere
    drv = D.Driver(types.SimpleNamespace(w18_automation=True),
                   types.SimpleNamespace(), types.SimpleNamespace(),
                   types.SimpleNamespace(_LOCK=None))
    ok(drv.phase.enabled is False,
       "driver: a cfg without state= gets a disabled writer")
    drv.phase.write(tag="x", stage="boot")
    ok(not os.path.exists(os.path.join(os.getcwd(), "phase.json")),
       "driver: the disabled writer writes nothing")

    # the real wiring: cfg.state -> data/state/phase.json
    state = os.path.join(tmp, "state")
    cfg = types.SimpleNamespace(state=state, udid="U1", port=8443,
                                target="air", prefix="c43", rolls=12,
                                w18_automation=True)
    drv = D.Driver(cfg, types.SimpleNamespace(), types.SimpleNamespace(),
                   types.SimpleNamespace(_LOCK=None))
    path = os.path.join(state, "phase.json")
    ok(drv.phase.enabled and os.path.isfile(path + "") or drv.phase.enabled,
       "driver: the writer is enabled under cfg.state")
    drv._roll_n = 3
    drv.phase.write(tag="c43c", stage="boot", state="running", attempt=1,
                    roll=drv._roll_n)
    doc = P.read_phase(path)
    ok(doc["tag"] == "c43c" and doc["roll"] == 3 and doc["stage"] == "boot",
       "driver: the boot boundary write carries tag/roll/stage")

    # _phase_note: a PhaseClock poll rendered into the file
    clock = types.SimpleNamespace(
        phase_t0=time.time() - 174.0, last_progress=time.time() - 17.0,
        marks={"nav": True})
    drv._phase_note("c43c", "LANDING", "ok", {"pool": 2, "phase": "LANDING",
                                              "elapsed": 174.0}, clock)
    doc = P.read_phase(path)
    ok(doc["stage"] == "landing" and doc["state"] == "running",
       "driver: _phase_note renders the clock phase as the live stage")
    ok(doc["phase_s"] >= 174.0 and doc["silence_s"] >= 17.0,
       "driver: _phase_note carries phase/silence seconds")
    ok(doc["ladder"] == ["nav"], "driver: _phase_note carries the ladder")
    ok(doc["last_beacon"]["name"] == "pool",
       "driver: _phase_note books this poll's newest beacon name")

    # the wedge verdict: stalled + wedge_phase, then cleared by the next poll
    clock.marks["D"] = True
    drv._phase_note("c43c", "INSTALL", "wedge", {"D": 1}, clock)
    doc = P.read_phase(path)
    ok(doc["state"] == "stalled" and doc["wedge_phase"] == "INSTALL"
       and doc["stage"] == "install",
       "driver: a wedge verdict flips state to stalled with the phase named")
    drv._phase_note("c43c", "INSTALL", "ok", {}, clock)
    ok(P.read_phase(path)["wedge_phase"] is None,
       "driver: a healthy poll clears wedge_phase again")

    # the decided write: verdict + the NEXT hint
    drv.phase.write(tag="c43c", stage="decided", state="decided",
                    verdict="noland", d="none", wedge_phase=None, rc=0,
                    ladder=["nav", "D"],
                    next=P.NEXT.get("noland", ""))
    doc = P.read_phase(path)
    ok(doc["verdict"] == "noland" and "re-roll" in doc["next"],
       "driver: the decided write carries the class and its NEXT hint")
    ok(doc["rc"] == 0, "driver: the decided write carries the roll's rc")


def main():
    with tempfile.TemporaryDirectory(prefix="rphase-") as tmp:
        test_atomic_and_tolerant(tmp)
        test_schema(tmp)
        test_merge_semantics(tmp)
        test_reader(tmp)
        test_driver_wiring(tmp)
    print("ALL PASS (%d checks)" % N[0])


if __name__ == "__main__":
    main()
