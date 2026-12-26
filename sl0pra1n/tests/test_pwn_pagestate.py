#!/usr/bin/env python3
"""Offline tests for pwn_pagestate.py + the crash-classification additions
to pwn_supervisor.py / pwn_driver.py (RESEARCH.md §3.3.4).

No device, no network, no repo state.  Run:  python3 tests/test_pwn_pagestate.py
"""
import asyncio
import calendar
import json
import os
import sys
import tempfile
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pwn_pagestate as P   # noqa: E402
import pwn_supervisor as S  # noqa: E402
import pwn_driver as D      # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def E(stamp):
    """'2026-12-19T20:00:00Z' -> epoch float (the tests' clock)."""
    return calendar.timegm(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S"))


def make_data(tmp):
    data = os.path.join(tmp, "data")
    os.makedirs(data, exist_ok=True)
    return data


def add_get(data, tag, ts, q=None, path=None, status=200):
    row = {"ts": ts.rstrip("Z") + ".000Z",   # the server's millisecond stamp
           "kind": "req", "port": 8443,
           "ip": "192.0.2.186",
           "path": path or ("/w18-gcquiet4-gck-quiet2-pq.html"),
           "q": q if q is not None else {"u": tag, "os": "27.0"},
           "status": status, "bytes": 1000, "tag": tag, "stage": "asset",
           "verdict": "ok", "critical": False}
    with open(os.path.join(data, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def add_beacon(data, tag, ts, stage, payload="x"):
    line = "%s 192.0.2.186 /beacon/%s/%s?%s 204 -\n" % (
        ts + "Z", tag, stage, payload)
    with open(os.path.join(data, "beacons.log"), "a", encoding="utf-8") as fh:
        fh.write(line)


# ------------------------------------------------------------- page_state
def test_unknown_no_evidence(tmp):
    data = make_data(tmp)
    pt = P.PageTracker(data, "g1a")
    ps = pt.sample(now=E("2026-12-19T20:00:00Z"))
    ok(ps["state"] == "unknown", "page: no evidence => unknown")
    ok(ps["reloads"] == 0 and ps["hb_age"] is None,
       "page: unknown carries no reload/heartbeat claim")
    pt2 = P.PageTracker("", "g1a")
    ok(pt2.sample()["state"] == "unknown",
       "page: empty data dir => unknown, never raises")


def test_alive_single_run(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    for ts, stage in (("20:00:05", "probe"), ("20:00:06", "build"),
                      ("20:00:07", "s1built"), ("20:01:00", "pool"),
                      ("20:05:00", "pooldone"), ("20:05:01", "aftrigger"),
                      ("20:05:02", "nofake"), ("20:05:03", "done"),
                      ("20:05:04", "sum")):
        add_beacon(data, "g1a", "2026-12-19T" + ts, stage)
    ps = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:05:05Z"))
    ok(ps["state"] == "alive", "page: terminal beacon => alive")
    ok(ps["page_gets"] == 1 and ps["reloads"] == 0,
       "page: one document load is not a reload")
    ok(ps["chain_runs"] == 1 and ps["terminal"] is True,
       "page: one chain run, terminal")
    ok(ps["hb_age"] == 1.0, "page: hb_age is the last beacon's age")
    ok(ps["last_beacon"] == "sum", "page: last beacon stage reported")
    # a quiet held page (no beacon for a long time) is STILL alive: the run
    # reached its terminal boundary; quiet is normal after `done`
    ps2 = P.PageTracker(data, "g1a").sample(
        now=E("2026-12-19T23:00:00Z"))
    ok(ps2["state"] == "alive",
       "page: a quiet page after its terminal beacon is alive, not stale")


def test_reload_counting(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    for ts, stage in (("20:00:05", "probe"), ("20:00:07", "s1built"),
                      ("20:05:03", "done"), ("20:05:04", "sum")):
        add_beacon(data, "g1a", "2026-12-19T" + ts, stage)
    pt = P.PageTracker(data, "g1a")
    pt.sample(now=E("2026-12-19T20:05:05Z"))
    # the 20:20Z case: a second GET of the IDENTICAL chain URL
    add_get(data, "g1a", "2026-12-19T20:20:52Z")
    ps = pt.sample(now=E("2026-12-19T20:20:53Z"))
    ok(ps["reloads"] == 1, "page: a second GET of the chain URL is a reload")
    ok(ps["state"] == "reloaded",
       "page: reload seen, re-run not terminal => reloaded")
    ok(ps["same_url_reloads"] == 1,
       "page: the reload reused the identical URL (same_url_reloads=1)")
    # the re-run completes
    for ts, stage in (("20:21:00", "s1built"), ("20:21:30", "pool"),
                      ("20:25:00", "pooldone"), ("20:25:44", "done")):
        add_beacon(data, "g1a", "2026-12-19T" + ts, stage)
    ps = pt.sample(now=E("2026-12-19T20:25:45Z"))
    ok(ps["state"] == "alive" and ps["terminal"] is True,
       "page: the re-run's terminal beacon returns the page to alive")
    ok(ps["reloads"] == 1 and ps["chain_runs"] == 2,
       "page: reloads/chain_runs survive the re-run")
    # two more identical GETs (the full 20:20-20:21Z shape: 3 same-URL loads)
    add_get(data, "g1a", "2026-12-19T20:21:40Z")
    add_get(data, "g1a", "2026-12-19T20:21:48Z")
    ps = pt.sample(now=E("2026-12-19T20:21:49Z"))
    ok(ps["reloads"] == 3, "page: three more document loads count as 3 reloads")
    ok(ps["same_url_reloads"] >= 2,
       "page: identical-URL reloads are counted (same_url_reloads)")


def test_open_hop_and_frame_noise(tmp):
    data = make_data(tmp)
    # regression: historical tag-empty/other-tag GET rows must not count
    # toward this tag's page_gets/reloads.
    add_get(data, "", "2026-12-14T09:53:23Z")
    add_get(data, "other1a", "2026-12-19T19:59:00Z")
    add_get(data, "g1a", "2026-12-19T20:00:00Z", path="/r/g1a")
    add_get(data, "g1a", "2026-12-19T20:00:01Z", path="/frames/x?u=g1ab1")
    add_get(data, "g1a", "2026-12-19T20:00:02Z")
    add_beacon(data, "g1a", "2026-12-19T20:00:07Z", "s1built")
    ps = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:00:08Z"))
    ok(ps["opens"] == 1, "page: /r/<tag> 302 hop counted as an open")
    ok(ps["page_gets"] == 1 and ps["reloads"] == 0,
       "page: tag-empty/other-tag historical GETs are not this tag's loads")
    ok(ps["state"] == "alive", "page: hop + document load => alive run")


def test_stale_detection(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    add_beacon(data, "g1a", "2026-12-19T20:00:05Z", "s1built")
    pt = P.PageTracker(data, "g1a")
    ps = pt.sample(now=E("2026-12-19T20:01:00Z"))
    ok(ps["state"] == "alive", "page: run in progress, beacon fresh => alive")
    ps = pt.sample(now=E("2026-12-19T20:20:00Z"))
    ok(ps["state"] == "stale",
       "page: run open, no beacon for stale_s => stale (the wedged/reloaded "
       "page the process-only hold could not see)")
    add_beacon(data, "g1a", "2026-12-19T20:20:05Z", "done")
    ps = pt.sample(now=E("2026-12-19T20:20:06Z"))
    ok(ps["state"] == "alive" and ps["terminal"] is True,
       "page: a terminal beacon clears stale")
    # a tighter threshold via the constructor
    pt2 = P.PageTracker(data, "g2a", stale_s=60)
    add_get(data, "g2a", "2026-12-19T21:00:00Z")
    add_beacon(data, "g2a", "2026-12-19T21:00:05Z", "s1built")
    ps = pt2.sample(now=E("2026-12-19T21:02:00Z"))
    ok(ps["state"] == "stale", "page: stale_s is honoured per tracker")
    # a document load with NO beacon at all also goes stale (JS never ran)
    pt3 = P.PageTracker(data, "g3a", stale_s=60)
    add_get(data, "g3a", "2026-12-19T22:00:00Z")
    ps = pt3.sample(now=E("2026-12-19T22:00:10Z"))
    ok(ps["state"] == "alive", "page: fresh load with no beacon => alive")
    ps = pt3.sample(now=E("2026-12-19T22:05:00Z"))
    ok(ps["state"] == "stale",
       "page: load with no beacon at all goes stale after stale_s")


def test_reload_after_nofake(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    add_beacon(data, "g1a", "2026-12-19T20:05:02Z", "nofake")
    add_beacon(data, "g1a", "2026-12-19T20:05:03Z", "done")
    add_get(data, "g1a", "2026-12-19T20:05:04Z")   # the page's own retry
    ps = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:05:05Z"))
    ok(ps["reload_after_nofake"] is True,
       "page: a reload after a nofake beacon is flagged as the page's own "
       "retry reload")
    data2 = make_data(tmp + "-b")
    add_get(data2, "g1b", "2026-12-19T20:00:00Z")
    add_get(data2, "g1b", "2026-12-19T20:20:52Z")  # external reload, no nofake
    ps = P.PageTracker(data2, "g1b").sample(now=E("2026-12-19T20:20:53Z"))
    ok(ps["reload_after_nofake"] is False,
       "page: a reload with no nofake before it is not a self-retry")


def test_reload_after_trigger(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    # cold first load ends with /aftrigger fired=false; the deliberate eval
    # reload GET after nofake must NOT be flagged as post-trigger.
    add_beacon(data, "g1a", "2026-12-19T20:05:00Z", "aftrigger",
               "%7B%22fired%22%3Afalse%2C%22lists%22%3A0%7D")
    add_get(data, "g1a", "2026-12-19T20:05:02Z")   # eval reload after nofake
    ps = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:05:03Z"))
    ok(ps["reload_after_trigger"] is False,
       "page: first-load aftrigger fired=false + eval reload is not "
       "post-trigger reload")
    add_beacon(data, "g1a", "2026-12-19T20:10:00Z", "then",
               "INBUILD%3D1")
    ps1 = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:10:01Z"))
    ok(ps1["reload_after_trigger"] is False,
       "page: eval reload before trigger is not a post-trigger reload")
    add_get(data, "g1a", "2026-12-19T20:10:02Z")   # unexpected reload after t4
    ps2 = P.PageTracker(data, "g1a").sample(now=E("2026-12-19T20:10:03Z"))
    ok(ps2["reload_after_trigger"] is True,
       "page: document GET after trigger/landing is flagged")
    # second-truncated trigger vs millisecond initial GET in the same second
    data3 = make_data(tmp + "-c")
    add_get(data3, "g1a", "2026-12-19T20:00:00Z")
    add_beacon(data3, "g1a", "2026-12-19T20:10:00Z", "then",
               "INBUILD%3D1")
    with open(os.path.join(data3, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        fh.write(json.dumps({
            "ts": "2026-12-19T20:10:00.070Z", "kind": "req",
            "port": 8443, "ip": "1.2.3.4",
            "path": "/w18-gcquiet4-gck-quiet2-pq.html",
            "q": {"u": "g1a"}, "status": 200, "bytes": 1, "tag": "g1a",
            "stage": "asset", "verdict": "ok", "critical": False}) + "\n")
    ps3 = P.PageTracker(data3, "g1a").sample(now=E("2026-12-19T20:10:01Z"))
    ok(ps3["reload_after_trigger"] is False,
       "page: second-truncated trigger does not flag same-second initial GET")


def test_incremental_and_rotation(tmp):
    data = make_data(tmp)
    add_get(data, "g1a", "2026-12-19T20:00:00Z")
    add_beacon(data, "g1a", "2026-12-19T20:00:05Z", "s1built")
    pt = P.PageTracker(data, "g1a")
    a = pt.sample(now=E("2026-12-19T20:00:06Z"))
    b = pt.sample(now=E("2026-12-19T20:00:07Z"))
    ok(a["evidence"] == b["evidence"] and a["page_gets"] == b["page_gets"]
       and a["chain_runs"] == b["chain_runs"],
       "page: repeat samples do not re-count (incremental offsets)")
    # rotation: the file shrinks under the tracker
    with open(os.path.join(data, "beacons.log"), "w", encoding="utf-8") as fh:
        fh.write("2026-12-19T21:00:00Z 1.2.3.4 /beacon/g1a/build?p 204 -\n")
    ps = pt.sample(now=E("2026-12-19T21:00:01Z"))
    ok(ps["state"] in ("alive", "reloaded", "stale", "unknown"),
       "page: a shrunk (rotated) beacons.log is re-read, never raises")
    ok(ps["page_gets"] == 1, "page: events offsets survive beacon rotation")


def test_malformed_never_raises(tmp):
    data = make_data(tmp)
    with open(os.path.join(data, "beacons.log"), "w", encoding="utf-8") as fh:
        fh.write("garbage line\n")
        fh.write("2026-12-19T20:00:00Z 1.2.3.4 /beacon/other/stage 204 -\n")
        fh.write("2026-12-19T20:00:01Z 1.2.3.4 /beacon/g1a 204 -\n")
    with open(os.path.join(data, "w18-events.jsonl"), "w",
              encoding="utf-8") as fh:
        fh.write("{not json\n")
        fh.write("\n")
        fh.write(json.dumps({"kind": "req", "path": "/x", "q": 5}) + "\n")
    pt = P.PageTracker(data, "g1a")
    ps = pt.sample(now=E("2026-12-19T20:00:02Z"))
    ok(isinstance(ps, dict) and ps["state"] in
       ("unknown", "alive", "stale", "reloaded"),
       "page: malformed logs degrade to a verdict, never an exception")


def test_describe():
    s = P.describe({"state": "alive", "reloads": 1, "hb_age": 12.3})
    ok(s == "page=alive reloads=1 hb=12s", "page: describe() HOLD-line form")
    s = P.describe({"state": "unknown", "reloads": 0, "hb_age": None})
    ok(s == "page=unknown reloads=0 hb=-",
       "page: describe() with no heartbeat reads hb=-")


def add_fq(data, tag, epoch, ts, verified=True):
    row = {"ts": ts, "kind": "fq", "port": 8443, "ip": "127.0.0.1",
           "path": "", "q": {}, "status": 0, "bytes": 0, "tag": tag,
           "stage": "fq", "verdict": "fq-ok" if verified else "fq-unverified",
           "critical": False, "epoch": epoch, "verified": verified,
           "safari_pids": ["100"], "webcontent_pids": ["200"]}
    with open(os.path.join(data, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def add_hop(data, tag, ts):
    row = {"ts": ts, "kind": "req", "port": 8443,
           "ip": "192.0.2.186", "path": "/r/" + tag, "q": {"u": tag},
           "method": "GET", "status": 302, "bytes": 0, "tag": tag,
           "stage": "open", "verdict": "redirect", "critical": False}
    with open(os.path.join(data, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def add_doc(data, tag, ts, method="GET", q=None, path=None):
    row = {"ts": ts, "kind": "req", "port": 8443,
           "ip": "192.0.2.186",
           "path": path or "w18-gcquiet4-gck-quiet2-pq.html",
           "q": q if q is not None else {"u": tag, "os": "27.0"},
           "method": method, "status": 200, "bytes": 1000, "tag": tag,
           "stage": "asset", "verdict": "ok", "critical": False}
    row["path"] = "/" + row["path"].lstrip("/")
    with open(os.path.join(data, "w18-events.jsonl"), "a",
              encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def test_epoch_page_tracker(tmp):
    data = make_data(tmp)
    tag = "ep1a"
    add_fq(data, tag, 100, "2026-12-19T20:00:00.000Z", verified=True)
    # first open: hop then document GET in the same epoch
    add_hop(data, tag, "2026-12-19T20:00:01Z")
    add_doc(data, tag, "2026-12-19T20:00:02Z")
    add_beacon(data, tag, "2026-12-19T20:00:05Z", "pool")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:00:06Z"))
    ok(ps["page_gets"] == 1 and ps["reloads"] == 0 and
       ps["opens"] == 1 and ps["clean_start_ok"] is True,
       "epoch: first open in epoch is one GET/zero reloads, clean")
    ok(ps["epoch"] == 100 and ps["epoch_verified"] is True,
       "epoch: tracker reports the latest matching FQ epoch/verified")
    # same-epoch reload
    add_doc(data, tag, "2026-12-19T20:00:30Z")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:00:31Z"))
    ok(ps["page_gets"] == 2 and ps["reloads"] == 1 and
       ps["state"] == "reloaded" and ps["clean_start_ok"],
       "epoch: same-epoch second GET is a reload (hop already present)")
    # HEAD is not a document load
    add_doc(data, tag, "2026-12-19T20:00:40Z", method="HEAD")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:00:41Z"))
    ok(ps["page_gets"] == 2 and ps["reloads"] == 1,
       "epoch: HEAD is not a document (GET-only classification)")
    # cross-epoch reset: new verified FQ epoch resets gets/reloads
    add_fq(data, tag, 200, "2026-12-19T20:01:00.000Z", verified=True)
    add_hop(data, tag, "2026-12-19T20:01:01Z")
    add_doc(data, tag, "2026-12-19T20:01:02Z")
    add_beacon(data, tag, "2026-12-19T20:01:05Z", "probe")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:01:06Z"))
    ok(ps["epoch"] == 200 and ps["epoch_verified"] is True and
       ps["page_gets"] == 1 and ps["reloads"] == 0 and
       ps["opens"] == 1 and ps["state"] == "alive",
       "epoch: cross-epoch reset drops pre-epoch GETs/opens/beacons")
    # restored full-URL load with no /r hop in epoch = violation
    add_fq(data, tag, 300, "2026-12-19T20:02:00.000Z", verified=True)
    add_doc(data, tag, "2026-12-19T20:02:01Z")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:02:02Z"))
    ok(not ps["clean_start_ok"] and ps["restored_full_url"] and
       any(v.get("kind") == "full_url_without_open_hop"
           for v in ps["clean_start_violations"]),
       "epoch: restored full-URL load without in-epoch /r hop is a "
       "clean-start violation, never ignored")
    # restored old-tag load after our epoch = violation
    add_fq(data, tag, 400, "2026-12-19T20:03:00.000Z", verified=True)
    add_hop(data, tag, "2026-12-19T20:03:01Z")
    add_doc(data, tag, "2026-12-19T20:03:02Z")
    add_doc(data, "oldtag1a", "2026-12-19T20:03:03Z")
    ps = P.PageTracker(data, tag).sample(now=E("2026-12-19T20:03:04Z"))
    ok(not ps["clean_start_ok"] and
       any(v.get("kind") == "restored_old_tag_load" and
           v.get("tag") == "oldtag1a"
           for v in ps["clean_start_violations"]),
       "epoch: restored old-tag document load in our epoch is reported as "
       "a clean-start violation")


# --------------------------------------------------- crash classification
def test_classify_receipt():
    c = S.classify_receipt
    ok(c("com.apple.WebKit.WebContent-2026-12-19-201641.ips") == "webcontent",
       "crash: WebContent receipt -> webcontent")
    ok(c("com.apple.WebKit.WebContent.cpu_resource-2026-12-20-092409.ips")
       == "webcontent",
       "crash: the CPU-budget watchdog receipt is still webcontent")
    ok(c("com.apple.WebKit.GPU-2026-12-19-101010.ips") == "gpu",
       "crash: GPU receipt -> gpu")
    ok(c("com.apple.WebKit.Networking-2026-12-19-101011.ips") == "networking",
       "crash: Networking receipt -> networking")
    ok(c("com.apple.mobilesafari-2026-12-19-101012.ips") == "safariui",
       "crash: Safari UI receipt -> safariui")
    ok(c("dtscreencaptured-2026-12-19-101013.ips") == "dtscreencaptured",
       "crash: screen-capture daemon -> dtscreencaptured (noise)")
    ok(c("JetsamEvent-2026-12-19-222243.ips") == "jetsam",
       "crash: JetsamEvent -> jetsam (memory pressure, not a page crash)")
    ok(c("some-other-daemon-2026-12-19-101014.ips") == "other",
       "crash: unknown process -> other")
    ok(c("") == "other" and c(None) == "other",
       "crash: empty names classify as other, never raise")
    got = S.classify_receipts([
        "com.apple.WebKit.WebContent-2026-12-19-201641.ips",
        "com.apple.WebKit.WebContent-2026-12-19-201642.ips",
        "dtscreencaptured-2026-12-19-101013.ips",
        "JetsamEvent-2026-12-19-222243.ips"])
    ok(got == {"webcontent": 2, "jetsam": 1, "dtscreencaptured": 1},
       "crash: classify_receipts counts by process")
    ok(list(got.keys()) == ["webcontent", "jetsam", "dtscreencaptured"],
       "crash: class order is CRASH_CLASS_ORDER")
    ok(S.crash_class_line({"webcontent": 1, "gpu": 2}) == "webcontent=1,gpu=2"
       and S.crash_class_line({}) == "",
       "crash: crash_class_line formats the HOLD-line field")


def test_crash_summary_today():
    names = [
        "com.apple.WebKit.WebContent-2026-12-19-201641.ips",
        "com.apple.WebKit.WebContent-2026-12-20-092409.ips",
        "com.apple.WebKit.WebContent.cpu_resource-2026-12-20-111111.ips",
        "dtscreencaptured-2026-12-19-101013.ips",
        "JetsamEvent-2026-12-19-222243.ips",
    ]
    real_day = S.device_day
    S.device_day = lambda now=None: "2026-12-20"
    try:
        got = S.crash_summary(names)   # day=None -> the device's today
    finally:
        S.device_day = real_day
    ok(got == {"webcontent": 2},
       "crash: crashes_today counts the device's today, not the whole store")
    S.device_day = lambda now=None: "2026-12-21"
    try:
        got = S.crash_summary(names)   # just after midnight
    finally:
        S.device_day = real_day
    ok(got == {},
       "crash: right after device midnight yesterday's receipts are not "
       "today's crashes")
    at = E("2026-12-20T22:30:00Z")     # 01:30 on the 21st at UTC+3
    env = os.environ.get("W18_DEVICE_UTC_OFFSET")
    try:
        os.environ["W18_DEVICE_UTC_OFFSET"] = "3"
        ok(S.device_day(at) == "2026-12-21",
           "crash: device_day honours the device UTC offset")
        os.environ["W18_DEVICE_UTC_OFFSET"] = "-5.5"
        ok(S.device_day(at) == "2026-12-20",
           "crash: device_day handles a negative half-hour offset")
        os.environ["W18_DEVICE_UTC_OFFSET"] = "not-a-number"
        ok(S.device_day(at) == time.strftime("%Y-%m-%d", time.localtime(at)),
           "crash: an unusable offset falls back to the host's local zone")
    finally:
        if env is None:
            os.environ.pop("W18_DEVICE_UTC_OFFSET", None)
        else:
            os.environ["W18_DEVICE_UTC_OFFSET"] = env
    got = S.crash_summary(names, day="2026-12-19")
    ok(got == {"webcontent": 1, "dtscreencaptured": 1, "jetsam": 1},
       "crash: an explicit day filters the summary by process")
    ok(S.crash_date("JetsamEvent-2026-12-19-222243.ips") == "2026-12-19"
       and S.crash_date("no-date-here.ips") == "",
       "crash: crash_date reads the embedded device-local day")


# ------------------------------------------------------- policy no-change
def _old_no_probe(crash_new, wc_pids, zero_samples, need=2):
    """The 2026-12-19 policy, verbatim, as the regression oracle."""
    return bool(crash_new and wc_pids == 0) or zero_samples >= need


def _old_probe(alive_false, crash_new, wc_pids, need=2):
    return int(alive_false) >= int(need) and bool(crash_new or wc_pids == 0)


def test_policy_default_unchanged():
    F = S.hold_should_end_no_probe
    for crash_new in (True, False):
        for wc in (0, 1, 2, 5):
            for zero in (0, 1, 2, 3):
                for need in (2, 3):
                    ok(F(crash_new, wc, zero, need)
                       == _old_no_probe(crash_new, wc, zero, need),
                       "policy: no-probe defaults equal the old policy "
                       "(crash=%s wc=%d zero=%d need=%d)"
                       % (crash_new, wc, zero, need))
    G = S.hold_should_end
    for af in (0, 1, 2, 3):
        for crash_new in (True, False):
            for wc in (0, 2, 5):
                ok(G(af, crash_new, wc) == _old_probe(af, crash_new, wc),
                   "policy: probe hold unchanged (af=%d crash=%s wc=%d)"
                   % (af, crash_new, wc))


def test_policy_page_optin():
    F = S.hold_should_end_no_probe
    ok(F(False, 2, 0, page_state="stale", page_stale_samples=1) is False,
       "policy: page stale below the need => keep (default need=2)")
    ok(F(False, 2, 0, page_state="stale", page_stale_samples=2) is True,
       "policy: page stale for need samples ends the hold under wc_pids=2")
    ok(F(False, 2, 0, page_state="alive", page_stale_samples=9) is False,
       "policy: a live page never ends by page state")
    ok(F(False, 2, 0, page_state=None, page_stale_samples=9) is False,
       "policy: page_state=None (W18_PAGESTATE_END off) can never end")
    ok(F(True, 2, 0, page_state="stale", page_stale_samples=2) is True,
       "policy: page stale + crash still ends (old rule already did)")


def test_policy_crash_class_optin():
    F = S.hold_should_end_no_probe
    ok(F(True, 2, 0) is False,
       "policy: default corpse policy -- a WebContent death under a second "
       "renderer (wc_pids=2) alone never ends the hold")
    ok(F(True, 2, 0, crash_classes={"webcontent": 1},
         end_classes={"webcontent"}) is True,
       "policy: W18_CRASH_END_CLASS=webcontent ends on a WebContent death "
       "even with wc_pids up (not masked by another WebContent)")
    ok(F(True, 2, 0, crash_classes={"gpu": 1},
         end_classes={"webcontent"}) is False,
       "policy: a GPU-only receipt does not match end_classes=webcontent")
    ok(F(True, 2, 0, crash_classes={"webcontent": 1}) is False,
       "policy: without end_classes the class verdict changes nothing")


# ------------------------------------------------- pull_crash + driver seam
class FakeStoreBk(object):
    """bk_crash_ls/bk_boot_id/bk_crash_pull over a fixed name list."""

    def __init__(self, names):
        self.names = names

    async def bk_crash_ls(self, out_path):
        with open(out_path, "w", encoding="utf-8") as fh:
            for nm in self.names:
                fh.write("/private/var/mobile/Library/Logs/CrashReporter/"
                         "%s\n" % nm)

    async def bk_boot_id(self):
        return "BOOTTEST1"

    async def bk_crash_pull(self, out_dir, match):
        return True


def test_pull_crash_records_classes(tmp):
    data = make_data(tmp)
    names = ["com.apple.WebKit.WebContent-2026-12-19-201641.ips",
             "dtscreencaptured-2026-12-19-101013.ips"]
    bk = FakeStoreBk(names)
    cfg = types.SimpleNamespace(
        crash_base=os.path.join(data, "crash-baseline.txt"))
    rd = os.path.join(data, "runs", "t1a")
    ok_, pulled, led = asyncio.run(
        S.pull_crash(bk, cfg, rd, tag="t1a",
                     now_path=os.path.join(rd, ".crash-now.txt"),
                     baseline=[]))
    ok(ok_ and pulled == names, "pull: both new receipts pulled")
    ok(led.pulls[-1]["classes"] == {"webcontent": 1, "dtscreencaptured": 1},
       "pull: the ledger books the receipt CLASSES (which process died)")


def test_driver_crash_delta_tuple(tmp):
    data = make_data(tmp)
    state = os.path.join(data, "state")
    cfg = types.SimpleNamespace(
        state=state, runs=os.path.join(data, "runs"), data=data, root=ROOT,
        crash_base=os.path.join(state, "crash-baseline.txt"),
        log=os.path.join(state, "campaign8-loop.log"),
        watch=os.path.join(state, "sweep-watch.log"),
        claim=os.path.join(state, "target.env"),
        ledger=os.path.join(state, "c8-pid-ledger.tsv"),
        target="air", udid="U1", boot_expect="B1", keep_rolling=False)
    bk = FakeStoreBk([
        "com.apple.WebKit.WebContent-2026-12-19-201641.ips",
        "com.apple.WebKit.GPU-2026-12-19-101010.ips",
        "JetsamEvent-2026-12-19-222243.ips"])
    drv = D.Driver(cfg, types.SimpleNamespace(
        emit=lambda *a, **k: None), bk,
                   types.SimpleNamespace(_LOCK=None))
    drv.run_dir = os.path.join(data, "runs", "t1a")
    os.makedirs(drv.run_dir, exist_ok=True)
    crash_now = os.path.join(drv.run_dir, ".crash-now.txt")
    real_day = S.device_day
    S.device_day = lambda now=None: "2026-12-19"
    try:
        new, cref, classes = asyncio.run(
            drv._crash_delta(crash_now, "", "t1a"))
    finally:
        S.device_day = real_day
    ok(new is True and isinstance(cref, str),
       "driver: _crash_delta still returns (is_new, cref, ...)")
    ok(classes == {"webcontent": 1, "gpu": 1, "jetsam": 1},
       "driver: _crash_delta classes the pulled receipts by process")
    ok(drv._last_crash_summary == {"webcontent": 1, "gpu": 1, "jetsam": 1},
       "driver: crashes_today summary refreshed from the store listing")
    ok(os.path.exists(os.path.join(drv.run_dir, "crash-receipt.json")),
       "driver: the ledger persisted with the classes inside")


def test_torn_tail_waits_whole(tmp):
    data = make_data(tmp)
    pt = P.PageTracker(data, "t1")
    ev = os.path.join(data, "w18-events.jsonl")
    bcn = os.path.join(data, "beacons.log")
    # two lines the writer has not finished: no newline yet
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write('{"ts":"2026-12-19T20:00:00.000Z","kind":"req","path":"/w18-gcq')
    with open(bcn, "a", encoding="utf-8") as fh:
        fh.write("2026-12-19T20:01:00Z 192.0.2.186 /beacon/t1/do")
    ps = pt.sample(E("2026-12-19T20:02:00Z"))
    ok(ps["state"] == "unknown" and ps["evidence"] == 0,
       "tail: a line still being written is not parsed torn")
    # the writer finishes both lines
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write('uiet4-gck-quiet2-pq.html","q":{"u":"t1"},"tag":"t1"}\n')
    with open(bcn, "a", encoding="utf-8") as fh:
        fh.write("ne?x=1 204 -\n")
    ps = pt.sample(E("2026-12-19T20:03:00Z"))
    ok(ps["page_gets"] == 1 and ps["last_beacon"] == "done"
       and ps["state"] == "alive",
       "tail: the finished line is read whole on the next sample")


def test_replaced_file_restarts(tmp):
    data = make_data(tmp)
    ev = os.path.join(data, "w18-events.jsonl")
    new = ev + ".new"
    old_line = json.dumps({"kind": "noise", "pad": "xxxxx"})
    first_new = json.dumps({"kind": "noise"})
    get_row = json.dumps({"ts": "2026-12-19T20:00:00.000Z", "kind": "req",
                          "path": "/w18-gcquiet4-gck-quiet2-pq.html",
                          "q": {"u": "t1"}, "tag": "t1"})
    ok(len(old_line) + 1 > len(first_new) + 1
       and len(old_line) + 1 < len(first_new) + 1 + len(get_row),
       "tail: the test lays the old offset INSIDE the replaced get line")
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write(old_line + "\n")
    with open(new, "a", encoding="utf-8") as fh:
        fh.write(first_new + "\n" + get_row + "\n")
    pt = P.PageTracker(data, "t1")
    pt.sample(E("2026-12-19T20:01:00Z"))
    os.rename(new, ev)        # log rotation: rename a NEW inode over the old
    ps = pt.sample(E("2026-12-19T20:02:00Z"))
    ok(ps["page_gets"] == 1,
       "tail: a log replaced by a new inode restarts at 0 even when it "
       "did not shrink")


def test_bad_row_types_never_raise(tmp):
    data = make_data(tmp)
    ev = os.path.join(data, "w18-events.jsonl")
    rows = [
        {"ts": "2026-12-19T20:00:00.000Z", "kind": "req", "path": 123,
         "q": [1, 2], "tag": "t1"},
        {"ts": "2026-12-19T20:00:01.000Z", "kind": "req",
         "path": "/w18-gcquiet4-gck-quiet2-pq.html", "q": "not-a-dict",
         "tag": "t1"},
        {"ts": "2026-12-19T20:00:02.000Z", "kind": "req",
         "path": "/w18-gcquiet4-gck-quiet2-pq.html", "q": None, "tag": 7},
        {"ts": "2026-12-19T20:00:03.000Z", "kind": "req", "path": None,
         "tag": "t1"},
        {"ts": 99, "kind": "req", "path": ["/w18-gcquiet4-gck-quiet2-pq.html"],
         "q": {}, "tag": "t1"},
    ]
    with open(ev, "a", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
        fh.write("not json\n[1, 2, 3]\n")
    ps = P.PageTracker(data, "t1").sample(E("2026-12-19T20:05:00Z"))
    ok(ps["page_gets"] == 1 and ps["reloads"] == 0,
       "events: a non-string path or non-dict q never raises; only the "
       "one well-formed GET for this tag is counted")


def test_driver_survives_tracker_error(tmp):
    """A tracker exception is diagnostics noise, never the end of a hold."""
    data = make_data(tmp)
    state = os.path.join(data, "state")
    os.makedirs(state, exist_ok=True)
    cfg = types.SimpleNamespace(
        state=state, runs=os.path.join(data, "runs"), data=data, root=ROOT,
        crash_base=os.path.join(state, "crash-baseline.txt"),
        log=os.path.join(state, "campaign8-loop.log"),
        watch=os.path.join(state, "sweep-watch.log"),
        claim=os.path.join(state, "target.env"),
        ledger=os.path.join(state, "c8-pid-ledger.tsv"),
        target="air", udid="U1", boot_expect="B1", keep_rolling=False,
        w18_automation=False)

    class Bk(FakeStoreBk):
        async def bk_wc_dump(self):
            return '[{"pid": 1}, {"pid": 2}]'

    drv = D.Driver(cfg, types.SimpleNamespace(
        emit=lambda *a, **k: None), Bk([]),
        types.SimpleNamespace(_LOCK=None))
    drv.run_dir = os.path.join(data, "runs", "t1a")
    os.makedirs(drv.run_dir, exist_ok=True)
    crash_now = os.path.join(drv.run_dir, ".crash-now.txt")
    real_sample = P.PageTracker.sample
    logged = []

    def boom(self, now=None):
        raise ValueError("tracker blew up")

    def fake_logline(text, kind=None, level=0):
        logged.append(text)

    async def main():
        task = asyncio.ensure_future(asyncio.sleep(0.12))
        drv.roll_task = task
        await drv._hold_watch(crash_now, "", "t1a")

    P.PageTracker.sample = boom
    drv.logline = fake_logline
    old_s = D.HOLD_SAMPLE_S
    D.HOLD_SAMPLE_S = 0.05
    try:
        asyncio.run(main())
    finally:
        P.PageTracker.sample = real_sample
        D.HOLD_SAMPLE_S = old_s
    holds = [x for x in logged if x.startswith("HOLD tag=")]
    ok(len(holds) >= 2, "driver: the hold loop kept sampling after the error")
    ok(all("page=unknown" in x for x in holds),
       "driver: every HOLD line carries the fallback verdict")
    ok(sum("HOLD-PAGESTATE-ERROR" in x for x in logged) == 1,
       "driver: the tracker error is logged once, not every sample")
    ok(logged and "HOLD-END" in logged[-1],
       "driver: the hold still ends with its normal HOLD-END receipt")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_unknown_no_evidence(os.path.join(tmp, "unknown"))
        test_alive_single_run(os.path.join(tmp, "alive"))
        test_reload_counting(os.path.join(tmp, "reload"))
        test_open_hop_and_frame_noise(os.path.join(tmp, "hop"))
        test_stale_detection(os.path.join(tmp, "stale"))
        test_reload_after_nofake(os.path.join(tmp, "nofake"))
        test_reload_after_trigger(os.path.join(tmp, "trigger"))
        test_incremental_and_rotation(os.path.join(tmp, "rot"))
        test_malformed_never_raises(os.path.join(tmp, "mal"))
        test_describe()
        test_epoch_page_tracker(tmp)
        test_classify_receipt()
        test_crash_summary_today()
        test_policy_default_unchanged()
        test_policy_page_optin()
        test_policy_crash_class_optin()
        test_pull_crash_records_classes(os.path.join(tmp, "pull"))
        test_driver_crash_delta_tuple(os.path.join(tmp, "drv"))
        test_torn_tail_waits_whole(os.path.join(tmp, "torn"))
        test_replaced_file_restarts(os.path.join(tmp, "replaced"))
        test_bad_row_types_never_raise(os.path.join(tmp, "types"))
        test_driver_survives_tracker_error(os.path.join(tmp, "guard"))
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
