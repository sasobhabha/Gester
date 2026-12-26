#!/usr/bin/env python3
"""Read-only reliability counter over recorded local Air/roll artifacts.

No device, VM, pwn, chain, eval, or ssh access.  It only reads files that
already exist under the repo's ignored `tmp/` and `data/` trees and prints
measured counts with their source paths.  Missing optional inputs are skipped
with a note, so the script is safe to run in a clean checkout.
"""
import collections
import datetime
import json
import os
import re
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def p(*parts):
    return os.path.join(ROOT, *parts)


def dt(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


def air_runs():
    path = p("tmp", "air_runs.json")
    if not os.path.exists(path):
        print("SKIP tmp/air_runs.json (absent)")
        return
    runs = json.load(open(path, encoding="utf-8"))
    classified = [r for r in runs if r.get("class.json")]
    cls = collections.Counter(r["class.json"].get("cls") for r in classified)
    exits = collections.Counter(r["class.json"].get("exit") for r in classified)
    durs = []
    bycls = collections.defaultdict(list)
    for r in classified:
        c = r["class.json"]
        if c.get("_start") and c.get("_end"):
            d = (dt(c["_end"]) - dt(c["_start"])).total_seconds()
            durs.append(d)
            bycls[c.get("cls")].append(d)
    boots = collections.Counter(r["class.json"].get("boot") for r in classified)
    wcn = collections.Counter(r["class.json"].get("wc_n") for r in classified)
    landed = cls.get("landed", 0)
    n = len(classified)
    print("== tmp/air_runs.json (Air run-dir snapshot, pre-reboot era) ==")
    print("run dirs=%d with status.json=%d with class.json=%d" % (
        len(runs), sum(1 for r in runs if r.get("status.json")), n))
    print("class mix:", ", ".join("%s=%d" % kv for kv in cls.most_common()))
    print("landed=%d/%d (%.1f%%); nofake=%d; wedges=%d; noland=%d" % (
        landed, n, (100.0 * landed / n) if n else 0.0,
        cls.get("nofake", 0),
        sum(v for k, v in cls.items() if k and k.startswith("wedge:")),
        cls.get("noland", 0)))
    print("exits:", ", ".join("%s=%d" % (k or "<empty>", v)
                              for k, v in exits.most_common()))
    if durs:
        print("roll duration s: n=%d median=%.0f mean=%.0f min=%.0f max=%.0f" % (
            len(durs), statistics.median(durs), statistics.mean(durs),
            min(durs), max(durs)))
    for k in ("landed", "noland", "nofake"):
        if bycls.get(k):
            ds = bycls[k]
            print("  %s duration s: n=%d median=%.0f mean=%.0f" % (
                k, len(ds), statistics.median(ds), statistics.mean(ds)))
    print("distinct boot sessions:", dict(boots))
    print("wc_n (distinct WebContent pids/roll):", dict(sorted(
        (str(k), v) for k, v in wcn.items())))


def good1a():
    path = p("tmp", "good1a", "reboot-good.log")
    if not os.path.exists(path):
        print("SKIP tmp/good1a/reboot-good.log (absent)")
        return None
    txt = open(path, encoding="utf-8", errors="replace").read()
    rows = re.findall(r"== round (\d+) boot=(\S+) tag=(\S+)", txt)
    verdicts = re.findall(r"probeD: probeD\?\{\"D\":\"(0x[0-9a-f]+)\"", txt)
    bad = sum(1 for v in verdicts if int(v, 16) == 0)
    good = sum(1 for v in verdicts if int(v, 16) != 0)
    waits = [int(x) for x in re.findall(r"new boot \S+ after (\d+)s", txt)]
    print("== tmp/good1a/reboot-good.log ==")
    print("rounds=%d probes=%d bad=%d good=%d" % (len(rows), len(verdicts), bad, good))
    print("reboot wait s:", waits, "sum=%d" % sum(waits))
    if rows:
        print("first round boot=%s last boot=%s" % (rows[0][1], rows[-1][1]))
    return {"boots": len(rows), "good": good, "bad": bad}


def air_https_hold():
    path = p("research", "AIR-HTTPS-HOLD.md")
    if not os.path.exists(path):
        print("SKIP research/AIR-HTTPS-HOLD.md (absent)")
        return None
    rows = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"\|\s*(\d\d:\d\d:\d\d)\s*\|\s*(pf\S+)\s*\|\s*([0-9A-F]+)\s*\|\s*(\S+)\s*\|\s*([^|]+)\|", ln)
        if m:
            rows.append(m.groups())
    if not rows:
        print("SKIP AIR-HTTPS-HOLD probe table (no rows matched)")
        return None
    verdicts = collections.Counter(r[4].split()[0].strip() for r in rows)
    boots = collections.Counter(r[2] for r in rows)
    good_boots = {r[2] for r in rows if r[4].strip().startswith("GOOD")}
    print("== research/AIR-HTTPS-HOLD.md probe tally ==")
    print("probes=%d unique_boots=%d verdicts=%s good_boots=%d" % (
        len(rows), len(boots), dict(verdicts), len(good_boots)))
    return {"boots": len(boots), "good": len(good_boots)}


def local_runs():
    d = p("data", "runs")
    if not os.path.isdir(d):
        print("SKIP data/runs (absent)")
        return
    print("== data/runs/*/class.json (local current tree) ==")
    for name in sorted(os.listdir(d)):
        cp = os.path.join(d, name, "class.json")
        if not os.path.exists(cp):
            continue
        c = json.load(open(cp, encoding="utf-8"))
        rp = os.path.join(d, name, "run.log")
        dur = ""
        if os.path.exists(rp):
            lines = [ln for ln in open(rp, encoding="utf-8", errors="replace").read().splitlines()
                     if re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ", ln)]
            if lines:
                try:
                    dur = " duration_s=%.0f" % (
                        dt(lines[-1][:20]) - dt(lines[0][:20])).total_seconds()
                except Exception:
                    pass
        print("  %s cls=%s nofake=%s D=%s exit=%s%s" % (
            name, c.get("cls"), c.get("nofake"), c.get("D"),
            c.get("exit"), dur))


if __name__ == "__main__":
    air_runs()
    g = good1a()
    h = air_https_hold()
    if g and h:
        boots = g["boots"] + h["boots"]
        good = g["good"] + h["good"]
        print("== combined reboot-until-good sample (good1a + AIR-HTTPS-HOLD) ==")
        print("unique boots=%d good_boots=%d p_hat=%.3f" % (
            boots, good, (float(good) / boots) if boots else 0.0))
        if good:
            print("geometric expected draws=%.1f reboots=%.1f" % (
                float(boots) / good, float(boots - good) / good))
    local_runs()
