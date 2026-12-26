#!/usr/bin/env python3
# I stopped an old man along the highway, hoping to find some old forgotten
# words or ancient melodies.
"""c8classify.py -- classify one fresh-Safari roll.

Classification rules are IDENTICAL to c7classify.py (campaign7), so the two
campaigns are directly comparable.  On top of that it reads the per-roll
process ledgers written by the roll driver and attaches:
  wc_pids      every com.apple.WebKit.WebContent PID observed while the roll
               ran (from wc-live.txt in the run dir, sorted unique)
  wc_n         how many distinct WebContent PIDs served the roll (>1 means a
               renderer was replaced mid-roll, e.g. a WebContent crash)
  wc_pre       WebContent PIDs present BEFORE the force-quit
  safari_pre   MobileSafari PID before the force-quit
  safari_new   MobileSafari PID after the relaunch
  fresh        true when no WebContent PID observed during the roll appeared
               in the pre-kill set (and 405 -- campaign7's constant -- is gone)
  nav_ms       "nav ok <x>s" from the run log (None if never printed)
  blanknav_to  count of "blank nav failed: TimeoutError()" lines
  sessfail_to  count of "session release failed: TimeoutError()" lines

cls values (same as c7): landed / gated / wedge:<pt> / noland / errfonts /
nofake / other

Inputs: ONE argument -- normally a run directory `data/runs/<tag>/`
written by the roll driver (files: run.log, wc-pre.txt, wc-live.txt, saf-pre.txt,
saf-new.txt, boot.txt).  A bare tag (`c8a`) still works and is read from the
OLD flat layout (`c8a-run.log`, `c8-wc-pre-c8a.txt`, ...) in the current
directory, so a stale data/ from before the runs/ layout stays readable.
The tag itself is taken from the directory name, because a tag is not a run.
"""
import json
import os
import re
import sys

POST_CHURN = (
    "/stage/pe", "/stage/ae", "/stage/btn", "/stage/trans", "/stage/fill",
    "/batch3", "/final", "/D", "/t0", "/t1", "/t2", "/t3", "/t4", "/t5",
    "/t6", "/a0", "/a1", "/a2", "/a3", "/a4", "/a5", "/scar", "/anchor",
    "/e2", "/e5", "/e7", "/ev", "/write", "/wdone", "/budget",
    "/bigfill", "/pl/", "/p2spray",
)

WEDGE_PTS = ("spawn3", "/stage/dbfree", "/stage/uc1", "/stage/uc2")

# campaign7 ran every one of its 12 rolls on this one renderer.
C7_WC_PID = "405"

# <tag>-<YYYYmmddTHHMMSSZ>, the run dir naming the driver writes.
STAMP_RE = re.compile(r"^(.*)-(\d{8}T\d{6}Z)$")


def locate(arg):
    """Map the single CLI argument to (rundir, tag).

    A directory is a run dir (new layout); anything else is a bare tag and is
    read from the legacy flat layout in the current directory.
    """
    path = os.path.abspath(arg)
    if os.path.isdir(path):
        base = os.path.basename(path.rstrip(os.sep)) or path
        m = STAMP_RE.match(base)
        return path, (m.group(1) if m else base)
    return os.path.abspath("."), os.path.basename(path)


def run_file(rundir, tag, name, legacy=None):
    """Run-dir file, falling back to the pre-runs/ flat name in rundir."""
    new = os.path.join(rundir, name)
    if os.path.exists(new) or legacy is None:
        return new
    old = os.path.join(rundir, legacy % tag if "%s" in legacy else legacy)
    return old if os.path.exists(old) else new


def hex_nz(v):
    try:
        return bool(v) and int(str(v), 16) != 0
    except Exception:
        return False


def pids_from(path):
    """Pull "pid": "NNN" values out of a pymobiledevice3 pgrep/JSON dump."""
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return []
    return re.findall(r'"pid"\s*:\s*"?(\d+)"?', raw)


def main(arg):
    rundir, tag = locate(arg)
    out = {"tag": tag, "run": rundir, "cv_on": None, "cv_el": None,
           "cv_n": None, "cv_ba": None, "cv_fr": None, "cv_ct": None,
           "err_fonts": False, "nofake": False}
    run_log = run_file(rundir, tag, "run.log", "%s-run.log")
    try:
        lines = open(run_log, encoding="utf-8",
                     errors="replace").read().splitlines()
    except OSError:
        out["cls"] = "other:no-log"
        print(json.dumps(out))
        return

    aroute = None
    for ln in reversed(lines):
        m = re.search(r"AROUT (\{.*\})", ln)
        if m:
            aroute = m.group(1)
            break

    last_beacon = None
    n_beacons = 0
    for ln in lines:
        toks = ln.split()
        if not (len(toks) >= 3 and toks[1] == "BEACON"):
            continue
        n_beacons += 1
        dec = toks[2]
        last_beacon = dec
        if dec.endswith("/cv"):
            m = re.search(r'"on"\s*:\s*(true|false)', ln)
            if m:
                out["cv_on"] = m.group(1)
            for k in ("el", "n", "ba", "fr"):
                m = re.search(r'"%s"\s*:\s*(\d+)' % k, ln)
                if m:
                    out["cv_" + k] = int(m.group(1))
            m = re.search(r'"ct"\s*:\s*"([^"]*)"', ln)
            if m:
                out["cv_ct"] = m.group(1)
        if dec.endswith("/nofake"):
            out["nofake"] = True
        if dec.endswith("/done") and "fonts" in ln:
            out["err_fonts"] = True

    d = {}
    if aroute:
        try:
            d = json.loads(aroute)
        except Exception:
            d = {}

    D = d.get("D")
    gates = bool(d.get("gates"))
    exitr = str(d.get("exit_reason", ""))
    leak = d.get("leak")
    uc1 = d.get("uc1")
    pe = d.get("pe")

    out["D"] = D
    out["exit"] = exitr
    out["last"] = last_beacon
    out["n_beacons"] = n_beacons
    out["leak_R"] = leak
    out["uc1_clientX"] = uc1
    out["pe_clientX"] = pe
    out["gates"] = gates

    death = ""
    if last_beacon:
        if last_beacon == tag:
            death = "(none)"
        elif last_beacon.startswith(tag):
            death = last_beacon[len(tag):]
        else:
            death = last_beacon
    out["death"] = death

    # ---- fresh-Safari roll additions -----------------------------------------
    out["nav_ms"] = None
    out["blanknav_to"] = 0
    out["sessfail_to"] = 0
    for ln in lines:
        m = re.search(r"nav ok ([\d.]+)s", ln)
        if m:
            out["nav_ms"] = float(m.group(1))
        if "blank nav failed" in ln and "TimeoutError" in ln:
            out["blanknav_to"] += 1
        if "session release failed" in ln and "TimeoutError" in ln:
            out["sessfail_to"] += 1

    pre = pids_from(run_file(rundir, tag, "wc-pre.txt", "c8-wc-pre-%s.txt"))
    live = pids_from(run_file(rundir, tag, "wc-live.txt", "c8-wc-live-%s.txt"))
    seen = sorted(set(live), key=int)
    out["wc_pre"] = pre
    out["wc_pids"] = seen
    out["wc_n"] = len(seen)
    fresh = bool(seen) and not (set(seen) & set(pre)) and C7_WC_PID not in seen
    out["fresh"] = fresh
    # single PID actually kept alive across the roll (the last one observed)
    out["wc_pid"] = seen[-1] if seen else None

    # `developer dvt process-id-for-bundle-id` prints a bare PID (or 0),
    # not JSON, so read the first integer instead of pids_from().
    try:
        raw = open(run_file(rundir, tag, "saf-pre.txt", "c8-saf-pre-%s.txt")).read()
        m = re.search(r"\d+", raw)
        out["safari_pre"] = m.group(0) if m else None
    except OSError:
        out["safari_pre"] = None
    try:
        out["safari_new"] = open(run_file(
            rundir, tag, "saf-new.txt", "c8-saf-new-%s.txt")).read().strip() or None
    except OSError:
        out["safari_new"] = None
    out["boot"] = _boot(run_file(rundir, tag, "boot.txt", "c8-boot-before.txt"))

    if gates:
        cls = "gated"
    elif hex_nz(D):
        cls = "landed"
    elif out["err_fonts"]:
        cls = "errfonts"
    elif out["nofake"]:
        cls = "nofake"
    else:
        lb = last_beacon or ""
        quiet = "quiet" in exitr
        post = any(m in lb for m in POST_CHURN)
        if quiet and not post:
            pt = None
            for w in WEDGE_PTS:
                if lb.endswith(w):
                    pt = w.split("/")[-1]
                    break
            if pt is None:
                pt = (lb.rsplit("/", 1)[-1]) if lb else "none"
            cls = "wedge:" + pt
        elif lb == "":
            cls = "other:no-beacon"
        else:
            cls = "noland"
    out["cls"] = cls
    print(json.dumps(out))


def _boot(path):
    try:
        return open(path).read().strip()
    except OSError:
        return None


if __name__ == "__main__":
    main(sys.argv[1])
