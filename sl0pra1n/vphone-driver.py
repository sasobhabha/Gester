#!/usr/bin/env python3
"""vphone-driver.py -- one roll on a vPhone VM.

Plays arroll.py's role for TARGET=vphone: point Safari at the campaign URL
with `apps.open_url`, follow the beacon stream, apply the SAME terminal rules,
and print the SAME AROUT record, so c8classify.py and the pid ledger read a
vphone roll exactly like an Air roll.

    gates (/pl/install ret, /pl/selftest ok, /pl/phasec ok) -> HOLD, exit 10
    quiet_s with no own beacon after the nav                 -> park, exit 0
    no nav within 300 s                                      -> exit 4
    cap_s hard ceiling                                       -> exit 5
    fast abort (carried claim: pe clientX == uc1 clientX)    -> exit 7

What is different is the transport, not the rules:
  * the page is opened with vphone-launchpad-cli `apps.open_url`, not a
    WebInspector tab; there is no tab handle to park, so "park" is an
    about:blank open (best effort) and the next roll's fresh-renderer is what
    guarantees one live document at a time;
  * the beacons are followed from W18_VPHONE_BEACON (a local file, or a
    remote log over `ssh HOST tail -f`), not this checkout's data/;
  * driver-side markers go to run.log only -- posting them would append to
    the shared remote beacon log.  W18_VPHONE_DRV_BEACONS=1 opts in.

The fresh-renderer step is the backend's, exactly as fresh_safari() is the
Air driver's: the vPhone backend calls `vphone_lib.py fresh` before this.

Offline replay: `--no-open` touches no VM and reads the beacon spec from its
start; it is how this wheel is tested without a boot (see RESEARCH.md §3.4.4).
"""
import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request

import vphone_lib as V


def load_cmds(spec):
    """A directory of cmdN.txt files (gc6's contract) or one file of lines."""
    if os.path.isdir(spec):
        names = sorted(n for n in os.listdir(spec) if n.endswith(".txt"))
        out = []
        for n in names:
            with open(os.path.join(spec, n), encoding="utf-8") as fh:
                out.append(fh.read().strip())
        return out
    with open(spec, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip()]


def marker(tag, what, payload="", origin=""):
    print("%s DRV %s %s" % (V.nowiso(), what, str(payload)[:200]), flush=True)
    if os.environ.get("W18_VPHONE_DRV_BEACONS") != "1" or not origin:
        return
    url = "%s/beacon/%s/drv/%s?%s" % (
        origin, urllib.parse.quote(tag), urllib.parse.quote(what),
        urllib.parse.quote(str(payload)[:400]))
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:                                         # noqa: BLE001
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vphone-driver.py")
    ap.add_argument("tag")
    ap.add_argument("url")
    ap.add_argument("rundir")
    ap.add_argument("--hold", type=float, default=5400)
    ap.add_argument("--quiet", type=float, default=180)
    ap.add_argument("--cap", type=float, default=560)
    ap.add_argument("--cmds", default=os.environ.get("W18_VPHONE_CMDS", ""),
                    help="directory of cmdN.txt or a file of JS one-liners "
                         "to seal on the hub before the open")
    ap.add_argument("--no-open", action="store_true",
                    help="offline replay: no VM call, read the beacon spec "
                         "from its start")
    ap.add_argument("--no-lock", action="store_true",
                    help="do not take the per-VM one-writer lock (only for "
                         "offline replay or a deliberate share)")
    ap.add_argument("--steal-lock", action="store_true",
                    help="take the per-VM lock even if a driver holds it -- "
                         "only when that driver is provably gone")
    args = ap.parse_args(argv)

    if not args.no_lock:
        try:
            V.lock_acquire(V.cfg_vm(), args.tag, steal=args.steal_lock)
        except V.VmLocked as exc:
            sys.stderr.write(
                "vphone-driver: %s -- %s\n"
                "vphone-driver: another roll owns this VM (its fresh-renderer "
                "would force-quit this one's Safari).  Wait for it, drive a "
                "different VM with W18_VPHONE_VM=<name>, or pass --steal-lock "
                "if that driver is gone.\n" % (exc.vm, exc.holder or "held"))
            return 9

    tag, url, rundir = args.tag, args.url, args.rundir
    os.makedirs(rundir, exist_ok=True)
    origin = ""
    try:
        parts = urllib.parse.urlsplit(url)
        origin = "%s://%s" % (parts.scheme, parts.netloc)
    except Exception:                                         # noqa: BLE001
        pass

    t0 = time.time()
    rec = {"tag": tag, "url": url, "start": V.nowiso(), "hold_s": args.hold,
           "quiet_s": args.quiet, "cap_s": args.cap, "backend": "vphone",
           "serve": V.cfg_serve(), "vm": V.cfg_vm(),
           "beacon": V.cfg_beacon()}
    fields = {
        "pooldone": None, "uc1": None, "pe": None, "D": None,
        "write": None, "wdone": False, "budget": False,
        "pl": {}, "last_beacon": None, "n_beacons": 0,
        "leak": None, "abort": None, "abort_at": None, "d_at": None,
        "ws_result": None,
    }

    tail = V.Tail(V.cfg_beacon())
    try:
        tail.start(pos="start" if args.no_open else "end")
    except Exception as exc:                                  # noqa: BLE001
        rec["fatal"] = "beacon tail: %r" % (exc,)
        print("AROUT %s" % json.dumps(rec), flush=True)
        return 2

    ws_off = V.size_of(V.cfg_wslog()) if args.cmds else 0
    if args.cmds:
        try:
            cmds = load_cmds(args.cmds)
        except Exception as exc:                              # noqa: BLE001
            rec["fatal"] = "cmds unreadable: %r" % (exc,)
            tail.stop()
            print("AROUT %s" % json.dumps(rec), flush=True)
            return 2
        ok, why = V.Hub().seal(tag, cmds)
        print("%s SEAL n=%d ok=%s %s" % (V.nowiso(), len(cmds), ok, why), flush=True)
        marker(tag, "seal", why, origin)
        if not ok:
            rec["fatal"] = "seal: " + why
            tail.stop()
            print("AROUT %s" % json.dumps(rec), flush=True)
            return 2

    vm = V.Vm()
    boot = ""
    if not args.no_open:
        boot = vm.boot_id() or ""
        rec["boot"] = boot or None
        vm.unlock()

    nav_t0 = time.time()
    if args.no_open:
        nav_ok = True
        rec["nav_s"] = 0.0
        print("%s nav skipped (--no-open: offline replay)" % V.nowiso(), flush=True)
    else:
        r = vm.open_url(url)
        nav_ok = r is not None
        rec["nav_s"] = round(time.time() - nav_t0, 2)
        if nav_ok:
            print("%s nav ok %.2fs %s" % (V.nowiso(), rec["nav_s"], url), flush=True)
            marker(tag, "nav", url, origin)
        else:
            rec["nav_err"] = "apps.open_url returned no result"
            print("%s nav error %.2fs apps.open_url failed"
                  % (V.nowiso(), time.time() - nav_t0), flush=True)
            marker(tag, "naverr", "apps.open_url", origin)
    if nav_ok:
        marker(tag, "tab", "vphone-safari", origin)
    t_nav = time.time()
    last_own = t_nav

    gates_ok = False
    last_tick = 0.0

    while True:
        now = time.time()
        if now - t0 > float(args.cap):
            rec["exit_reason"] = "cap"
            break
        chunk = tail.read()
        for raw in chunk.splitlines():
            pb = V.parse_beacon(raw)
            if not pb:
                continue
            ts, dec, q = pb
            if not V.own(dec, tag):
                continue
            slim = json.dumps(q)[:240] if not isinstance(q, str) else q[:240]
            print("%s BEACON %s %s" % (ts or V.nowiso(), dec, slim), flush=True)
            fields["n_beacons"] += 1
            fields["last_beacon"] = ts or V.nowiso()
            last_own = time.time()
            if dec.endswith("/pooldone") and isinstance(q, dict):
                fields["pooldone"] = {"total": q.get("total"), "ms": q.get("ms")}
            elif dec.endswith("/leak"):
                fields["leak"] = V.qget(q, "R")
                # The no-class leak-tail abort is NOT applied here: the rule
                # is vPhone-measured but REFUTED on the Air snapshot, and
                # arroll.py ships it off (NOCLASS_ABORT=False).  A vphone roll
                # is classified like an Air roll until the tails are
                # validated per device (fast-abort.md).
            elif dec.endswith("/stage/uc1"):
                fields["uc1"] = V.dump_clientx(q)
            elif dec.endswith("/stage/pe"):
                fields["pe"] = V.dump_clientx(q)
                if V.carried_claim(fields["uc1"], fields["pe"]) and not fields["abort"]:
                    print("%s ABORT carried (clientX=%s): the pe stage did not "
                          "claim R fresh" % (V.nowiso(), fields["pe"]), flush=True)
                    marker(tag, "abortcarried", "clientX=%s" % fields["pe"], origin)
                    fields["abort"] = {"reason": "carried", "clientX": fields["pe"]}
                    fields["abort_at"] = time.time()
            elif dec.endswith("/D"):
                fields["D"] = V.qget(q, "pageY")
                fields["d_at"] = time.time()
            elif dec.endswith("/write"):
                fields["write"] = q
            elif dec.endswith("/wdone"):
                fields["wdone"] = True
            elif dec.endswith("/budget"):
                fields["budget"] = True
            elif dec.endswith("/ws/result"):
                fields["ws_result"] = q
            elif "/pl/" in dec:
                name = dec.rsplit("/", 1)[-1]
                fields["pl"][name] = q
                if name == "install" and V.truthy(V.qget(q, "ret")):
                    fields["g_install"] = True
                if name == "selftest" and V.truthy(V.qget(q, "ok")):
                    fields["g_selftest"] = True
                if name == "phasec" and V.truthy(V.qget(q, "ok")):
                    fields["g_phasec"] = True
            gates_ok = (bool(fields.get("g_install"))
                        and bool(fields.get("g_selftest"))
                        and bool(fields.get("g_phasec")))
        if gates_ok:
            rec["exit_reason"] = "gates"
            break
        ab = fields.get("abort")
        if ab:
            d_ok = (fields.get("d_at") is not None
                    and time.time() - fields["d_at"] >= 5)
            if d_ok or time.time() - fields["abort_at"] > 20:
                rec["exit_reason"] = "abort-%s" % ab["reason"]
                break
        if nav_ok and time.time() - last_own >= float(args.quiet):
            rec["exit_reason"] = "quiet%d" % int(args.quiet)
            break
        if not nav_ok and time.time() - t_nav > 300:
            rec["exit_reason"] = "nonav"
            break
        el = time.time() - t0
        if (abs(el - 30 * round(el / 30)) < 2.0 and time.time() - last_own > 5
                and time.time() - last_tick > 25):
            last_tick = time.time()
            print("%s TICK t=+%d quiet=%d last=%s" % (
                V.nowiso(), round(el), round(time.time() - last_own),
                fields["last_beacon"] or "none"), flush=True)
        time.sleep(1.5)

    rec.update(fields)
    rec["gates"] = gates_ok
    rec["last_beacon_age_s"] = (round(time.time() - last_own, 1)
                                if fields["last_beacon"] else None)
    rec["held_s"] = round(time.time() - t0, 1)

    if gates_ok:
        print("%s GATES -> HOLDING vphone-safari (no nav) until +%.0fs"
              % (V.nowiso(), args.hold), flush=True)
        marker(tag, "hold", "gates", origin)
        # the hold is a hold, not more observation: release the ssh tail so a
        # multi-hour hold does not keep a remote follower alive for nothing.
        tail.stop()
        while time.time() - t0 < float(args.hold):
            time.sleep(5)
            if abs((time.time() - t0) - 60 * round((time.time() - t0) / 60)) < 5:
                print("%s HOLD t=+%d document alive"
                      % (V.nowiso(), round(time.time() - t0)), flush=True)
        rec["held_s"] = round(time.time() - t0, 1)
        marker(tag, "holdend", "held=%.0f" % (time.time() - t0), origin)
    elif not args.no_open:
        r = vm.open_url("about:blank")
        if r is not None:
            rec["blank_nav"] = "ok"
            print("%s blank nav ok (Safari app)" % V.nowiso(), flush=True)
            marker(tag, "blanknav", "ok", origin)
        else:
            rec["blank_nav"] = "failed: apps.open_url about:blank"
            print("%s blank nav failed: apps.open_url about:blank"
                  % V.nowiso(), flush=True)
            marker(tag, "blanknav", "failed", origin)

    if args.cmds:
        inner = fields.get("ws_result")
        if not isinstance(inner, dict):
            txt = V.read_since(V.cfg_wslog(), ws_off)
            for ln in txt.splitlines():
                if V.results_line_tag(ln, tag):
                    _outer, _inner = V.parse_results_line(ln)
                    inner = _inner or inner
        rows = V.rows_from_inner(inner)
        if rows:
            rec["rows"] = rows
        if isinstance(inner, dict):
            rec["win_ms"] = inner.get("win_ms")
            rec["results_n"] = inner.get("n")

    status = {"tag": tag, "source": "vphone", "vm": V.cfg_vm(),
              "serve": V.cfg_serve(), "url": url, "at": V.nowiso(),
              "beacons": fields["n_beacons"], "last": fields["last_beacon"],
              "D": fields["D"], "gates": gates_ok,
              "exit": rec.get("exit_reason"), "boot": boot or None}
    try:
        with open(os.path.join(rundir, "status.json"), "w", encoding="utf-8") as fh:
            json.dump(status, fh, indent=1)
    except OSError:
        pass

    tail.stop()
    print("AROUT %s" % json.dumps(rec), flush=True)

    reason = rec.get("exit_reason")
    if reason == "gates":
        return 10
    if reason == "abort-carried":
        return 7
    if reason == "abort-no-class":
        return 8
    if reason in ("quiet180",) or str(reason or "").startswith("quiet"):
        return 0
    if reason == "nonav":
        return 4
    if reason == "cap":
        return 5
    return 2 if (rec.get("fatal") or rec.get("nav_err")) else 0


if __name__ == "__main__":
    sys.exit(main())
