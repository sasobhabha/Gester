# I bless the rains down in Africa.
"""pwn/foreground.py -- one process, one command, live output.

    ./pwn                                  # Air recovery (same as `./pwn recover`;
                                           # starts its own in-process listener)
    ./pwn --foreground                     # legacy sweep: data/, :8443, the Air
    ./pwn --foreground --check             # offline pre-flight, then exit
    ./pwn --foreground --rolls 0 --port 9443 --data /tmp/datafg   # smoke

Port: without `--port`/`W18_PORT` the listener starts at 8443 and slides to
whichever port is free (8443..8475) instead of dying on EADDRINUSE; a named
port is always obeyed and a busy one is a loud, immediate failure.

The process model is in `RESEARCH.md` §3.1.1: **asyncio owns the main thread**
(the driver, and `arroll.main()` awaited in-process) and **`server.py`'s
`ThreadingHTTPServer` runs in one daemon thread**.  The two never call each
other; they meet only at `pwn_stream.py`.

`server.py` is imported as a library, never re-implemented.  Its module-level
globals (`DATA`, `PORT`, `CERT`, `KEY`, `LOG`, ...) are computed AT IMPORT from
`os.environ`, so every `W18_*` value is canonicalised into the environment
BEFORE the import below; mutating them afterwards is not a supported seam.

    NOTE for the follow-up (plan step 1): `configure()` / `build_server()` /
    `serve_in_thread()` belong in `server.py`.  They are not there yet and this
    pass is not allowed to touch that file, so `serve_in_thread()` below is the
    body of `server.main()` with the `serve_forever()` moved onto a daemon
    thread.  When `server.serve_in_thread()` lands, delete this copy and call
    it -- the banner, cert and rebuild order is already identical.
"""
import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

import pwn_stream as _stream
import boringfail as _bf
import pwn_pmd

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)        # `import server` / `import arroll`
DEFAULT_UDID = "00008150-001C64E234D2401C"
DEFAULT_PAGE = "w18-gcquiet4-gck-quiet2-pq.html"
BOOT_EXPECT_AIR = "A8915001-89F2-4231-9C3F-B6940E72938D"
DEFAULT_PORT = 8443
PORT_SCAN_LIMIT = 32          # 8443..8475 is enough for a handful of rigs
TEARDOWN_S = 30.0             # bound on a cancelled roll's release (see amain)
DEFAULT_PREFIX = "c8"         # legacy foreground sweep default prefix


def _port_free(port):
    """True when 0.0.0.0:<port> can be bound right now (a bind beats a probe)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", int(port)))
        return True
    except OSError:
        return False
    finally:
        s.close()



# ---------------------------------------------------------------- devices
def attached_devices(pmd):
    """[(udid, name, model, version, build)] from usbmux, or None.

    ONE read-only `usbmux list` (target_gate.inventory): no lockdown, no
    WebInspector, no page.  None means the inventory could not be read at all
    (no pymobiledevice3, daemon asleep): then the pinned default still stands
    and the gate reports the truth later -- offline `--check` must not start
    failing because usbmuxd was busy.
    """
    try:
        from pwn_driver import load_module
        g = load_module("w18_target_gate",
                        os.path.join(ROOT, "native-call", "target_gate.py"))
        return g.inventory(pmd)
    except (Exception, SystemExit):
        return None


def describe_device(row):
    """`UDID  model  OS (build)` -- what --udid is asking the operator for."""
    udid, name, model, version, build = row
    return "%-25s  %-10s  %s%s%s" % (
        udid, model, version,
        (" (" + build + ")") if build and build != "?" else "",
        ("  [" + name + "]") if name and name not in ("", "?") else "")


def device_choice_error(devs):
    """The refusal printed when several devices are attached and none is named.

    Picking one would be a guess at which phone the campaign is about -- and
    the wrong guess is a sweep on the wrong build, not an error: the gate then
    judges the wrong body.  So: list them, name both ways to choose, stop.
    """
    lines = ["pwn: %d devices attached -- pass --udid (or W18_UDID) to choose "
             "one:" % len(devs), ""]
    for row in devs:
        lines.append("    " + describe_device(row))
    lines += ["",
              "pwn: nothing started, no device touched.  Rerun with one of:",
              "       ./pwn --udid <UDID> ...",
              "       W18_UDID=<UDID> ./pwn ..."]
    return "\n".join(lines) + "\n"


def next_free_port(start, limit=PORT_SCAN_LIMIT):
    """First bindable port in [start, start+limit], or None."""
    end = min(65535, int(start) + int(limit))
    for p in range(max(1, int(start)), end + 1):
        if _port_free(p):
            return p
    return None


# --------------------------------------------------------------- arguments
def build_parser():
    p = argparse.ArgumentParser(
        prog="pwn", description="w18 foreground pwn: one process, one command",
        epilog="subcommands (run './pwn <cmd> --help'): "
               "go, preflight, reroll, reboot, serve, eval, defuse, hold, "
               "status, recover, holdcheck, deploy-check.  Bare './pwn' "
               "(no args/flags) is Air recovery ('recover'); the legacy "
               "foreground sweep needs explicit flags (--foreground, --rolls, "
               "--port, --check, ...); './pwn serve' is --rolls 0 + the "
               "manual guide URL/QR.")
    p.add_argument("--foreground", action="store_true",
                   help="stay attached to this terminal (the default; the "
                        "counterpart of --background)")
    p.add_argument("--background", action="store_true",
                   help="detach (setsid, no SIGHUP), write state/pwn.pid, "
                        "append the stream to the log file and return")
    p.add_argument("--udid",
                   help="device to drive (W18_UDID); required when more than "
                        "one device is attached (else the attached one is "
                        "used, or the devices are listed and the run stops)")
    p.add_argument("--pmd", default=None,
                   help="pymobiledevice3 executable to use (W18_PMD); must be "
                        "an executable file, otherwise resolution falls back "
                        "to PATH then `python -m pymobiledevice3`")
    p.add_argument("--page", help="page under test (W18_PAGE)")
    p.add_argument("--port", type=int,
                   help="listener port (W18_PORT); when neither is given and "
                        "%d is busy, the next free port is used" % DEFAULT_PORT)
    p.add_argument("--attach-server", "--base-url", dest="attach_server",
                   default=None, metavar="URL",
                   help="attach to an existing external server origin "
                        "(e.g. https://air.local:8443; W18_BASE_URL); no "
                        "local listener is bound and no child is spawned")
    p.add_argument("--http", action="store_true",
                   help="serve the page over PLAIN HTTP (no TLS) instead of "
                        "HTTPS (W18_HTTP=1).  On iOS 27 a non-loopback http "
                        "origin swaps the renderer to WebContent.Enhanced"
                        "Security -- that is the point of this mode, and the "
                        "HTTPS path stays the default; requires "
                        "--no-boringfail")
    bf = p.add_mutually_exclusive_group()
    bf.add_argument("--boringfail", dest="boringfail", action="store_true",
                    default=None,
                    help="serve CVE-2026-114015 malformed leaf + genuine "
                         "public wildcard chain (the default; "
                         "W18_BORINGFAIL=1)")
    bf.add_argument("--no-boringfail", dest="boringfail", action="store_false",
                    help="disable boringfail and use the existing CA/multi-"
                         "SAN certificate path (W18_BORINGFAIL=0)")
    p.add_argument("--boringfail-suffix", default=None, metavar="SUFFIX",
                   help="wildcard DNS suffix for boringfail "
                        "(W18_BORINGFAIL_SUFFIX; default %s)"
                        % _bf.DEFAULT_SUFFIX)
    p.add_argument("--boringfail-chain", default=None, metavar="PEM",
                   help="genuine public chain PEM override for boringfail "
                        "(default: tracked embedded public chain; offline; "
                        "W18_BORINGFAIL_CHAIN)")
    p.add_argument("--boringfail-cache-dir", default=None, metavar="DIR",
                   help="boringfail cache directory "
                        "(W18_BORINGFAIL_CACHE_DIR; default "
                        "<data>/tls/boringfail)")
    p.add_argument("--data", help="data tree (W18_DATA)")
    p.add_argument("--automation", dest="automation", action="store_true",
                   default=None,
                   help="open the chain page through a Safari WebDriver/"
                        "WebInspector session (W18_AUTOMATION=on; the default)")
    p.add_argument("--no-automation", dest="automation", action="store_false",
                   help="never create a WebDriver/WebInspector session: open the "
                        "URL with pymobiledevice3 CoreDevice HID address-bar "
                        "entry (needs the DDI) or the pasteboard, watch only "
                        "beacons, and hold without the JS liveness probe "
                        "(W18_AUTOMATION=off)")
    p.add_argument("--rolls", type=int, default=None,
                   help="rolls to run (0 = serve only, for a smoke test)")
    p.add_argument("--prefix", help="tag prefix, c8 -> c8a..c8l "
                   "(W18_TAG_PREFIX); default: the first free c<N>")
    # NB: an explicit prefix is obeyed; a spent one hard-fails (driver guard)
    p.add_argument("--force", action="store_true",
                   help="support gate is advisory for this run (W18_FORCE=1)")
    p.add_argument("--verbose", type=int, default=None,
                   help="0 quiet, 1 default, 2 +requests, 3 raw (W18_VERBOSE)")
    p.add_argument("--check", action="store_true",
                   help="offline pre-flight (support table, server import, "
                        "URL, beacons dir, port), then exit")
    p.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                   help="append the stream to PATH (default %s)"
                        % "<data>/logs/pwn-<target>.log")
    p.add_argument("--no-log", action="store_true",
                   help="terminal only: do not append the stream to a file")
    p.add_argument("--tee", nargs="?", const="", default=None, metavar="PATH",
                   help="alias of --log (the RESEARCH.md §3.1.1 spelling), kept "
                        "so existing invocations keep working")
    p.add_argument("--visualize", "--visualized", "--viz", dest="visualize",
                   action="store_true",
                   help="run the roll/server and follow its beacons live in the "
                        "TUI (visualizer.py --follow); q stops the run.  Needs "
                        "an interactive terminal; without one the pwn runs "
                        "normally and prints the attach command")
    p.add_argument("--viz-tag", default=None, metavar="TAG",
                   help="with --visualize: pin one roll tag instead of "
                        "auto-following the newest one")
    p.add_argument("--viz-poll", type=float, default=0.35, metavar="SECS",
                   help="with --visualize: beacon log poll interval (default "
                        "0.35)")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("--utc", action="store_true",
                   help="gutter clock in UTC (files are always UTC)")
    p.add_argument("--serve-for", type=float, default=0.0,
                   help="with --rolls 0: exit by itself after N seconds "
                        "(0 = wait for SIGINT)")
    p.add_argument("--serve-ca", nargs="?", type=int, const=8080, default=None,
                   metavar="PORT",
                   help="also serve the w18 Air Test CA profile over plain HTTP "
                        "on PORT (default 8080), so the device can be "
                        "bootstrapped in the same command as the roll "
                        "(serve-ca-profile.py; W18_SERVE_CA)")
    return p


def truthy(v):
    return str(v or "").strip().lower() in ("1", "yes", "true", "on")


def _log_slug(name):
    """`air` -> `air`: the target decides the log's basename, safely."""
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(name or "").strip()).strip("-")
    return s or "air"


class LogFile(object):
    """The stream log: one file, appended, one lock, flushed per write.

    Two producers share it -- the sink's writer (`--log`, per line, colour
    stripped) and `StderrTee` (raw stderr chunks: `log_message` request lines,
    cert warnings, tracebacks) -- so the file holds what the terminal held,
    which is what the hand-redirected `./pwn > pwn-air.log 2>&1` used to give.
    Nothing here is a record: `data/beacons*.log`, `w18-events.jsonl` and
    `data/runs/<tag>/` are, and they are written BEFORE the stream line.
    """

    def __init__(self, path):
        self.path = path
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.fh = open(path, "a", encoding="utf-8")
        self._lock = threading.Lock()
        self._broken = False

    def write(self, text):
        """Never raises: a full disk is not allowed to kill a sweep."""
        if not text or self._broken:
            return
        with self._lock:
            try:
                self.fh.write(text)
                self.fh.flush()
            except Exception:
                self._broken = True        # one failure, then stay quiet

    def close(self):
        with self._lock:
            try:
                self.fh.close()
            except Exception:
                pass


class StderrTee(object):
    """`sys.stderr` that reaches the terminal AND the stream log.

    `server.Handler.log_message()` and every warning/traceback in the tree use
    stderr; the terminal already shows them, and the log must not be a file
    with holes exactly where the diagnostics are.
    """

    def __init__(self, real, log):
        self.real = real
        self.log = log

    def write(self, s):
        try:
            self.real.write(s)
        except Exception:
            pass
        try:
            self.log.write(s)
        except Exception:
            pass
        return len(s)

    def flush(self):
        for f in (self.real, self.log):
            try:
                f.flush()
            except Exception:
                pass

    def isatty(self):
        try:
            return bool(self.real.isatty())
        except Exception:
            return False

    def fileno(self):
        return self.real.fileno()

    def __getattr__(self, name):
        return getattr(self.real, name)


def _scrub_background_argv(argv):
    """The child's argv: no --background, no log flags (it writes via fds)."""
    out, i = [], 0
    while i < len(argv):
        t = argv[i]
        if t in ("--background", "--no-log", "--no-tee"):
            i += 1
            continue
        if t.startswith("--log=") or t.startswith("--tee="):
            i += 1
            continue
        if t in ("--log", "--tee"):
            i += 1
            # nargs="?": an optional value, never another flag
            if i < len(argv) and not argv[i].startswith("-"):
                i += 1
            continue
        out.append(t)
        i += 1
    return out


def _background(cfg, argv):
    """Detach: re-exec this pwn in a new session, stream -> the log file.

    `./pwn &` already works in a shell; this is for the other half of the
    contract -- the process must survive the terminal (SIGHUP, a closed tab),
    it must leave a pid to signal, and the stream must land in the same
    `data/logs/pwn-<target>.log` a foreground run uses.  The child runs the
    normal foreground path with stdout+stderr on that file and `--no-log`, so
    the bytes are written once (by fd), not twice (by fd and by the sink).
    """
    log_path = cfg.log_path or cfg.default_log
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        fh = open(log_path, "ab", buffering=0)
    except OSError as exc:
        sys.stderr.write("pwn: cannot open log %s: %s\n" % (log_path, exc))
        return 1
    try:
        fh.write(("# pwn %s pid=detached argv=%s\n"
                  % (_stream.stamp(), " ".join(argv))).encode("utf-8"))
    except OSError:
        pass
    cmd = ([sys.executable, "-u", "-B",
            os.path.join(ROOT, "pwn_foreground.py")]
           + _scrub_background_argv(argv) + ["--no-log"])
    try:
        proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=fh, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)
    except OSError as exc:
        fh.close()
        sys.stderr.write("pwn: cannot detach: %r\n" % (exc,))
        return 1
    fh.close()                  # the child holds its own copy of the fd
    try:
        os.makedirs(cfg.state, exist_ok=True)
        with open(os.path.join(cfg.state, "pwn.pid"), "w",
                  encoding="utf-8") as pf:
            pf.write("%d\n" % proc.pid)
    except OSError:
        pass
    sys.stdout.write("pwn: background pid=%d log=%s data=%s\n"
                     % (proc.pid, log_path, cfg.data))
    sys.stdout.flush()
    return 0


# --------------------------------------------------------------- visualize
VIZ_FLAGS = ("--visualize", "--visualized", "--viz")


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def _running_pwn_pid(cfg):
    """A live pwn already using this data tree, or None.

    Refusing here is deliberate: a second pwn would share data/beacons.log,
    data/runs/<tag>/ and possibly the listener, which is exactly how a live
    nc37 roll must never be disturbed.  Watching an existing roll is the
    read-only `./visualizer.py --follow <data>/beacons.log`.
    """
    path = os.path.join(cfg.state, "pwn.pid")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            pid = int(fh.read().strip() or 0)
    except (OSError, ValueError):
        return None
    if pid > 0 and pid != os.getpid() and _pid_alive(pid):
        return pid
    return None


def _scrub_visualize_argv(argv):
    """The child's argv: no visualizer flags (it is a plain foreground pwn)."""
    out, i = [], 0
    while i < len(argv):
        t = argv[i]
        name = t.split("=", 1)[0]
        if name in VIZ_FLAGS:
            i += 1
            continue
        if name in ("--viz-tag", "--viz-poll"):
            if "=" in t:
                i += 1
            else:
                i += 1
                if i < len(argv) and not argv[i].startswith("-"):
                    i += 1
            continue
        out.append(t)
        i += 1
    return out


def _signal_child(proc, sig):
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except OSError:
        try:
            proc.send_signal(sig)
        except OSError:
            pass


def _stop_child(proc, grace=TEARDOWN_S + 5.0):
    """Stop the pwn child the way a ^C would: SIGINT, then escalate.

    The first SIGINT cancels the roll (whose own release is bounded by
    TEARDOWN_S); a second one is the pwn's hard-exit path.  SIGKILL is the
    last resort so quitting the visualizer can never leave a pwn behind.
    """
    if proc.poll() is not None:
        return
    try:
        _signal_child(proc, signal.SIGINT)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.1)
        if proc.poll() is not None:
            return
        _signal_child(proc, signal.SIGINT)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.1)
    except KeyboardInterrupt:
        # a second ^C while we are already stopping must not orphan the child
        pass
    if proc.poll() is None:
        _signal_child(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=5.0)
        except Exception:
            pass


def _wait_child(proc):
    """Block on the pwn child without stealing its signals."""
    while True:
        try:
            return proc.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            continue
        except KeyboardInterrupt:
            _stop_child(proc)
            return proc.poll() or 130


def visualize_run(cfg, argv, a):
    """`./pwn --visualize`: pwn in a child, its stream on disk, viewer here.

    The child is a normal foreground pwn in its own session (so Ctrl-C in the
    visualizer does not race its teardown); stdout+stderr go to the same
    `data/logs/pwn-<target>.log` a foreground run writes, and `--no-log` keeps
    the bytes written once.  The parent runs `visualizer.py --follow` on the
    beacons log and stops the child when the viewer quits or dies.
    """
    try:
        import visualizer as viz
    except Exception as exc:
        sys.stderr.write("pwn: cannot import visualizer (%r); running "
                         "normally\n" % (exc,))
        return None

    if a.background:
        sys.stderr.write(
            "pwn: --visualize is a foreground viewer and does not combine "
            "with --background\n"
            "  start the pwn detached, then attach from a terminal:\n"
            "      ./pwn --background ...\n"
            "      ./visualizer.py --follow <data>/beacons.log\n")
        return 2
    if a.viz_poll <= 0:
        sys.stderr.write("pwn: --viz-poll must be > 0\n")
        return 2

    running = _running_pwn_pid(cfg)
    beacons = (os.environ.get("W18_BEACONS")
               or os.path.join(cfg.data, "beacons.log"))
    if running:
        sys.stderr.write(
            "pwn: another pwn is already running on %s (pid %d): refusing to "
            "start a second one\n"
            "  watch it read-only with:  ./visualizer.py --follow %s\n"
            "  or run this one on its own tree:  --data <dir> --port <port>\n"
            % (cfg.data, running, beacons))
        return 2

    log_path = cfg.log_path or os.path.join(
        cfg.logs, "pwn-%s-viz.log" % _log_slug(cfg.target))
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        fh = open(log_path, "ab", buffering=0)
    except OSError as exc:
        sys.stderr.write("pwn: cannot open visualizer stream log %s: %s\n"
                         % (log_path, exc))
        return 1
    cmd = ([sys.executable, "-u", "-B",
            os.path.join(ROOT, "pwn_foreground.py")]
           + _scrub_background_argv(_scrub_visualize_argv(argv))
           + ["--no-log"])
    try:
        fh.write(("# pwn %s pid=visualize argv=%s\n"
                  % (_stream.stamp(), " ".join(argv))).encode("utf-8"))
        proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=fh, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)
    except OSError as exc:
        fh.close()
        sys.stderr.write("pwn: cannot start the pwn child: %r\n" % (exc,))
        return 1
    fh.close()

    sys.stderr.write(
        "pwn: visualizer: pwn pid=%d · stream %s\n"
        "pwn: following %s%s · q quits (and stops the pwn)\n"
        % (proc.pid, log_path, beacons,
           "" if not a.viz_tag else " (tag %s)" % a.viz_tag))
    sys.stderr.flush()

    old_term = old_hup = None
    try:
        old_term = signal.signal(
            signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))
        try:
            old_hup = signal.signal(
                signal.SIGHUP, lambda signum, frame: sys.exit(128 + signum))
        except (AttributeError, ValueError):
            pass
    except (ValueError, OSError):
        pass

    rc = 0
    try:
        viz.replay_live(
            beacons, tag=a.viz_tag, speed=1.0,
            use_color=(a.color != "never"),
            poll_interval=a.viz_poll)
    except Exception as exc:
        # curses could not start (TERM, terminal gone, ...): keep the roll
        # alive and leave the operator a readable way back in.
        sys.stderr.write("pwn: visualizer could not start: %s\n" % exc)
        sys.stderr.write("pwn: pwn pid=%d keeps running; stream %s\n"
                         "pwn: attach with:  ./visualizer.py --follow %s\n"
                         % (proc.pid, log_path, beacons))
        sys.stderr.flush()
        rc = _wait_child(proc)
    finally:
        for signum, old in ((signal.SIGTERM, old_term),
                            (getattr(signal, "SIGHUP", None), old_hup)):
            if signum is not None and old is not None:
                try:
                    signal.signal(signum, old)
                except (ValueError, OSError):
                    pass
        if proc.poll() is None:
            sys.stderr.write("pwn: stopping pwn pid=%d (device release can "
                             "take a few seconds)…\n" % proc.pid)
            sys.stderr.flush()
        _stop_child(proc)
        sys.stderr.write("pwn: visualizer closed; pwn pid=%d stopped (%s)\n"
                         % (proc.pid,
                            "rc=%s" % proc.poll()
                            if proc.poll() is not None else "still running"))
        sys.stderr.flush()
    return rc


class Config(object):
    """Everything the driver reads; env is canonicalised into os.environ."""

    def __init__(self, a):
        env = os.environ
        # ---- W18_* into the environment BEFORE `import server` ----------
        self.root = ROOT
        self.data = os.path.abspath(a.data or env.get("W18_DATA")
                                    or os.path.join(ROOT, "data"))
        # Port: an asked-for port is obeyed (busy = loud failure, never a
        # surprise listener); an unasked-for one slides to the next free port
        # so `./pwn` cannot die on EADDRINUSE.  Resolved BEFORE `import
        # server`, because server.PORT is read at import from W18_PORT.
        asked = a.port if a.port is not None else (env.get("W18_PORT") or "")
        self.port_explicit = str(asked).strip() != ""
        self.port = int(asked) if self.port_explicit else DEFAULT_PORT
        self.notes = []
        # Attach mode: an existing persistent server owns the listener.  No
        # local port scan/bind/child server; the origin comes from the URL.
        raw_attach = (getattr(a, "attach_server", None)
                      or env.get("W18_BASE_URL")
                      or env.get("W18_ATTACH_SERVER") or "").strip()
        self.attach_server = ""
        self.base_url = ""
        if raw_attach:
            try:
                pu = urllib.parse.urlsplit(raw_attach)
                if pu.scheme not in ("http", "https") or not pu.hostname:
                    raise ValueError("scheme/host required")
                self.attach_server = raw_attach.rstrip("/")
                self.base_url = self.attach_server
                self.port_explicit = True
                self.port = int(pu.port or (443 if pu.scheme == "https"
                                            else 80))
                if pu.scheme == "http":
                    self.http = True
            except ValueError as exc:
                self.attach_server = ""
                self.error = ("pwn: bad --attach-server/W18_BASE_URL %r (%s)"
                              % (raw_attach, exc))
        if not self.port_explicit and not self.attach_server:
            free = next_free_port(self.port)
            if free is None:
                self.notes.append(
                    "WARN no free port in %d..%d: trying %d anyway"
                    % (self.port, self.port + PORT_SCAN_LIMIT, self.port))
            elif free != self.port:
                self.notes.append(
                    "WARN port %d is busy: using %d (pass --port to pin one)"
                    % (self.port, free))
                self.port = free
        # The device: an asked-for udid is obeyed; with none asked for, the
        # inventory decides -- ONE attached device is unambiguous and is used
        # even if it is not the pinned default, SEVERAL is a refusal that lists
        # them (device_choice_error), and an unreadable inventory keeps the
        # default so `--check` still works offline.
        asked_udid = (a.udid or env.get("W18_UDID") or "").strip()
        self.field_udid = asked_udid
        self.udid = asked_udid or DEFAULT_UDID
        self.udid_error = None
        self.page = a.page or env.get("W18_PAGE") or DEFAULT_PAGE
        # Tag prefix: asked-for is obeyed (the driver's reuse guard then
        # hard-fails, loudly, on a spent prefix); unasked-for DEFAULTS TO THE
        # FIRST FREE ONE, because a tag is a run id (`data/runs/<tag>/`, and
        # /status unions its beacons) and the default `c8` was spent long ago.
        asked_prefix = a.prefix or env.get("W18_TAG_PREFIX") or ""
        self.prefix_explicit = asked_prefix.strip() != ""
        self.prefix = asked_prefix.strip() or DEFAULT_PREFIX
        self.rolls = 12 if a.rolls is None else max(0, int(a.rolls))
        self.force = bool(a.force or truthy(env.get("W18_FORCE")))
        self.extra = _stream.strip_retry_param(env.get("W18_EXTRA") or "")
        if self.extra != (env.get("W18_EXTRA") or ""):
            env["W18_EXTRA"] = self.extra
        self.keep_rolling = truthy(env.get("W18_KEEP_ROLLING"))
        # Safari automation (WebDriver/WebInspector session) is ON by default;
        # --no-automation / W18_AUTOMATION=off is the HID-open, probe-less mode
        # (RESEARCH.md §3.2.3).  Tri-state on the flag: absent
        # means the environment decides.
        asked_auto = getattr(a, "automation", None)
        self.w18_automation = (truthy(env.get("W18_AUTOMATION", "1"))
                               if asked_auto is None else bool(asked_auto))
        self.target = (env.get("W18_TARGET") or "air").strip()
        self.w18_os = (env.get("W18_OS") or "").strip()
        self.boot_expect = env.get("W18_BOOT_EXPECT") or BOOT_EXPECT_AIR
        self.default_udid = DEFAULT_UDID
        self.py = env.get("PY") or sys.executable
        # One shared resolver for every pymobiledevice3 call: explicit
        # --pmd/W18_PMD (must be executable; never silently reset), then
        # PATH, then the same Python as `-m pymobiledevice3`.
        explicit_pmd = getattr(a, "pmd", None)
        self.pmd_error = None
        self.pmd_argv = None
        self.pmd_source = ""
        try:
            self.pmd_argv, self.pmd_source = pwn_pmd.resolve(
                explicit=explicit_pmd, env=env, python=self.py)
            self.pmd = (self.pmd_argv[0] if self.pmd_source != "module"
                        else "pymobiledevice3")
        except pwn_pmd.PmdError as exc:
            self.pmd_error = str(exc)
            self.pmd_source = "invalid"
            self.pmd = str(explicit_pmd or env.get("W18_PMD")
                           or "pymobiledevice3")
        if not self.field_udid:
            devs = attached_devices(self.pmd_argv or self.pmd)
            if devs is not None and len(devs) > 1:
                self.udid_error = device_choice_error(devs)
            elif devs is not None and len(devs) == 1:
                self.udid = devs[0][0]
                if self.udid != DEFAULT_UDID:
                    self.notes.append(
                        "WARN only one device attached: udid=%s (%s on %s) "
                        "-- pass --udid to pin it"
                        % (self.udid, devs[0][2], devs[0][3]))
            elif devs is not None:
                self.notes.append("WARN no device attached (usbmux list is "
                                  "empty): keeping udid=%s" % self.udid)
        self.verbose = int(a.verbose if a.verbose is not None
                           else (env.get("W18_VERBOSE") or 1))
        self.color = a.color
        self.utc = bool(a.utc)
        # The CA bootstrap sidecar (RESEARCH.md §3.4.2).  None = off.
        env_ca = (env.get("W18_SERVE_CA") or "").strip()
        self.serve_ca = (a.serve_ca if a.serve_ca is not None
                         else (int(env_ca) if env_ca.isdigit() else None))
        # Plain-HTTP mode: the renderer experiment (EnhancedSecurity).  The
        # flag or W18_HTTP turns TLS off for the listener AND for every URL
        # the pwn composes (page navigation in bk_base, driver markers in
        # arroll.PWN).  HTTPS stays the default; nothing else changes.
        self.http = (bool(getattr(a, "http", False))
                     or truthy(env.get("W18_HTTP"))
                     or self.attach_server.startswith("http://"))
        # CVE-2026-114015 ("boringfail") is the default TLS serving mode.
        # Tri-state flag: absent means the environment decides (default ON).
        asked_bf = getattr(a, "boringfail", None)
        if asked_bf is None:
            self.boringfail = _bf.parse_switch(env.get("W18_BORINGFAIL"),
                                               default=True)
        else:
            self.boringfail = bool(asked_bf)
        asked_suffix = (getattr(a, "boringfail_suffix", None)
                        or env.get("W18_BORINGFAIL_SUFFIX")
                        or _bf.DEFAULT_SUFFIX)
        self.boringfail_suffix = str(asked_suffix).strip()
        asked_chain = (getattr(a, "boringfail_chain", None)
                       or env.get("W18_BORINGFAIL_CHAIN") or "")
        self.boringfail_chain = (os.path.abspath(str(asked_chain).strip())
                                 if str(asked_chain).strip() else None)
        asked_cache = (getattr(a, "boringfail_cache_dir", None)
                       or env.get("W18_BORINGFAIL_CACHE_DIR") or "")
        self.boringfail_cache_dir = (
            os.path.abspath(str(asked_cache).strip())
            if str(asked_cache).strip()
            else os.path.join(self.data, "tls", "boringfail"))
        if not getattr(self, "error", None):
            self.error = None
        if self.http and self.boringfail and not self.attach_server:
            self.error = (
                "pwn: --http/W18_HTTP=1 cannot be combined with boringfail "
                "TLS (enabled by default); pass --no-boringfail or set "
                "W18_BORINGFAIL=0 to use plain HTTP")
        self.public_host = None
        self.tls_mode = "ca"

        env["W18_DATA"] = self.data
        env["W18_PORT"] = str(self.port)
        if self.attach_server:
            env["W18_BASE_URL"] = self.attach_server
        env["W18_UDID"] = self.udid
        env["W18_TARGET"] = self.target
        # Canonicalised for the whole process tree: the preflight probe and the
        # full roll are CHILD `./pwn` processes and must inherit the mode the
        # operator asked for here (a flag on the parent only would be lost).
        env["W18_AUTOMATION"] = "1" if self.w18_automation else "0"
        env["W18_BORINGFAIL"] = "1" if self.boringfail else "0"
        env["W18_BORINGFAIL_SUFFIX"] = self.boringfail_suffix
        env["W18_BORINGFAIL_CACHE_DIR"] = self.boringfail_cache_dir
        if self.boringfail_chain:
            env["W18_BORINGFAIL_CHAIN"] = self.boringfail_chain
        if getattr(a, "pmd", None):
            env["W18_PMD"] = str(a.pmd)
        if self.http:
            # One spelling for the whole process tree: the listener, the page
            # URL and arroll's loopback marker POST all read this.
            env["W18_HTTP"] = "1"
        beacons = env.get("W18_BEACONS") or os.path.join(self.data,
                                                         "beacons.log")
        # No historical log/run-dir scan on startup: tags are cheap run ids,
        # not a global uniqueness registry.
        env["W18_TAG_PREFIX"] = self.prefix
        env["W18_BEACONS"] = beacons
        # pymobiledevice3 subcommands without --udid (crash ls, processes,
        # developer dvt) follow the SELECTED device, as the legacy sweep did.
        env["PYMOBILEDEVICE3_UDID"] = self.udid
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        if self.force:
            env["W18_FORCE"] = "1"

        self.runs = os.path.join(self.data, "runs")
        self.state = os.path.join(self.data, "state")
        self.logs = os.path.join(self.data, "logs")
        # The stream log is ON by default: the terminal is a view, and a sweep
        # started from a terminal that gets closed must still have left the
        # sweep's own story on disk.  One file per transport/target, appended,
        # so `data/logs/pwn-air.log` keeps growing across sweeps and a
        # hand-redirected `./pwn > pwn-air.log 2>&1` becomes unnecessary.
        self.default_log = os.path.join(
            self.logs, "pwn-%s.log" % _log_slug(self.target))
        self.log_path = self._resolve_log(a)
        self.log = os.path.join(self.state, "campaign8-loop.log")
        self.ledger = os.path.join(self.state, "c8-pid-ledger.tsv")
        self.claim = os.path.join(self.state, "target.env")
        self.boot_file = os.path.join(self.state, "boot-before.txt")
        self.crash_base = os.path.join(self.state, "crash-baseline.txt")
        self.watch = os.path.join(self.state, "sweep-watch.log")
        self.server_out = os.path.join(self.logs, "server.out")
        self.ip = ""
        self.levers = ""
        self.server = None

    def _resolve_log(self, a):
        """--no-log > --log/--tee > W18_LOG > the default pwn-<target>.log.

        `--log` with no value means the default path; `--no-log` (or
        `W18_LOG=off`) means terminal only.  An explicit path is taken as
        given (absolutised), never moved.
        """
        if a.no_log:
            return None
        asked = a.log if a.log is not None else a.tee
        if asked is not None:
            return os.path.abspath(asked) if asked.strip() else self.default_log
        env = (os.environ.get("W18_LOG") or "").strip()
        if env.lower() in ("off", "no", "0", "none"):
            return None
        if env:
            return os.path.abspath(env)
        return self.default_log


# ------------------------------------------------------------------ server
class ServerHandle(object):
    def __init__(self, srv, thread, banner):
        self.srv = srv
        self.thread = thread
        self.banner = banner
        self.port = srv.server_address[1]

    def stop(self, timeout=10.0):
        try:
            self.srv.shutdown()
        except Exception:
            pass
        try:
            self.srv.server_close()
        except Exception:
            pass
        if self.thread is not None:
            self.thread.join(timeout=timeout)


BUSY_ERRNOS = (48, 98, 10048)   # macOS / Linux / Windows EADDRINUSE


def _bind(cfg, sink, server, handler):
    """Bind 0.0.0.0:<cfg.port>; slide upward only when the port was not named.

    `Config` already picked a free port before `import server`, so this only
    covers the race between that check and the real bind: EADDRINUSE moves to
    the next free port (cfg.port, W18_PORT and server.PORT follow) instead of
    a traceback.  An asked-for port still fails loudly -- a pinned listener is
    never silently moved.
    """
    port = cfg.port
    for _attempt in range(1 if cfg.port_explicit else PORT_SCAN_LIMIT):
        try:
            srv = server.ThreadingHTTPServer(("0.0.0.0", port), handler)
            break
        except OSError as exc:
            if (getattr(exc, "errno", None) not in BUSY_ERRNOS
                    or cfg.port_explicit or _attempt == PORT_SCAN_LIMIT - 1):
                raise
            free = next_free_port(port + 1, PORT_SCAN_LIMIT - _attempt - 1)
            if free is None:
                raise
            sink.emit("WARN", "port %d is busy: using %d (pass --port to pin "
                      "one)" % (port, free), 0)
            port = free
    if port != cfg.port:
        cfg.port = port
        os.environ["W18_PORT"] = str(port)
    # server.PORT is the import-time default for `req`/`beacon` records;
    # it must name the listener that is actually up, including when Config
    # already slid past the import-time default.
    try:
        server.PORT = port
    except Exception:
        pass
    return srv


def serve_in_thread(cfg, sink, server):
    """Bind + serve `server.Handler` on a daemon thread (see module NOTE)."""
    server.ensure_data_tree()
    scheme = "http" if getattr(cfg, "http", False) else "https"
    ctx = None
    plan = None
    cfg.public_host = None
    cfg.tls_mode = "http" if scheme == "http" else "ca"
    if scheme == "https":
        ip = getattr(cfg, "ip", "") or server.local_ipv4s()[0]
        ctx, plan = server.build_tls_context(
            ip, server.DATA,
            enable_boringfail=bool(getattr(cfg, "boringfail", True)),
            no_ticket=True)
        for warning in plan.warnings:
            sink.emit("WARN", warning, 0)
        if plan.mode == "boringfail":
            cfg.public_host = plan.public_host
            cfg.tls_mode = "boringfail"
        else:
            cfg.public_host = None
            cfg.tls_mode = "ca"
    else:
        server.PUBLIC_HOST = None
        server.TLS_MODE = "http"
    # One Handler subclass, additive only: `_record()` already writes the
    # `req` event into w18-events.jsonl; this puts the same request on the
    # terminal (level 2) and coalesces index.html's 2 s /live/* poll into one
    # line per 30 s instead of 900 lines per sweep.  Nothing about the
    # response, the beacon contract or `_record`'s own writes changes.
    base = server.Handler

    class PwnHandler(base):
        def _record(self, code, size, event=None):
            base._record(self, code, size, event)
            try:
                path = (self.path or "/").split("?")[0]
                if path.startswith(server.BEACON):
                    return
                if path.startswith(server.LIVE_PREFIX):
                    sink.poll(path)
                    return
                sink.emit("REQ", "%-15s %-4s %s %d %d"
                          % (self.client_address[0], self.command, path,
                             code, size), 2)
            except Exception:
                pass

    srv = _bind(cfg, sink, server, PwnHandler)
    srv.daemon_threads = True
    if ctx is not None:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    banner = "w18 test server: %s://%s:%d root=%s data=%s" % (
        scheme, cfg.public_host or server.local_ipv4s()[0], cfg.port,
        server.ROOT, server.DATA)
    bf_line = ""
    if plan is not None and plan.mode == "boringfail" and plan.info:
        bf_line = ("boringfail TLS active: host=%s leaf_sha256=%s "
                   "chain_sha256=%s source=%s"
                   % (plan.public_host, plan.info.leaf_sha256,
                      plan.info.chain_sha256, plan.info.source))
    elif plan is not None and scheme == "https":
        bf_line = ("TLS mode=ca (%s)"
                   % ("boringfail disabled" if not cfg.boringfail
                      else "boringfail unavailable; fallback"))
    # `server.out` is the LAUNCH JOURNAL, not a second copy of the terminal.
    # The banner line must stay (run-pwn.sh greps `w18 test server:` and
    # `data/server.log` is its symlink); the `pwn start` record after it names
    # the pid, the stream log and the sweep shape, so a logs/ directory still
    # answers "when did that sweep run, and where is its log?".  Everything
    # else that used to land here (every request line) is in the stream log
    # now, so this file no longer grows by 100k lines per sweep.
    try:
        os.makedirs(cfg.logs, exist_ok=True)
        with open(cfg.server_out, "a", encoding="utf-8") as fh:
            fh.write(banner + "\n")
            if bf_line:
                fh.write(bf_line + "\n")
            fh.write("pwn start %s pid=%d log=%s prefix=%s rolls=%d "
                     "verbose=%d\n" % (_stream.stamp(), os.getpid(),
                                       cfg.log_path or "(terminal only)",
                                       cfg.prefix, cfg.rolls, cfg.verbose))
    except OSError:
        pass
    if bf_line:
        sink.emit("SERVER", bf_line, 0)
    # No `sys.stderr.write(banner)`: the sink emits it as a SERVER line, and
    # stderr is teed into the stream log too, so writing it here as well put
    # the banner on the terminal twice and in the log twice.
    t = threading.Thread(target=srv.serve_forever, name="w18-" + scheme,
                         daemon=True)
    t.start()
    sink.emit("SERVER", banner, 0)
    return ServerHandle(srv, t, banner)


def serve_ca_in_thread(cfg, sink):
    """The CA-profile sidecar on :8080 (serve-ca-profile.py), or None.

    This is the bootstrap that makes the HTTPS listener usable at all: a phone
    that has not trusted `w18 Air Test CA` cannot open :8443 without an
    interstitial it cannot click through under automation, and the CA profile
    must be fetched over PLAIN HTTP.  One command, so the device can be
    bootstrapped while the roll's support gate already refuses/warns.

    Never fatal: a missing ca.mobileconfig is a WARN, not a dead roll.
    """
    if not cfg.serve_ca:
        return None
    if getattr(cfg, "tls_mode", "") == "boringfail":
        sink.emit("CA", "NOTE: boringfail TLS is active; no CA profile install "
                  "is needed for the device", 0)
    import threading as _th
    from pwn_driver import load_module
    try:
        ca = load_module("w18_serve_ca_profile",
                         os.path.join(ROOT, "serve-ca-profile.py"))
        srv, profile = ca.make_server(cfg.serve_ca,
                                      os.environ.get("W18_CA_PROFILE"))
    except SystemExit as exc:                 # no profile on disk
        sink.emit("WARN", "CA-BOOTSTRAP off: %s" % (exc,), 0)
        return None
    except Exception as exc:                  # port busy, unreadable profile
        sink.emit("WARN", "CA-BOOTSTRAP off: %r" % (exc,), 0)
        return None
    url = ca.profile_url(cfg.serve_ca)
    t = _th.Thread(target=srv.serve_forever, name="w18-ca-profile",
                   daemon=True)
    t.start()
    sink.emit("CA", "CA-BOOTSTRAP %s serving %s" % (url, profile), 0)
    sink.emit("CA", " 1) on the phone, Safari -> %s -> Allow" % url, 0)
    sink.emit("CA", " 2) within 8 min: Settings -> Profile Downloaded -> "
              "Install (passcode)", 0)
    sink.emit("CA", " 3) MANDATORY: Settings -> General -> About -> "
              "Certificate Trust Settings -> full trust for 'w18 Air Test CA'", 0)
    return ServerHandle(srv, t, url)


# ------------------------------------------------------------------- check
def _cfg_pmd_argv(cfg):
    """Resolved pmd argv for a Config (or test stub), or raise PmdError."""
    argv = getattr(cfg, "pmd_argv", None)
    if argv:
        return list(argv)
    if getattr(cfg, "pmd_error", None):
        raise pwn_pmd.PmdError(cfg.pmd_error)
    return [getattr(cfg, "pmd", "pymobiledevice3")]


def check(cfg, sink):
    """Offline pre-flight: host tools, support table, URL, data dir, port. rc 0/2."""
    bad = 0
    okc = 0

    def ok(msg):
        nonlocal okc
        okc += 1
        sink.emit("SERVER", "ok   " + msg, 0)

    def err(msg):
        nonlocal bad
        bad += 1
        sink.emit("ERR", msg, 0)

    # 1. server imports and its constants landed where we pointed them
    try:
        import server as s  # noqa: F401  (env canonicalised above)
    except Exception as exc:
        err("server import failed: %r" % (exc,))
        return 2
    cfg.server = s
    for name, want in (("DATA", cfg.data), ("PORT", cfg.port), ("ROOT", ROOT)):
        got = getattr(s, name, None)
        if got == want:
            ok("server.%s=%s" % (name, got))
        else:
            err("server.%s=%r, expected %r (env not canonicalised?)"
                % (name, got, want))

    # 2. the page levers: the same constant the Manual-run button uses
    levers = getattr(s, "LEVERS", "") or ""
    cfg.levers = levers
    if "cv=1" in levers:
        ok("levers=%s" % levers)
    else:
        err("server.LEVERS unreadable or missing cv=1 (%r)" % levers)

    # 3. the page under test exists, so the URL cannot 404
    page = cfg.page or DEFAULT_PAGE
    fp = os.path.join(ROOT, page)
    if os.path.isfile(fp) and os.path.getsize(fp) > 0:
        ok("page %s (%d bytes)" % (page, os.path.getsize(fp)))
    else:
        err("page not found/empty: %s" % fp)

    # 3b. host tool prerequisites (actionable hints on failure)
    openssl = shutil.which("openssl")
    if not openssl:
        cand = "/usr/bin/openssl"
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            openssl = cand
    if openssl:
        ok("openssl %s" % openssl)
    else:
        err("openssl not found -- install openssl (brew install openssl / "
            "apt install openssl); required for local TLS minting and "
            "boringfail validation")

    pmd_argv = None
    if getattr(cfg, "pmd_error", None):
        err(cfg.pmd_error)
    else:
        try:
            pmd_argv = _cfg_pmd_argv(cfg)
        except Exception as exc:
            err("pymobiledevice3 resolution failed: %s" % (exc,))
    if pmd_argv:
        cli_ok, cli_ver, cli_detail = pwn_pmd.check_cli(pmd_argv)
        if not cli_ok:
            err("pymobiledevice3 CLI %s failed: %s; %s"
                % (" ".join(pmd_argv), cli_detail, pwn_pmd.INSTALL_HINT))
        elif cli_ver != pwn_pmd.PMD_VERSION:
            err("pymobiledevice3 CLI version %s != pinned %s (%s); %s"
                % (cli_ver, pwn_pmd.PMD_VERSION, " ".join(pmd_argv),
                   pwn_pmd.INSTALL_HINT))
        else:
            ok("pymobiledevice3 CLI %s (%s)" % (cli_ver, " ".join(pmd_argv)))
    mod_ok, mod_ver, mod_detail = pwn_pmd.check_module(
        python=sys.executable, env=os.environ)
    if not mod_ok:
        err("pymobiledevice3 module not importable by %s: %s; %s"
            % (sys.executable, mod_detail, pwn_pmd.INSTALL_HINT))
    elif mod_ver != pwn_pmd.PMD_VERSION:
        err("pymobiledevice3 module version %s != pinned %s in %s; %s"
            % (mod_ver, pwn_pmd.PMD_VERSION, sys.executable,
               pwn_pmd.INSTALL_HINT))
    else:
        ok("pymobiledevice3 module %s in %s" % (mod_ver, sys.executable))

    # 4. the support table resolves (ONE read-only `usbmux list`: no
    #    WebInspector, no Safari, no beacon, nothing on the device touched)
    os_key = cfg.w18_os
    try:
        from pwn_driver import load_module
        g = load_module("w18_target_gate",
                        os.path.join(ROOT, "native-call", "target_gate.py"))
        if pmd_argv is None and not getattr(cfg, "pmd_error", None):
            pmd_argv = _cfg_pmd_argv(cfg)
        if pmd_argv is None:
            raise SystemExit(getattr(cfg, "pmd_error", "")
                             or "pymobiledevice3 unavailable")
        devs = g.inventory(pmd_argv)
        row = g.find(devs, cfg.udid)
        if row is None:
            err("udid %s is not in the usbmux inventory (%d attached)"
                % (cfg.udid, len(devs)))
        else:
            udid, name, model, version, build = row
            os_key = os_key or version
            support, detail = g.judge(model, version, build,
                                      require_supported=not cfg.force)
            if support == "supported":
                ok("support: %s" % g.verdict_line(name, version, build, support))
            elif cfg.force:
                sink.emit("WARN", "support: %s (FORCED -- offsets UNVERIFIED)"
                          % g.verdict_line(name, version, build, support, True), 0)
                ok("support forced")
            else:
                err("support: %s%s" % (g.verdict_line(name, version, build,
                                                      support),
                                       (": " + detail) if detail else ""))
    except (Exception, SystemExit) as exc:
        msg = str(exc) or repr(exc)
        if "pymobiledevice3" not in msg and "pip install" not in msg:
            msg = "%s (%s)" % (msg, pwn_pmd.INSTALL_HINT)
        err("support table did not resolve: %s" % msg)

    # 5. the URL composes: levers + os= + tag + W18_EXTRA, one source each
    try:
        ips = s.local_ipv4s() or []
    except Exception:
        ips = []
    ip = next((str(x) for x in ips
               if x and not str(x).startswith("127.")), "")
    cfg.ip = ip or (str(ips[0]) if ips else "")
    if getattr(cfg, "attach_server", ""):
        ok("attach origin %s (no local listener)" % cfg.attach_server)
        display_host = urllib.parse.urlsplit(cfg.attach_server).hostname or ""
        if not os_key:
            err("cannot read ProductVersion for udid=%s -- pass W18_OS=<ver>"
                % cfg.udid)
        else:
            ok("attach host %s, os=%s" % (display_host, os_key))
            ok("url %s/r/%sa?%s" % (cfg.attach_server, cfg.prefix, levers))
    elif not ip:
        if cfg.ip.startswith("127."):
            err("local IPv4 is loopback (%s) -- no non-loopback IPv4 the "
                "device could dial; connect the iPhone USB/hotspot link or "
                "pass --attach-server URL" % cfg.ip)
        else:
            err("no local IPv4 the device could dial -- connect the iPhone "
                "USB/hotspot link or pass --attach-server URL")
    elif not os_key:
        err("cannot read ProductVersion for udid=%s -- pass W18_OS=<ver>"
            % cfg.udid)
    else:
        ok("local ip %s, os=%s" % (ip, os_key))
        display_host = ip
        if getattr(cfg, "boringfail", False) and not cfg.http:
            try:
                host, why = s.boringfail_check_host(ip, cfg.data)
            except Exception as exc:
                host, why = None, str(exc)
            if host:
                display_host = host
                ok("boringfail host %s (cached/configured chain valid)" % host)
            else:
                try:
                    want_host = s.public_host_for(ip)
                except Exception:
                    want_host = "<unresolved>"
                sink.emit("WARN", "boringfail: expected host %s but no usable "
                          "cached/embedded/configured chain (%s); serve will "
                          "stay offline and fall back to CA"
                          % (want_host, why or "unavailable"), 0)
        ok("url %s://%s:%d/%s?u=%sa&os=%s&%s%s"
           % ("http" if cfg.http else "https", display_host, cfg.port, page,
              cfg.prefix, os_key, levers,
              ("&" + cfg.extra) if cfg.extra else ""))

    # 6. the beacons tree is writable (never touches beacons.log itself)
    try:
        os.makedirs(cfg.data, exist_ok=True)
        probe = os.path.join(cfg.data, ".pwn-check")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("ok")
        os.unlink(probe)
        ok("data dir writable: %s" % cfg.data)
    except OSError as exc:
        err("data dir not writable: %s (%s)" % (cfg.data, exc))

    # 7. the port: free, or already a w18 server (another live instance)
    if getattr(cfg, "attach_server", ""):
        ok("attach mode: local port %d not bound or probed" % cfg.port)
    else:
        busy = _port_busy(cfg.port)
        if not busy:
            ok("port %d free" % cfg.port)
        elif _w18_speaks(cfg.port, http=cfg.http):
            ok("port %d in use by a w18 server (another instance is live)"
               % cfg.port)
        else:
            err("port %d is in use by something that is not this pwn" % cfg.port)

    # 8. automation mode: off means the open path is HID (or pasteboard)
    if cfg.w18_automation:
        ok("automation on (WebDriver/WebInspector session; JS hold probe)")
    elif pmd_argv is not None:
        ok("automation off: HID open via pymobiledevice3 CoreDevice HID "
           "(needs Developer Mode + DDI and an unlocked screen)")
    else:
        err("automation off but pymobiledevice3 is unavailable -- no HID "
            "open path")

    sink.emit("SERVER" if not bad else "ERR",
              "check: %d ok, %d failed" % (okc, bad), 0)
    return 0 if not bad else 2


def _port_busy(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        return s.connect_ex(("127.0.0.1", int(port))) == 0
    finally:
        s.close()


def _w18_speaks(port, http=False):
    import http.client
    try:
        if http:
            c = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection("127.0.0.1", int(port), timeout=5,
                                            context=ctx)
        c.request("GET", "/params?json=1")
        body = c.getresponse().read()
        c.close()
        return "levers" in json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return False


# -------------------------------------------------------------------- main
def guide_url(cfg):
    """The manual-guided conductor URL for this listener (`RESEARCH.md` §3.3.1)."""
    if getattr(cfg, "attach_server", ""):
        return cfg.attach_server.rstrip("/") + "/g"
    scheme = "http" if cfg.http else "https"
    host = getattr(cfg, "public_host", None) or cfg.ip or "<mac-ip>"
    return "%s://%s:%d/g" % (scheme, host, cfg.port)


def emit_manual_guide(cfg, sink):
    """Print the guide URL and (when qrencode exists) a terminal QR."""
    url = guide_url(cfg)
    sink.emit("SERVER", "MANUAL guide: %s  (no device is driven; Ctrl-C stops)"
              % url, 0)
    qr = shutil.which("qrencode")
    if not qr:
        return
    try:
        p = subprocess.run([qr, "-t", "ANSIUTF8", url], capture_output=True,
                           text=True, timeout=5, check=False)
    except Exception:
        return
    if p.returncode == 0 and p.stdout.strip():
        # QR is terminal art: write it straight through (main-thread writes on
        # SinkProxy pass to the real stdout) so a gutter prefix cannot break it.
        try:
            sys.stdout.write(p.stdout.rstrip("\n") + "\n")
            sys.stdout.flush()
        except Exception:
            pass


async def amain(cfg, sink, a):
    import server as s
    cfg.server = s
    try:
        cfg.ip = s.local_ipv4s()[0]
    except Exception:
        cfg.ip = ""

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    handle = None
    ca_handle = None
    if getattr(cfg, "attach_server", ""):
        sink.emit("SERVER", "attach mode: using existing server %s (no "
                  "local listener bound)" % cfg.attach_server, 0)
    else:
        try:
            handle = serve_in_thread(cfg, sink, s)
        except OSError as exc:
            sink.emit("ERR", "cannot listen on :%d (%s)%s"
                      % (cfg.port, getattr(exc, "strerror", None) or exc,
                         " -- busy: pass --port" if cfg.port_explicit else ""),
                      0)
            return 2
        ca_handle = serve_ca_in_thread(cfg, sink)
    # Install these AFTER the synchronous start-up above, never before: an
    # asyncio signal handler replaces the default one with a no-op that only
    # pokes the loop's wakeup fd, so a ^C arriving while this coroutine is
    # blocked in plain Python startup work is swallowed - no KeyboardInterrupt,
    # no stop.set, nothing until the loop
    # turns again.  That is what made `./pwn` look unkillable on 2026-12-15.
    # Before this point SIGINT stays the default, so ^C aborts the start-up.
    #
    # Because the handler lives for the whole process, it has to escalate
    # ITSELF: once installed there is no default SIGINT left to kill us, so a
    # ^C during the teardown (arroll's 15 s session release, awaited through
    # the bounded `wait_for(task, TEARDOWN_S)` below) would be a no-op and the
    # only exit left would be SIGQUIT/kill -9.  Two presses, two meanings:
    #
    #   1st ^C / SIGTERM -> stop.set(): cancel the roll, release, END rc=130
    #   2nd ^C / SIGTERM -> hard exit 130 here, release abandoned
    sigs = {"n": 0}

    def on_signal():
        sigs["n"] += 1
        if sigs["n"] == 1:
            stop.set()
            return
        # Already asked once and the teardown still has not finished: do not
        # wait for it.  Flush what is queued (the END line and the last beacon
        # rows are the evidence) and go; the device session is the next roll's
        # fresh-kill problem.
        try:
            sink.emit("WARN", "second interrupt: hard exit 130, release "
                      "abandoned (the next roll's fresh kill reclaims the tab)", 0)
            sink.close()
        except Exception:
            pass
        os._exit(130)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, on_signal)
        except (NotImplementedError, RuntimeError):
            pass       # non-main thread / platform without add_signal_handler
    rc = 0
    teardown_abandoned = False
    try:
        if cfg.rolls == 0:
            emit_manual_guide(cfg, sink)
            sink.emit("SERVER", "rolls=0: serving only (no device action); "
                      "Ctrl-C to stop", 0)
            if a.serve_for and a.serve_for > 0:
                try:
                    await asyncio.wait_for(stop.wait(), a.serve_for)
                except asyncio.TimeoutError:
                    sink.emit("SERVER", "serve-for elapsed: exiting by itself", 0)
            else:
                await stop.wait()
            return 0

        import pwn_backend_air as backend_air
        import pwn_driver as drv
        bk = backend_air.AirBackend(cfg, sink)
        d = drv.Driver(cfg, sink, bk, s)
        task = asyncio.ensure_future(d.run())
        waiter = asyncio.ensure_future(stop.wait())
        done, _pending = await asyncio.wait(
            {task, waiter}, return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            try:
                rc = task.result()
            except Exception as exc:          # a driver bug is not a hang
                sink.emit("ERR", "driver crashed: %r" % (exc,), 0)
                rc = 1
        else:
            sink.emit("WARN", "interrupted: cancelling the roll, releasing "
                      "the claim (^C again = hard exit)", 0)
            task.cancel()
            try:
                # The roll releases the device session inside its own finally
                # (arroll's 15 s stop_session budget).  Unbounded, a phone that
                # never answers holds the process on the way out.
                await asyncio.wait_for(task, TEARDOWN_S)
            except asyncio.CancelledError:
                pass
            except asyncio.TimeoutError:
                teardown_abandoned = True
                sink.emit("WARN", "teardown aborted after %.0fs: session "
                          "release abandoned" % TEARDOWN_S, 0)
                # The interrupted roll never reached its own END record, so
                # close the timeline here: a run that just stops mid-sweep is
                # the record shape that costs a session to explain later.
                try:
                    d.logline("CAMPAIGN8-END rc=130 %s interrupted "
                              "(teardown abandoned)" % d.now(), "END", 0)
                    d.mile("CAMPAIGN8-END rc=130 interrupted")
                except Exception:
                    pass
            rc = 130
        waiter.cancel()
        return rc
    finally:
        if handle is not None:
            handle.stop()
            sink.emit("SERVER", "server: %s listener on :%d closed"
                      % ("http" if cfg.http else "https", cfg.port), 0)
        if ca_handle is not None:
            ca_handle.stop()
            sink.emit("CA", "CA-BOOTSTRAP :%d closed" % cfg.serve_ca, 0)
        sink.flush_polls()
        if teardown_abandoned:
            # The cancelled roll is still pending in the loop (it did not
            # reach an await point the cancellation could land on), and
            # asyncio.run's own shutdown would await it with no bound - the
            # same hang, one layer down.  Everything worth logging has been
            # logged by now, so leave here.
            os._exit(130)


def _viz_tty():
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Bare `./pwn` is the single Air recovery command.  It starts its own
    # in-process HTTPS/boringfail listener and runs recovery against it in the
    # same process (no external server/screen/child), checks the locked GOOD
    # boot, and keeps a HOLD_OK live until interrupted.  The legacy foreground
    # sweep remains reachable only when its flags are given explicitly (e.g.
    # --foreground, --rolls, --port, --check).
    if not argv:
        import pwn_cli
        return pwn_cli.main(["recover"], fg=sys.modules[__name__])
    # The subcommands (preflight / reroll / go / eval / defuse / hold /
    # status / recover ...) share this entry point: `./pwn` stays the ONE
    # thing to run.
    if argv and not argv[0].startswith("-"):
        import pwn_cli
        if argv[0] in pwn_cli.SUBCOMMANDS:
            return pwn_cli.main(argv, fg=sys.modules[__name__])
    a = build_parser().parse_args(argv)
    if a.background and a.check:
        sys.stderr.write("pwn: --background does not combine with --check "
                         "(a detached check's rc would be lost)\n")
        return 2
    cfg = Config(a)
    if getattr(cfg, "error", None):
        sys.stderr.write(cfg.error + "\n")
        return 2
    if getattr(cfg, "pmd_error", None) and not a.check:
        sys.stderr.write("pwn: " + cfg.pmd_error + "\n")
        return 2
    if cfg.udid_error:
        # Before the log file, the port, the server, the gate: this run has no
        # device to drive, and saying so on the terminal is the whole output.
        sys.stderr.write(cfg.udid_error)
        return 2
    if a.visualize and a.background and not a.check:
        sys.stderr.write(
            "pwn: --visualize is a foreground viewer and does not combine "
            "with --background\n"
            "  start the pwn detached, then attach from a terminal:\n"
            "      ./pwn --background ...\n"
            "      ./visualizer.py --follow <data>/beacons.log\n")
        return 2
    if a.visualize and not a.check:
        if _viz_tty():
            rc = visualize_run(cfg, argv, a)
            if rc is not None:
                return rc
        else:
            sys.stderr.write(
                "pwn: --visualize needs an interactive terminal (curses): "
                "running the pwn normally.\n"
                "  From a terminal, attach to this run's beacons with:\n"
                "      ./visualizer.py --follow %s\n"
                % (os.environ.get("W18_BEACONS")
                   or os.path.join(cfg.data, "beacons.log")))
            sys.stderr.flush()
    if a.background:
        return _background(cfg, argv)
    # Default: the stream is appended to data/logs/pwn-<target>.log.  The
    # terminal is a view; a sweep whose terminal is closed must still have
    # written its own story to disk without the operator remembering a flag.
    logfile = None
    if cfg.log_path:
        try:
            logfile = LogFile(cfg.log_path)
        except OSError as exc:
            sys.stderr.write("pwn: cannot open log %s: %s (continuing on the "
                             "terminal only)\n" % (cfg.log_path, exc))
    sink = _stream.Sink(level=cfg.verbose, colour=cfg.color, utc=cfg.utc,
                        tee=logfile)
    stderr_real = sys.stderr
    if logfile is not None:
        sys.stderr = StderrTee(stderr_real, logfile)
        logfile.write("# pwn %s pid=%d argv=%s\n"
                      % (_stream.stamp(), os.getpid(), " ".join(argv)))
    for note in cfg.notes:
        level, _, text = note.partition(" ")
        sink.emit(level, text, 0)
    # The server thread writes its decoded beacon row to sys.stdout; route it
    # through the sink so it is one BCN line, level-filtered and never able to
    # block the 204 (RESEARCH.md §3.1.1).
    sys.stdout = _stream.SinkProxy(sink, sys.stdout)
    pidfile = None
    try:
        if a.check:
            return check(cfg, sink)
        try:
            os.makedirs(cfg.state, exist_ok=True)
            pidfile = os.path.join(cfg.state, "pwn.pid")
            with open(pidfile, "w", encoding="utf-8") as pf:
                pf.write("%d\n" % os.getpid())
        except OSError:
            pidfile = None
        return asyncio.run(amain(cfg, sink, a))
    except KeyboardInterrupt:
        return 130
    finally:
        # The last stream line names the file, then the sink is closed once.
        if logfile is not None:
            sink.emit("END", "stream log: %s" % logfile.path, 0)
        sink.close()
        if pidfile:
            try:
                os.unlink(pidfile)
            except OSError:
                pass
        sys.stderr = stderr_real
        if logfile is not None:
            logfile.close()


if __name__ == "__main__":
    sys.exit(main())
