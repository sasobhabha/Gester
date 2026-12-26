# Await every subprocess and never block the stream;
# the Air keeps its quiet window while the beacons dream.
"""pwn_backend_air.py -- the air transport of the campaign, as one module.

`backend.sh` was a shell SEAM, not logic: `bk_*` dispatched on W18_TARGET and
the air bodies were `pymobiledevice3` + `arroll.py`.  This file is that air
half, function for function, same names, same outputs, same lines written to
the same files -- except that every blocking call is an awaited
`asyncio.create_subprocess_exec`, so nothing here can stall the beacon print
path or the roll's own quiet timer (RESEARCH.md §3.1.1).

Nothing in the pwn modules may use `time.sleep`, `subprocess.run`, `os.popen` or
`requests`; that is the lint rule the plan asks for and the reason for the
`_exec()` below.

What changed vs the shell, deliberately and only:

  * `bk_run_roll` no longer `exec`s arroll.py.  It awaits `arroll.main()` with
    `sys.stdout` routed through `pwn.stream.RollTee`, which writes run.log's
    exact bytes and puts the same lines on the terminal.
  * `bk_status` is built in-process from `server.Handler._run` through a
    document grabber -- the SAME builder that served
    `curl -sk .../status?json=1&tag=X`, so the bytes in status.json are
    unchanged and the hardcoded lab IP disappears from the status path.
  * every FQ/RELAUNCH line goes to `data/state/campaign8-loop.log` exactly as
    before AND to the tty.
"""
import asyncio
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.parse

import pwn_stream as _stream

PID_QUOTED = re.compile(r'"pid"\s*:\s*"(\d+)"')
PID_OPT = re.compile(r'"pid"\s*:\s*"?(\d+)')


# ---- no-automation open path (W18_AUTOMATION=off) -------------------------
# The chain page needs to be OPENED, not automated (RESEARCH.md).
# Without a WebDriver session the URL goes in through CoreDevice HID via
# pymobiledevice3 (`developer core-device hid` for touch, `universal-hid-service`
# for keyboard input), which needs Developer Mode + the mounted DDI.  Every
# geometry/key fact below is an ENV knob because the iOS 27 Air values are not
# measured yet (RESEARCH.md §3.2.3).
def env_float(name, default):
    try:
        return float(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return float(default)


def env_int(name, default):
    try:
        return int(float(os.environ.get(name) or default))
    except (TypeError, ValueError):
        return int(default)


def _parse_opts(args):
    """Parse a flat `--name value` list into (positionals, options)."""
    pos, opts = [], {}
    i = 0
    while i < len(args):
        a = str(args[i])
        if a.startswith("--"):
            if i + 1 < len(args) and not str(args[i + 1]).startswith("--"):
                opts[a] = str(args[i + 1])
                i += 2
            else:
                opts[a] = True
                i += 1
        else:
            pos.append(a)
            i += 1
    return pos, opts


_KEY_ALIASES = {
    "40": "enter", "return": "enter", "Return": "enter", "enter": "enter",
    "42": "backspace", "backspace": "backspace", "Backspace": "backspace",
    "41": "escape", "escape": "escape", "esc": "escape",
    "43": "tab", "tab": "tab",
    "79": "right", "right": "right",
    "80": "left", "left": "left",
    "81": "down", "down": "down",
    "82": "up", "up": "up",
}


def hid_argv(pmd, udid, *args):
    """Translate the pwn HID action into pymobiledevice3 CLI argv.

    The action vocabulary stays the same as the old helper so callers and logs
    keep their shape:
      tap --x X --y Y [--hold-ms N]
      text TEXT
      key NAME [--shift]
      multitouch --points 1:X:Y --hold-ms N
      swipe --from-x X --from-y Y --to-x X --to-y Y [--steps N]
    Touch uses `developer core-device hid` (Indigo, no media stream); keyboard
    uses `developer core-device universal-hid-service` (the host virtual
    keyboard, which auto-opens the media stream dtuhidd requires).
    """
    base = list(pmd) + ["developer", "core-device"]
    tail = ["--udid", str(udid)]
    if not args:
        raise ValueError("missing HID action")
    cmd = str(args[0])
    rest = [str(a) for a in args[1:]]
    if cmd == "tap":
        _pos, opts = _parse_opts(rest)
        x = opts.get("--x")
        y = opts.get("--y")
        if x is None or y is None:
            raise ValueError("tap requires --x and --y")
        argv = base + ["hid", "tap", x, y]
        hold = opts.get("--hold-ms")
        if hold is not None:
            argv += ["--hold", "%.3f" % (float(hold) / 1000.0)]
        elif opts.get("--hold") is not None:
            argv += ["--hold", str(opts["--hold"])]
        return argv + tail
    if cmd == "text":
        if not rest:
            raise ValueError("text requires a value")
        return base + ["universal-hid-service", "type", rest[0]] + tail
    if cmd == "key":
        _pos, opts = _parse_opts(rest)
        name = _pos[0] if _pos else ""
        if opts.get("--shift") and name in ("51", ";"):
            # HID usage 51 is semicolon; shifted it is ':'.  universal-hid-service
            # type handles the Shift modifier in its own report.
            return base + ["universal-hid-service", "type", ":"] + tail
        if name in ("51", ";"):
            return base + ["universal-hid-service", "type", ";"] + tail
        mapped = _KEY_ALIASES.get(name)
        if mapped is None:
            raise ValueError("unsupported HID key: %r" % (name,))
        return base + ["universal-hid-service", "key", mapped] + tail
    if cmd == "multitouch":
        _pos, opts = _parse_opts(rest)
        pts = str(opts.get("--points") or "").strip()
        if not pts:
            raise ValueError("multitouch requires --points")
        first = pts.split()[0].split(":")
        if len(first) < 3:
            raise ValueError("bad multitouch --points: %r" % (pts,))
        hold = opts.get("--hold-ms")
        argv = base + ["hid", "tap", first[1], first[2]]
        if hold is not None:
            argv += ["--hold", "%.3f" % (float(hold) / 1000.0)]
        return argv + tail
    if cmd == "swipe":
        _pos, opts = _parse_opts(rest)
        x1 = opts.get("--from-x")
        y1 = opts.get("--from-y")
        x2 = opts.get("--to-x")
        y2 = opts.get("--to-y")
        if None in (x1, y1, x2, y2):
            raise ValueError("swipe requires --from-x/--from-y/--to-x/--to-y")
        steps = int(opts.get("--steps") or 10)
        duration = opts.get("--duration")
        if duration is None:
            duration = max(0.2, steps * 0.03)
        return (base + ["hid", "drag", x1, y1, x2, y2,
                        "--steps", str(max(1, steps)),
                        "--duration", "%.3f" % float(duration)] + tail)
    raise ValueError("unsupported HID action: %r" % (cmd,))


# Python helper for the WebInspector operations the pymobiledevice3 CLI does
# not expose as one-shot commands (structured opened-tabs JSON + page eval).
# It runs under the same Python as ./pwn so the importable pymobiledevice3
# module verified by `./pwn --check` is the one used.
_WEBINSPECTOR_HELPER = r"""
import asyncio, json, sys

async def run():
    action = sys.argv[1]
    udid = sys.argv[2]
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.webinspector import (
        WebinspectorService, WirTypes)
    lockdown = await create_using_usbmux(serial=udid)
    inspector = WebinspectorService(lockdown=lockdown)
    await inspector.connect()
    try:
        if action == "opened-tabs":
            wait = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
            pages = await inspector.get_open_application_pages(timeout=wait)
            out = []
            for ap in pages:
                app, page = ap.application, ap.page
                if page.type_ in (WirTypes.WEB_PAGE, WirTypes.WEB):
                    ptype = "web_page"
                elif page.type_ == WirTypes.JAVASCRIPT:
                    ptype = "javascript"
                elif page.type_ == WirTypes.SERVICE_WORKER:
                    ptype = "service_worker"
                elif page.type_ == WirTypes.AUTOMATION:
                    ptype = "automation"
                else:
                    ptype = page.type_.value
                out.append({
                    "page_id": "%s:%s" % (app.id_, page.id_),
                    "page_key": str(page.id_),
                    "app_id": app.id_,
                    "bundle": app.bundle,
                    "app": app.name,
                    "pid": app.pid,
                    "page_type": ptype,
                    "url": page.web_url or "",
                    "title": page.web_title or "",
                })
            print(json.dumps(out))
            return 0
        if action == "eval":
            page_id = sys.argv[3] if len(sys.argv) > 3 else ""
            expr = sys.argv[4] if len(sys.argv) > 4 else ""
            wait = float(sys.argv[5]) if len(sys.argv) > 5 else 10.0
            pages = await inspector.get_open_application_pages(timeout=1.0)
            target = None
            if ":" in page_id:
                try:
                    target = inspector.find_page_id(page_id)
                except KeyError:
                    target = None
            if target is None:
                web = [ap for ap in pages
                       if ap.page.type_ in (WirTypes.WEB_PAGE, WirTypes.WEB)]
                if page_id:
                    for ap in pages:
                        if (str(ap.page.id_) == str(page_id)
                                or "%s:%s" % (ap.application.id_, ap.page.id_)
                                == str(page_id)):
                            target = (ap.application, ap.page)
                            break
                if target is None:
                    for ap in web:
                        if ap.application.bundle == "com.apple.mobilesafari":
                            target = (ap.application, ap.page)
                            break
                if target is None and web:
                    target = (web[0].application, web[0].page)
            if target is None:
                print(json.dumps({"ok": False, "err": "no inspectable page"}))
                return 1
            app, page = target
            session = await asyncio.wait_for(
                inspector.inspector_session(app, page), wait)
            try:
                await asyncio.wait_for(session.runtime_enable(), wait)
                result = await asyncio.wait_for(
                    session.runtime_evaluate(expr, return_by_value=True), wait)
            finally:
                try:
                    await inspector.teardown_inspector_socket(
                        session.protocol.id_, app.id_, page.id_)
                except Exception:
                    pass
                task = getattr(session, "_receive_task", None)
                if task is not None:
                    task.cancel()
                    try:
                        await task
                    except BaseException:
                        pass
            if isinstance(result, (dict, list)):
                print(json.dumps(result))
            elif result is None:
                print("undefined")
            else:
                print(result)
            return 0
        print("unknown action: %s" % action, file=sys.stderr)
        return 2
    finally:
        try:
            await inspector.close()
        except Exception:
            pass

try:
    sys.exit(asyncio.run(run()))
except SystemExit:
    raise
except Exception as exc:
    print("%s: %s" % (type(exc).__name__, exc), file=sys.stderr)
    sys.exit(1)
"""


def return_key_candidates(env=None):
    """HID usages/spellings to try for Return, in order.

    trust-ca.sh tries 40, return, Return (the accepted spelling is not
    documented for this build); W18_HID_RETURN_KEYS overrides the list.
    """
    e = os.environ if env is None else env
    raw = e.get("W18_HID_RETURN_KEYS")
    if raw is None:
        return ["40", "return", "Return"]
    return [c.strip() for c in raw.split(",") if c.strip()]


def tag_of_url(url):
    """The run tag a chain URL carries: ?u=<tag>, or the /r/<tag> alias."""
    try:
        parts = urllib.parse.urlsplit(url)
        q = urllib.parse.parse_qs(parts.query)
        if q.get("u"):
            return q["u"][0]
        m = re.match(r"^/r/([A-Za-z0-9_.-]+)$", parts.path)
        return m.group(1) if m else ""
    except ValueError:
        return ""

# ---- chain open-gate evidence helpers ------------------------------------
# One process-wide lock guards the hold-marker check before every FQ/tap/tab/
# nav action; a held page's marker is never bypassed by a backend helper.
_OPEN_GATE_LOCK = threading.RLock()
_HELD_PAGES = set()
OPEN_GATE_VERDICTS = ("VERIFIED", "NO_NAV", "NAV_NO_BEACON",
                      "NAV_WRONG_TAG", "NAV_WRONG_PARAMS", "IN_FLIGHT",
                      "HOLD_REFUSED", "FQ_REQUIRED")


def _row_open_digest(row):
    """Effective param digest for one server event row (or None)."""
    if not isinstance(row, dict):
        return None
    d = row.get("digest")
    if isinstance(d, str) and d:
        return d
    try:
        import server as _server
        return _server.chain_digest(row.get("q") if isinstance(
            row.get("q"), dict) else {})
    except Exception:
        return None


def open_gate_verdict(rows, expected_tag, expected_digest, beacon_seen,
                      elapsed, verify_s, had_event_file=False):
    """Pure verdict for one open-gate verification snapshot.

    rows are the server event rows appended since the pre-commit baseline.
    Parameters m/_pad/retry and os are excluded by the digest comparison.
    """
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    tag = expected_tag or ""
    page = "w18-gcquiet4-gck-quiet2-pq.html"
    try:
        import server as _server
        page = _server.PAGE
    except Exception:
        pass
    hops = []
    docs = []
    for r in rows:
        path = str(r.get("path") or "")
        method = str(r.get("method") or "GET").strip().upper()
        if method != "GET":
            continue
        if path.startswith("/r/"):
            htag = str(r.get("tag") or "") or path[3:].split("/", 1)[0]
            hops.append((htag, _row_open_digest(r), r))
        elif path == "/" + page or path.endswith("/" + page):
            dtag = str(r.get("tag") or "")
            docs.append((dtag, _row_open_digest(r), r))
    # Any chain-page request for a different tag is a wrong-tag navigation
    # (typically a restored old tab or garbled URL), never ignored.
    for htag, _dig, _r in hops:
        if htag and htag != tag:
            return "NAV_WRONG_TAG"
    for dtag, _dig, _r in docs:
        if dtag and dtag != tag:
            return "NAV_WRONG_TAG"
    exp = expected_digest or ""
    target_hops = []
    for htag, dig, r in hops:
        if htag == tag:
            if exp and dig and dig != exp:
                return "NAV_WRONG_PARAMS"
            target_hops.append(r)
    target_docs = []
    for dtag, dig, r in docs:
        if dtag == tag:
            if exp and dig and dig != exp:
                return "NAV_WRONG_PARAMS"
            target_docs.append(r)
    if beacon_seen:
        if target_docs or not rows:
            return "VERIFIED"
        # A beacon without the document GET row is still a loaded page when
        # the event log predates this gate, but when server rows exist the
        # GET digest is required evidence.
        if not had_event_file:
            return "VERIFIED"
    if target_docs:
        return "IN_FLIGHT" if elapsed < verify_s else "NAV_NO_BEACON"
    if target_hops or docs:
        # IN_FLIGHT (hop/hung GET, no beacon) waits bounded by verify_s and
        # then decays to NAV_NO_BEACON -- a hung GET can never block forever.
        return "IN_FLIGHT" if elapsed < verify_s else "NAV_NO_BEACON"
    if elapsed < verify_s:
        return "IN_FLIGHT"
    return "NO_NAV"


def idle_chain_rows(rows):
    """Chain-relevant rows only, from an IDLE pre-commit event tail.

    Only a device GET of a chain hop (/r/<tag>/...) or of the chain page
    (.../server.PAGE) is restored chain activity.  Background device
    traffic the server also logs during IDLE (/, /params, /live/stream,
    status/assets, beacons) and non-GET methods must not trip IDLE
    quiescence -- the open gate fails closed only on a real chain
    navigation (a restored old tab), never on unrelated device GETs.
    """
    page = "w18-gcquiet4-gck-quiet2-pq.html"
    try:
        import server as _server
        page = _server.PAGE
    except Exception:
        pass
    out = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        method = str(r.get("method") or "GET").strip().upper()
        if method != "GET":
            continue
        path = str(r.get("path") or "")
        if (path.startswith("/r/")
                or path == "/" + page or path.endswith("/" + page)):
            out.append(r)
    return out


def open_row_tag(row):
    """The chain tag an event row belongs to (path-derived for hops).

    Mirrors open_gate_verdict's hop classification: a /r/<tag>/... row
    with an empty tag field still names its tag via the path, so a
    restored old hop is detected as foreign even when the server could
    not resolve the run tag from the query.
    """
    if not isinstance(row, dict):
        return ""
    t = str(row.get("tag") or "")
    if t:
        return t
    path = str(row.get("path") or "")
    if path.startswith("/r/"):
        return path[3:].split("/", 1)[0]
    return ""


# Policy 2026-12-17: a gated hold is INDEFINITE -- it ends when the renderer
# dies or the operator stops the pwn, not on a timer.  W18_HOLD_S can bound it
# on purpose; the 30-day default is "no practical bound" (the old hard-coded
# value was 5400 s).
HOLD_DEFAULT_S = 30 * 86400


def digits(text, n=12):
    """`tr -dc '0-9' | head -c n`: the pid a pymobiledevice3 call printed."""
    return re.sub(r"\D", "", text or "")[:n]


def pids(text, pat=PID_QUOTED):
    """The comma-separated pid list built with grep -oE / tr '\\n' ','."""
    return "".join(m + "," for m in pat.findall(text or ""))


def md5(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.md5(fh.read()).hexdigest()
    except OSError:
        return ""


def sha256_line(path):
    """`shasum -a 256 <path>` output: `<hex>  <path>`."""
    try:
        with open(path, "rb") as fh:
            return "%s  %s\n" % (hashlib.sha256(fh.read()).hexdigest(), path)
    except OSError as exc:
        return "shasum: %s: %s\n" % (path, exc.strerror or exc)


class DocGrab(object):
    """Stand-in `Handler` that captures a response body instead of sending it.

    `server.Handler._run()` / `_status()` only consult module-level builders and
    `self._send`, so calling them unbound on this object yields the exact bytes
    the endpoint would serve -- no loopback request, no extra `req` event in
    w18-events.jsonl, no curl, no hotspot IP.
    """

    def __init__(self):
        self.code = None
        self.body = b""
        self.ctype = ""

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", event=None):
        self.code = code
        self.body = body if isinstance(body, bytes) else str(body).encode("utf-8")
        self.ctype = ctype


class AirBackend(object):
    """One air transport instance (no state beyond the OS cache)."""

    def __init__(self, cfg, sink, loop_thread=None):
        self.cfg = cfg
        self.sink = sink
        self.main_thread = loop_thread or threading.main_thread()
        self._os_cache = None
        self._power = None            # the running power-assert subprocess
        self.server = None            # pwn.foreground sets this after import
        self._needs_fq = False        # set by open-gate fail-closed verdicts
        self._last_fq = {}            # last bk_clean_start structured result
        self._last_epoch = None
        self._open_held_tag = None

    # ------------------------------------------------------------ helpers
    def logline(self, text, kind=None, level=0):
        """Append one loop-log record and stream it (same text, one clock)."""
        with open(self.cfg.log, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
        if kind:
            self.sink.emit(kind, text, level)

    async def _exec(self, argv, timeout=120):
        """(rc, stdout, stderr) -- never raises, never blocks the loop."""
        try:
            p = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
        except FileNotFoundError:
            return 127, "", "%s: not found" % argv[0]
        except OSError as exc:
            return 126, "", repr(exc)
        try:
            out, err = await asyncio.wait_for(p.communicate(), timeout)
        except asyncio.TimeoutError:
            try:
                p.kill()
            except ProcessLookupError:
                pass
            return 124, "", "timeout after %ss" % timeout
        return (p.returncode,
                out.decode("utf-8", "replace"),
                err.decode("utf-8", "replace"))

    def _pmd(self, *args):
        argv = getattr(self.cfg, "pmd_argv", None)
        if argv:
            return list(argv) + list(args)
        return [self.cfg.pmd] + list(args)

    async def _one(self, *args, timeout=120):
        """stdout of one pymobiledevice3 call (stderr dropped): `$(pmd ...)`."""
        rc, out, _err = await self._exec(self._pmd(*args), timeout)
        return out

    # ------------------------------------------------------------- bk_os
    async def bk_os(self):
        """The page's `os=` build key: the SELECTED device's ProductVersion.

        W18_OS wins; then a once-per-process cache; then `usbmux list` (the
        same read-only table target_gate.py judges support from, so the URL key
        and the DEVICE line can never disagree); then a LOUD 27.0 fallback.
        A silent 27.0 is the bug this replaces (backend.sh:76-90).
        """
        if self.cfg.w18_os:
            return self.cfg.w18_os
        if self._os_cache:
            return self._os_cache
        v = ""
        rc, out, _err = await self._exec(self._pmd("usbmux", "list"), 30)
        if rc == 0 and out.strip():
            try:
                devs = json.loads(out)
            except ValueError:
                devs = []
            for d in devs if isinstance(devs, list) else []:
                if (d.get("UniqueDeviceID") or d.get("Identifier")) == self.cfg.udid:
                    v = d.get("ProductVersion") or ""
                    break
        if re.match(r"^[0-9]+\.[0-9]", v or ""):
            self._os_cache = v
        else:
            self._os_cache = "27.0"
            self.sink.emit("WARN", "could not read ProductVersion for "
                           "udid=%s (pmd=%s); the page is served os=27.0."
                           % (self.cfg.udid or "<unset>", self.cfg.pmd), 0)
            self.sink.emit("WARN", "pass W18_OS=<version> explicitly if this "
                           "target is not 27.0.", 0)
        return self._os_cache

    def bk_default_page(self):
        return "w18-gcquiet4-gck-quiet2-pq.html"

    def bk_base(self):
        """Origin for URLs: attach base wins; never a stale lab IP default."""
        attached = (getattr(self.cfg, "attach_server", None)
                    or getattr(self.cfg, "base_url", None)
                    or os.environ.get("W18_BASE_URL")
                    or os.environ.get("W18_ATTACH_SERVER") or "")
        if str(attached).strip():
            return str(attached).strip().rstrip("/")
        scheme = "http" if getattr(self.cfg, "http", False) else "https"
        host = (getattr(self.cfg, "public_host", None)
                or getattr(self.cfg, "ip", None)
                or os.environ.get("W18_HOST") or "127.0.0.1")
        return "%s://%s:%s" % (scheme, host, self.cfg.port)

    # ---------------------------------------------------------- device io
    async def bk_boot_id(self):
        rc, out, _err = await self._exec(
            self._pmd("lockdown", "get", "--udid", self.cfg.udid, "",
                      "BootSessionID"), 60)
        return out.replace('"', "").replace("\r", "").replace("\n", "").strip()

    async def bk_crash_ls(self, out_path):
        rc, out, err = await self._exec(self._pmd("crash", "ls"), 120)
        tmp = out_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(out + err)
        os.replace(tmp, out_path)
        return rc

    async def bk_crash_pull(self, out_dir, match):
        """Pull the crash entries whose basename matches `match` (a regex).

        The supervisor's evidence capture: new .ips since the attempt began
        are copied to the run dir BEFORE any later rotation.  Returns True
        when the pull command succeeded.
        """
        rc, _out, err = await self._exec(
            self._pmd("crash", "pull", "--match", match, out_dir), 180)
        if rc != 0:
            self.sink.emit("WARN", "crash pull --match %s -> rc=%s %s"
                           % (match, rc, (err or "").strip()[:200]), 0)
        return rc == 0

    async def bk_crash_pull_all(self, out_dir):
        """Pull the whole crash store (the reboot-time backup).

        Called BEFORE a reboot, keyed by the old BootSessionID: the store
        survives a reboot but not a later clear, and the record should
        outlive it.
        """
        rc, _out, err = await self._exec(
            self._pmd("crash", "pull", out_dir), 300)
        if rc != 0:
            self.sink.emit("WARN", "crash pull %s -> rc=%s %s"
                           % (out_dir, rc, (err or "").strip()[:200]), 0)
        return rc == 0

    async def bk_reboot(self):
        """Restart the iPhone ONLY -- `diagnostics restart` on the device.

        There is no host command here: the Mac this runs on is never
        addressed by pymobiledevice3, so it can never be rebooted by this
        path.  Returns (rc, out, err) like the other device calls.
        """
        return await self._exec(
            self._pmd("diagnostics", "restart", "--udid", self.cfg.udid), 60)

    async def bk_wc_dump(self):
        rc, out, _err = await self._exec(self._pmd("processes", "pgrep",
                                                   "WebContent"), 60)
        return out

    async def bk_wc_zero_verified(self):
        """True/False/None: independently confirmed zero WebContent pids."""
        rc, out, _err = await self._exec(self._pmd("processes", "pgrep",
                                                   "WebContent"), 60)
        if rc not in (0, 1):
            return None
        return len(PID_QUOTED.findall(out or "")) == 0

    # ---------------------------------------------- verified clean-start
    def _run_dir(self, tag, run=None):
        if run:
            return run
        return os.path.join(getattr(self.cfg, "runs", "") or
                            os.path.join(getattr(self.cfg, "data", "") or "",
                                         "runs"), tag)

    def _hold_marker_path(self):
        return os.path.join(getattr(self.cfg, "data", "") or "", "state",
                            "recovery-HOLD-OK.json")

    def _read_hold_marker(self):
        path = self._hold_marker_path()
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            return doc if isinstance(doc, dict) else {"path": path}
        except OSError:
            return None
        except ValueError:
            # A corrupt marker is still a marker: fail closed.
            return {"path": path, "corrupt": True}

    def _publish_fq(self, tag, epoch, safari_pids, wc_pids, verified,
                    source="clean_start", now=None):
        try:
            import server as _server
            return _server.publish_fq_event(
                getattr(self.cfg, "data", "") or "", tag, epoch,
                safari_pids=safari_pids, webcontent_pids=wc_pids,
                verified=verified, now=now, source=source)
        except Exception:
            return None

    async def _proc_safari_pid(self):
        txt = await self._one("developer", "dvt",
                              "process-id-for-bundle-id",
                              "com.apple.mobilesafari", timeout=60)
        return digits(txt)

    async def _proc_wc_text(self):
        return await self._one("processes", "pgrep", "WebContent", timeout=60)

    @staticmethod
    def _wc_pid_list(text):
        out = []
        for m in PID_QUOTED.findall(text or ""):
            if m not in out:
                out.append(m)
        return out

    def _pmd_webinspector(self, action, *args, timeout=15):
        """Invoke the pymobiledevice3 WebInspector helper with the pwn Python."""
        py = getattr(self.cfg, "py", None) or sys.executable
        return [py, "-B", "-c", _WEBINSPECTOR_HELPER, str(action),
                str(self.cfg.udid)] + [str(a) for a in args]

    async def _opened_tabs(self):
        wait = env_float("W18_WEBINSPECTOR_TABS_TIMEOUT", 1.0)
        try:
            rc, out, _err = await self._exec(
                self._pmd_webinspector("opened-tabs", "%.2f" % wait), 15)
        except Exception:
            return None
        if rc != 0:
            return None
        try:
            tv = json.loads(out or "")
        except ValueError:
            return None
        return tv if isinstance(tv, list) else None

    @staticmethod
    def _has_chain_tab(tabs):
        if not tabs:
            return False
        for ent in tabs:
            if not isinstance(ent, dict):
                continue
            pt = ent.get("page_type")
            if pt and pt != "web_page":
                continue
            tu = str(ent.get("url") or "")
            if tu and not tu.startswith("about:"):
                return True
        return False

    async def _close_tab_round(self, label, steps=None):
        """Existing approved HID close-tab/start-page tap sequence (bounded)."""
        cx = env_float("W18_HID_CLOSE_TAB_X", 0.85)
        cy = env_float("W18_HID_CLOSE_TAB_Y", 0.918)
        sx = env_float("W18_HID_START_TAB_X", 0.795)
        sy = env_float("W18_HID_START_TAB_Y", 0.154)
        cdelay = max(0.0, env_float("W18_HID_CLOSE_TAB_DELAY", 1.5))
        sdelay = max(0.0, env_float("W18_HID_START_DELAY", 1.8))
        close_fail = ""
        for nm, hx, hy, delay in (
                ("close-tab", cx, cy, cdelay),
                ("start-page", sx, sy, sdelay)):
            crc, cerr = 1, "no attempt"
            for _try in range(3):
                with _OPEN_GATE_LOCK:
                    if self._read_hold_marker() is not None or _HELD_PAGES:
                        return "held"
                crc, _co, cerr = await self._hid(
                    "tap", "--x", hx, "--y", hy)
                if crc == 0:
                    break
                await asyncio.sleep(0.5)
            if steps is not None:
                steps.append("%s %s tap rc=%s" % (label, nm, crc))
            if crc != 0:
                close_fail = "%s rc=%s %s" % (
                    nm, crc, (cerr or "").strip()[:100])
                break
            if delay:
                await asyncio.sleep(delay)
        return close_fail

    async def _blank_active_tab(self, steps=None):
        """HID-navigate the active restored tab to about:blank.

        Safari session-restore can leave an old chain tab active after FQ;
        the close-tab tap sequence does not reliably dismiss it on iOS 27.
        Typing about:blank in the address bar replaces that document in-place
        (no new tab, no held page -- hold marker checked before every HID).
        """
        x = env_float("W18_HID_URLBAR_X", 0.5)
        y = env_float("W18_HID_URLBAR_Y", 0.94)

        def held():
            with _OPEN_GATE_LOCK:
                return self._read_hold_marker() is not None or bool(_HELD_PAGES)

        if held():
            return "held"
        rc, _o, err = await self._hid("tap", "--x", x, "--y", y)
        if steps is not None:
            steps.append("blank tap rc=%s" % rc)
        if rc != 0:
            return "blank tap rc=%s %s" % (rc, (err or "").strip()[:100])
        await asyncio.sleep(env_float("W18_HID_STEP_DELAY", 0.5))
        if held():
            return "held"
        rc, _o, err = await self._hid("text", "about:blank")
        if steps is not None:
            steps.append("blank text rc=%s" % rc)
        if rc != 0:
            return "blank text rc=%s %s" % (rc, (err or "").strip()[:100])
        await asyncio.sleep(max(0.05, env_float("W18_HID_TEXT_CHUNK_DELAY",
                                                0.15)))
        if held():
            return "held"
        key, krc, kerr = await self._hid_key_first(return_key_candidates())
        if steps is not None:
            steps.append("blank return key=%s rc=%s" % (key, krc))
        if key is None:
            return "blank return rc=%s %s" % (krc, (kerr or "").strip()[:100])
        await asyncio.sleep(0.8)
        return ""

    @staticmethod
    def _has_web_tab(tabs):
        if not tabs:
            return False
        for ent in tabs:
            if not isinstance(ent, dict):
                continue
            pt = ent.get("page_type")
            if pt and pt != "web_page":
                continue
            return True
        return False

    async def _prekill_close_all_tabs(self, tag, steps=None, wait_s=24.0,
                                      max_rounds=2, settle_s=1.0,
                                      launch_timeout=25.0):
        """Close restored Safari tabs BEFORE pkill.

        iOS Safari session-restore brings the previous tab back on launch.
        Closing tabs before the kill (or blanking the active tab as a
        fallback) leaves the saved session with no chain page to restore on
        the fresh launch.  If Safari is not running (e.g. after a device
        reboot), launch it once so the restored tab is reachable, close it,
        then the caller kills Safari and launches a fresh instance.  Every
        HID action is hold-marker guarded.
        """
        def held():
            with _OPEN_GATE_LOCK:
                return self._read_hold_marker() is not None or bool(_HELD_PAGES)

        out = {"ok": True, "launched": False, "rounds": 0, "tabs": None,
               "detail": "", "cleared": False}
        if held():
            out.update({"ok": False, "detail": "held"})
            return out
        pid = await self._proc_safari_pid()
        if not pid or pid == "0":
            rc, _o, err = await self._exec(
                self._pmd("developer", "dvt", "launch", "--no-kill-existing",
                          "com.apple.mobilesafari"), 60)
            if rc != 0:
                out.update({"ok": False,
                            "detail": "preclose launch rc=%s" % rc})
                self.logline("FQ-PRECLOSE launch failed tag=%s rc=%s %s"
                             % (tag, rc, (err or "").strip()[:100]),
                             "FQ", 0)
                return out
            out["launched"] = True
            t0 = time.time()
            while True:
                pid = await self._proc_safari_pid()
                if pid and pid != "0":
                    break
                if time.time() - t0 >= launch_timeout:
                    break
                await asyncio.sleep(1.0)
            self.logline("FQ-PRECLOSE launched Safari tag=%s pid=[%s] to "
                         "close restored tabs before kill"
                         % (tag, pid or "?"), "FQ", 1)
            if settle_s:
                await asyncio.sleep(settle_s)
        tabs = None
        tdead = time.time() + wait_s
        while True:
            tabs = await self._opened_tabs()
            if tabs is not None or time.time() >= tdead:
                break
            await asyncio.sleep(0.5)
        if tabs is None:
            out["tabs"] = []
            out["cleared"] = True
            self.logline("FQ-PRECLOSE telemetry unavailable tag=%s -- no "
                         "inspectable restored tab before kill" % tag,
                         "FQ", 1)
            return out
        out["tabs"] = tabs
        rounds = 0
        while self._has_web_tab(tabs) and rounds < max_rounds:
            if held():
                out.update({"ok": False, "detail": "held"})
                return out
            rounds += 1
            cf = await self._close_tab_round(
                "preclose-round-%d" % rounds, steps)
            if cf == "held":
                out.update({"ok": False, "detail": "held"})
                return out
            if cf:
                out["detail"] = cf
                break
            rdead = time.time() + 5.0
            fresh = None
            while True:
                await asyncio.sleep(0.5)
                fresh = await self._opened_tabs()
                if fresh is not None or time.time() >= rdead:
                    break
            if fresh is None:
                tabs = []
                break
            tabs = fresh
        out["rounds"] = rounds
        out["tabs"] = tabs
        if self._has_chain_tab(tabs):
            if held():
                out.update({"ok": False, "detail": "held"})
                return out
            bf = await self._blank_active_tab(steps)
            if bf == "held":
                out.update({"ok": False, "detail": "held"})
                return out
            if bf:
                out["detail"] = bf
            else:
                await asyncio.sleep(0.5)
                tnew = await self._opened_tabs()
                if tnew is not None:
                    out["tabs"] = tnew
                tabs = out["tabs"] or []
                if tnew is None:
                    out["tabs"] = []
                    tabs = []
        out["cleared"] = not self._has_chain_tab(tabs)
        return out

    async def bk_clean_start(self, tag, run=None, hold_released=False,
                             now=None, source="clean_start"):
        """Verified clean start: hold guard -> pre-kill close-all tabs ->
        kill -> zero -> launch -> new pid -> no-restored-tab verification
        (bounded fallback hygiene) -> publish FQ epoch.

        Bounded: at most W18_CLEAN_CYCLES (default 2) clean-start cycles and
        at most W18_CLEAN_CLOSE_ROUNDS (default 2) HID close rounds per
        cycle.  Still-dirty tabs PARK Safari and return a blocked result; the
        caller must surface it and never spin FQ unbounded.  Unverified
        W18_SKIP_FQ is diagnostic only (verified=false).
        """
        rd = self._run_dir(tag, run)
        try:
            os.makedirs(rd, exist_ok=True)
        except OSError:
            pass
        fq = os.path.join(rd, "fq.log")
        with _OPEN_GATE_LOCK:
            marker = self._read_hold_marker()
            held_pages = bool(_HELD_PAGES)
        if marker is not None and not hold_released:
            self.logline("FQ-REFUSED tag=%s held marker=%s"
                         % (tag, self._hold_marker_path()), "FQ", 0)
            return {"ok": False, "verified": False, "tag": tag,
                    "verdict": "HOLD_REFUSED", "held": True, "epoch": None,
                    "detail": "valid hold marker exists; release explicitly "
                              "only after a legitimate death transition or "
                              "operator approval with: "
                              "./pwn recover --clear-hold"}
        if held_pages and not hold_released:
            self.logline("FQ-REFUSED tag=%s held_pages=%s"
                         % (tag, ",".join(sorted(_HELD_PAGES))), "FQ", 0)
            return {"ok": False, "verified": False, "tag": tag,
                    "verdict": "HOLD_REFUSED", "held": True, "epoch": None,
                    "detail": "in-process held page active"}
        if (os.environ.get("W18_SKIP_FQ") or "").strip().lower() in (
                "1", "true", "yes", "on"):
            saf_pre = await self._proc_safari_pid()
            wc_pre = await self._proc_wc_text()
            sp, wp = saf_pre, self._wc_pid_list(wc_pre)
            with open(os.path.join(rd, "saf-pre.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(sp or "")
            with open(os.path.join(rd, "wc-pre.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(wc_pre or "")
            with open(os.path.join(rd, "saf-new.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(sp or "")
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write("=== FQ-SKIP %s %s verified=false\n"
                         % (tag, _stream.stamp()))
            self.logline("FQ-SKIP %s safari=[%s] wc=[%s] verified=false"
                         % (tag, sp or "?", ",".join(wp)), "FQ", 1)
            self._publish_fq(tag, None, [sp] if sp else [], wp, False,
                             source="fq-skip", now=now)
            return {"ok": False, "verified": False, "diagnostic": True,
                    "tag": tag, "verdict": "FQ_SKIP_UNVERIFIED",
                    "epoch": None, "safari_pre": sp or "",
                    "safari_new": sp or "", "safari_pids": [sp] if sp else [],
                    "webcontent_pids": wp, "wc_pre": ",".join(wp),
                    "detail": "W18_SKIP_FQ diagnostic is unverified; "
                              "production passes/probes must reject it"}
        max_cycles = max(1, env_int("W18_CLEAN_CYCLES", 2))
        max_close = max(0, min(2, env_int("W18_CLEAN_CLOSE_ROUNDS", 2)))
        zero_timeout = max(0.0, env_float("W18_CLEAN_ZERO_TIMEOUT", 25.0))
        new_timeout = max(0.0, env_float("W18_CLEAN_NEWPID_TIMEOUT", 25.0))
        poll_s = max(0.0, env_float("W18_CLEAN_POLL_S", 1.0))
        settle_s = max(0.0, env_float("W18_CLEAN_SETTLE_S", 2.0))
        # Opened-tabs telemetry can be unavailable for many seconds after a
        # relaunch (WebInspector attach races session restore); a wait this
        # long is bounded and still far shorter than a failed run.
        tabs_wait = max(0.0, env_float("W18_CLEAN_TABS_WAIT", 24.0))
        refresh_s = max(0.0, env_float("W18_CLEAN_REFRESH_S", 2.0))
        preclose_rounds = max(1, min(4, env_int(
            "W18_CLEAN_PRECLOSE_ROUNDS", max(1, max_close))))

        def _fail(detail, **extra):
            self._publish_fq(tag, None, [], [], False,
                             source="clean-start-fail", now=now)
            out = {"ok": False, "verified": False, "tag": tag,
                   "verdict": "FQ_FAIL", "epoch": None, "detail": detail}
            out.update(extra)
            return out
        last = {}
        for cycle in range(1, max_cycles + 1):
            # SNAPSHOT
            saf_pre = await self._proc_safari_pid()
            wc_pre_text = await self._proc_wc_text()
            wp = self._wc_pid_list(wc_pre_text)
            with open(os.path.join(rd, "saf-pre.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(saf_pre or "")
            with open(os.path.join(rd, "wc-pre.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(wc_pre_text or "")
            self.logline("FQ %s cycle=%d safari_pre=[%s] wc_pre=[%s] %s"
                         % (tag, cycle, saf_pre or "?", ",".join(wp),
                            _stream.stamp()), "FQ", 1)
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write("=== FQ %s cycle=%d %s\n"
                         % (tag, cycle, _stream.stamp()))
            steps = []
            # PRE-KILL CLOSE-ALL: clear session-restored tabs before killing
            # Safari so the fresh launch starts with no old chain page to
            # restore.  Hold guard is inside the helper before every action.
            preclose = await self._prekill_close_all_tabs(
                tag, steps=steps, wait_s=tabs_wait,
                max_rounds=preclose_rounds, settle_s=settle_s,
                launch_timeout=new_timeout)
            if preclose.get("detail") == "held":
                return {"ok": False, "verified": False, "tag": tag,
                        "verdict": "HOLD_REFUSED", "held": True,
                        "epoch": None, "detail": "hold marker appeared"}
            self.logline("FQ-PRECLOSE %s cycle=%d launched=%s rounds=%d "
                         "cleared=%s remaining=%s %s"
                         % (tag, cycle, preclose.get("launched"),
                            preclose.get("rounds", 0),
                            preclose.get("cleared"),
                            ",".join(str(e.get("url") or "")
                                     for e in (preclose.get("tabs") or [])
                                     if isinstance(e, dict)) or "-",
                            preclose.get("detail") or "ok"), "FQ", 1)
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write("preclose launched=%s rounds=%s cleared=%s "
                         "remaining=%s detail=%s\n"
                         % (preclose.get("launched"),
                            preclose.get("rounds", 0),
                            preclose.get("cleared"),
                            ",".join(str(e.get("url") or "")
                                     for e in (preclose.get("tabs") or [])
                                     if isinstance(e, dict)) or "-",
                            preclose.get("detail") or "ok"))
            # KILL
            rc1, o1, e1 = await self._exec(
                self._pmd("developer", "dvt", "pkill", "--bundle",
                          "com.apple.mobilesafari"), 60)
            rc2, o2, e2 = await self._exec(
                self._pmd("developer", "dvt", "pkill", "WebContent"), 60)
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write(o1 + e1 + o2 + e2)
                fh.write("rc-pkill-safari=%s\n" % rc1)
                fh.write("rc-pkill-webcontent=%s\n" % rc2)
            if rc1 not in (0, 1) or rc2 not in (0, 1):
                self.logline("FQ-FAIL %s kill rc safari=%s wc=%s"
                             % (tag, rc1, rc2), "FQ", 0)
                return _fail("pkill failed safari=%s wc=%s" % (rc1, rc2),
                             cycle=cycle)
            # VERIFY_ZERO (strict bounded poll; no launch on timeout)
            t0 = time.time()
            s_pid, w_live = "0", []
            while True:
                s_pid = await self._proc_safari_pid()
                w_live = self._wc_pid_list(await self._proc_wc_text())
                if (not s_pid or s_pid == "0") and not w_live:
                    break
                if time.time() - t0 >= zero_timeout:
                    break
                await asyncio.sleep(poll_s)
            zero_ok = (not s_pid or s_pid == "0") and not w_live
            self.logline("FQ-DONE %s cycle=%d wait=%.1fs safari=%s wc=%s "
                         "zero=%s %s"
                         % (tag, cycle, time.time() - t0, s_pid or "?",
                            len(w_live), zero_ok, _stream.stamp()), "FQ", 1)
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write("zero=%s wait=%.2f\n" % (zero_ok,
                                                   time.time() - t0))
            if not zero_ok:
                return _fail("survivors after kill safari=[%s] wc=[%s]"
                             % (s_pid or "?", ",".join(w_live)),
                             cycle=cycle)
            # LAUNCH fresh
            rc3, o3, e3 = await self._exec(
                self._pmd("developer", "dvt", "launch", "--no-kill-existing",
                          "com.apple.mobilesafari"), 60)
            with open(fq, "a", encoding="utf-8") as fh:
                fh.write(o3 + e3)
                fh.write("rc-launch=%s\n" % rc3)
            if rc3 != 0:
                return _fail("launch rc=%s" % rc3, cycle=cycle)
            # VERIFY_NEW_PID: nonzero, != old safari, old WebContent gone
            t1 = time.time()
            s_new = "0"
            new_ok = False
            w_now = []
            while True:
                s_new = await self._proc_safari_pid()
                w_now = self._wc_pid_list(await self._proc_wc_text())
                old_wc_live = [p for p in wp if p in w_now]
                if (s_new and s_new != "0" and s_new != saf_pre
                        and not old_wc_live):
                    new_ok = True
                    break
                if time.time() - t1 >= new_timeout:
                    break
                await asyncio.sleep(poll_s)
            with open(os.path.join(rd, "saf-new.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(s_new or "")
            with open(os.path.join(rd, "wc-new.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(",".join(w_now))
            self.logline("RELAUNCH %s cycle=%d rc=%s safari_new=[%s] "
                         "wait=%.1fs new_ok=%s %s"
                         % (tag, cycle, rc3, s_new or "?", time.time() - t1,
                            new_ok, _stream.stamp()), "FQ", 1)
            if not new_ok:
                return _fail("no verified fresh Safari pid (old=%s new=%s)"
                             % (saf_pre or "?", s_new or "?"),
                             cycle=cycle, safari_pre=saf_pre,
                             safari_new=s_new or "")
            # SETTLE + TAB HYGIENE (bounded read-only opened-tabs)
            if settle_s:
                await asyncio.sleep(settle_s)
            tabs = None
            tdead = time.time() + tabs_wait
            while True:
                tabs = await self._opened_tabs()
                if tabs is not None or time.time() >= tdead:
                    break
                await asyncio.sleep(0.5)
            rounds_done = 0
            telemetry_unavailable = False
            blank_needed = False
            if tabs is None:
                # An empty/Start-Page Safari (or the gap right after
                # relaunch/last-tab-close) can make WebInspector opened-tabs
                # error transiently.  Do not blind-tap Safari's UI and do not
                # fail the whole run: treat unavailable telemetry as "no
                # inspectable tabs" and rely on the open-gate IDLE guard to
                # fail closed on any restored chain-page GET.
                telemetry_unavailable = True
                self.logline("FQ-TAB telemetry unavailable tag=%s cycle=%d "
                             "-- treating as no inspectable tabs; relying "
                             "on open-gate IDLE guard"
                             % (tag, cycle), "FQ", 0)
                tabs = []
            else:
                restored = [str(e.get("url") or "") for e in tabs
                            if isinstance(e, dict)]
                if self._has_chain_tab(tabs):
                    self.logline("FQ-TAB fresh-launch RESTORED tag=%s "
                                 "cycle=%d urls=%s (preclose=%s) -- "
                                 "applying bounded cleanup"
                                 % (tag, cycle,
                                    ",".join(restored) or "?",
                                    "cleared" if preclose.get("cleared")
                                    else "incomplete"), "FQ", 0)
                else:
                    self.logline("FQ-TAB fresh-launch clean (no restored "
                                 "chain tab) tag=%s cycle=%d urls=%s"
                                 % (tag, cycle,
                                    ",".join(restored) or "-"), "FQ", 1)
            while (self._has_chain_tab(tabs)
                   and rounds_done < max_close):
                rounds_done += 1
                close_fail = await self._close_tab_round(
                    "close-round-%d" % rounds_done, steps)
                if close_fail == "held":
                    return {"ok": False, "verified": False, "tag": tag,
                            "verdict": "HOLD_REFUSED", "held": True,
                            "epoch": None, "detail": "hold marker appeared"}
                if close_fail:
                    self.logline("FQ-TAB close failed tag=%s cycle=%d %s"
                                 % (tag, cycle, close_fail), "FQ", 0)
                    break
                # Post-close refresh: poll to the bounded deadline so a
                # transient telemetry gap cannot leave stale pre-close tabs
                # driving the next round decision.
                rdead = time.time() + refresh_s
                fresh = None
                while True:
                    if refresh_s > 0:
                        await asyncio.sleep(min(0.5, refresh_s))
                    fresh = await self._opened_tabs()
                    if fresh is not None or time.time() >= rdead:
                        break
                if fresh is None:
                    # Last tab closed / Start Page: opened-tabs can error
                    # when there is no inspectable web page left.  The old
                    # chain page may still be live (close taps are flaky on
                    # iOS 27), so replace the active tab with about:blank
                    # before publishing the epoch.
                    telemetry_unavailable = True
                    blank_needed = True
                    self.logline("FQ-TAB telemetry unavailable after close "
                                 "tag=%s cycle=%d round=%d -- blanking active "
                                 "tab then re-checking"
                                 % (tag, cycle, rounds_done), "FQ", 0)
                    tabs = []
                    break
                tabs = fresh
            if blank_needed and not self._has_chain_tab(tabs):
                bfail = await self._blank_active_tab(steps)
                if bfail == "held":
                    return {"ok": False, "verified": False, "tag": tag,
                            "verdict": "HOLD_REFUSED", "held": True,
                            "epoch": None, "detail": "hold marker appeared"}
                if bfail:
                    self.logline("FQ-TAB blank failed tag=%s cycle=%d %s"
                                 % (tag, cycle, bfail), "FQ", 0)
                else:
                    await asyncio.sleep(0.5)
                    tnew = await self._opened_tabs()
                    if tnew is not None:
                        tabs = tnew
                    self.logline("FQ-TAB blanked restored active tab tag=%s "
                                 "cycle=%d remaining=%s"
                                 % (tag, cycle,
                                    ",".join(str(e.get("url") or "")
                                             for e in (tabs or [])
                                             if isinstance(e, dict)) or "-"),
                                 "FQ", 1)
            if not self._has_chain_tab(tabs):
                epoch = now if now is not None else round(time.time(), 3)
                with open(os.path.join(rd, "saf-pre.txt"), "w",
                          encoding="utf-8") as fh:
                    fh.write(saf_pre or "")
                with open(os.path.join(rd, "saf-new.txt"), "w",
                          encoding="utf-8") as fh:
                    fh.write(s_new or "")
                with open(os.path.join(rd, "wc-pre.txt"), "w",
                          encoding="utf-8") as fh:
                    fh.write(wc_pre_text or "")
                with open(fq, "a", encoding="utf-8") as fh:
                    fh.write("=== FQ-EPOCH %s epoch=%s verified=true "
                             "safari_pre=%s safari_new=%s wc_pre=%s "
                             "cycles=%d close_rounds=%d\n"
                             % (tag, epoch, saf_pre or "?", s_new or "?",
                                ",".join(wp), cycle, rounds_done))
                self._publish_fq(tag, epoch,
                                 [x for x in (saf_pre, s_new) if x],
                                 wp, True, source=source, now=now)
                self._needs_fq = False
                self._last_epoch = epoch
                self._last_fq = {
                    "ok": True, "verified": True, "tag": tag,
                    "verdict": "VERIFIED", "epoch": epoch,
                    "safari_pre": saf_pre or "",
                    "safari_new": s_new or "",
                    "safari_pids": [x for x in (saf_pre, s_new) if x],
                    "wc_pre": ",".join(wp), "webcontent_pids": wp,
                    "wc_new": ",".join(w_now),
                    "cycles": cycle, "close_rounds": rounds_done,
                    "telemetry_unavailable": bool(telemetry_unavailable),
                    "preclose": preclose,
                    "steps": steps,
                    "fq_published": True,
                }
                self.logline("FQ-EPOCH %s epoch=%s safari=[%s] verified=true "
                             "%s" % (tag, epoch, s_new or "?",
                                     _stream.stamp()), "FQ", 1)
                return self._last_fq
            last = {"remaining": [
                str(e.get("url") or "") for e in (tabs or [])
                if isinstance(e, dict)], "cycles": cycle,
                "close_rounds": rounds_done}
            self.logline("FQ-TAB restored tabs remain tag=%s cycle=%d "
                         "rounds=%d remaining=%s"
                         % (tag, cycle, rounds_done,
                            ",".join(last["remaining"]) or "?"), "FQ", 0)
        # Bounded cycles exhausted (restored tabs, or telemetry never became
        # verifiable): PARK and block -- fail closed, never an unbounded FQ
        # loop and never a blind success.
        park = {}
        try:
            park = await self.bk_park()
        except Exception as exc:
            park = {"error": repr(exc)[:160]}
        self._publish_fq(tag, None, [], [], False, source="clean-start-blocked",
                         now=now)
        telemetry_unverifiable = any(
            "telemetry unavailable" in str(x) for x in
            (last.get("remaining") or []))
        self.logline("CLEAN-START-BLOCKED tag=%s cycles=%d remaining=%s "
                     "parked=%s -- operator action required"
                     % (tag, max_cycles,
                        ",".join(last.get("remaining") or []) or "?",
                        json.dumps(park, sort_keys=True)), "FQ", 0)
        return {"ok": False, "verified": False, "tag": tag,
                "verdict": "CLEAN_START_BLOCKED", "blocked": True,
                "parked": park, "epoch": None, "cycles": max_cycles,
                "remaining": last.get("remaining") or [],
                "detail": ("opened-tabs telemetry never became available "
                           "after bounded clean-start cycles; Safari parked "
                           "for operator (clean start unverifiable)"
                           if telemetry_unverifiable else
                           "restored tabs persisted after bounded clean-start "
                           "cycles; Safari parked for operator")}

    async def bk_single_tab_check(self):
        """Read-only post-clean-start single-tab check (opened-tabs).

        opened-tabs can transiently fail right after Safari relaunch (and on
        an empty/Start-Page Safari); retry over a bounded window.  If the
        telemetry still cannot be read, do not wedge every pass in FQ churn:
        clean_start already verified tab hygiene and the open-gate IDLE
        guard still fails closed on any restored chain-page GET.
        """
        wait_s = max(0.0, env_float("W18_SINGLE_TAB_WAIT", 8.0))
        poll_s = max(0.05, env_float("W18_SINGLE_TAB_POLL_S", 0.5))
        deadline = time.time() + wait_s
        tabs = None
        while True:
            tabs = await self._opened_tabs()
            if tabs is not None or time.time() >= deadline:
                break
            await asyncio.sleep(poll_s)
        if tabs is None:
            return {"ok": True, "tabs": None, "telemetry_unavailable": True,
                    "detail": "opened-tabs telemetry unavailable after "
                              "bounded retry; relying on verified clean_start "
                              "and open-gate IDLE guard"}
        bad = [str(e.get("url") or "") for e in tabs
               if isinstance(e, dict)
               and (not e.get("page_type")
                    or e.get("page_type") == "web_page")
               and str(e.get("url") or "")
               and not str(e.get("url") or "").startswith("about:")]
        return {"ok": not bad, "tabs": tabs, "remaining": bad,
                "detail": ("restored/extra tab(s): " + ",".join(bad))
                if bad else ""}

    async def bk_fresh(self, tag, run):
        """Compatibility wrapper over bk_clean_start (legacy tuple result)."""
        res = await self.bk_clean_start(tag, run)
        self.last_clean_start = res
        if not res.get("verified"):
            return ("", "", "", "")
        return (res.get("safari_pre") or "", res.get("safari_new") or "",
                res.get("wc_pre") or "", res.get("wc_new") or "")

    # ------------------------------------- no-automation open / hold / park
    # W18_AUTOMATION=off: no WebDriver, no WebInspector session.  The page is
    # opened with pymobiledevice3 CoreDevice HID (or the pasteboard), the
    # device is kept awake with a power assertion, and the roll's progress is
    # read from beacons only.
    def _beacons_path(self):
        return (os.environ.get("W18_BEACONS")
                or os.path.join(getattr(self.cfg, "data", "") or "",
                                "beacons.log"))

    def _tag_seen(self, tag, off):
        """Has any /beacon/<tag> row from the DEVICE appeared since `off`?

        The driver's own bookkeeping rows are written to the same file as
        `127.0.0.1 /beacon/<tag>/drv/...`; counting one of those would report
        a navigation that never happened (the open record is written before
        the page has loaded), so loopback rows are skipped.
        """
        if not tag:
            return False
        try:
            with open(self._beacons_path(), "r", encoding="utf-8",
                      errors="replace") as fh:
                fh.seek(off)
                data = fh.read()
        except OSError:
            return False
        pat = re.compile(r"/beacon/%s(?:%%2F|/)" % re.escape(tag))
        for line in data.splitlines():
            parts = line.split(" ", 2)
            if len(parts) >= 2 and parts[1] == "127.0.0.1":
                continue
            if pat.search(line):
                return True
        return False

    async def _hid(self, *args, timeout=None):
        if timeout is None:
            timeout = max(1.0, env_float("W18_HID_TIMEOUT_S", 30.0))
        try:
            argv = hid_argv(self._pmd(), self.cfg.udid, *args)
        except (TypeError, ValueError) as exc:
            return 2, "", str(exc)
        return await self._exec(argv, timeout)

    async def _hid_key_first(self, cands):
        """Try each Return usage until one is accepted: (accepted, rc, err)."""
        rc, err = 1, "no candidates"
        for c in cands:
            rc, _out, err = await self._hid("key", c)
            if rc == 0:
                return c, rc, err
        return None, rc, err

    async def bk_ensure_safari(self):
        """Bring Safari to the foreground, launching it if it is not running."""
        rc, out, err = await self._exec(
            self._pmd("developer", "dvt", "launch", "--no-kill-existing",
                      "com.apple.mobilesafari"), 60)
        self.logline("SAFARI-ENSURE rc=%s %s"
                     % (rc, (err or out or "").strip()[:120]), "OPEN", 1)
        if rc == 0:
            await asyncio.sleep(1.0)
        return rc == 0

    def _open_event_path(self):
        return os.path.join(getattr(self.cfg, "data", "") or "",
                            "w18-events.jsonl")

    def _open_event_offset(self):
        try:
            return os.path.getsize(self._open_event_path())
        except OSError:
            return 0

    def _read_open_events(self, offset):
        """Incremental tail of w18-events.jsonl from a byte offset."""
        try:
            import server as _server
            return _server.read_event_tail(self._open_event_path(), offset)
        except Exception:
            return offset, []

    def _open_guard(self, rec, tag):
        """Hold-marker guard under the shared lock before FQ/tap/tab/nav."""
        with _OPEN_GATE_LOCK:
            doc = self._read_hold_marker()
            if doc is not None or _HELD_PAGES:
                rec["ok"] = False
                rec["seen"] = False
                rec["verdict"] = "HOLD_REFUSED"
                rec["state"] = "HELD"
                rec["detail"] = ("valid hold marker exists; clear it "
                                 "explicitly after operator approval with: "
                                 "./pwn recover --clear-hold"
                                 if doc is not None else
                                 "in-process held page active")
                self.logline("OPEN-REFUSED %s tag=%s -- held page never "
                             "touched" % (rec["detail"], tag or "?"),
                             "OPEN", 0)
                return False
        return True

    async def bk_reload_page(self, tag=""):
        """Reload the unheld no-fake page in place via WebInspector eval.

        Proven Air second-load path (Auto2): location.reload() in the same
        Safari/WebContent fires FontFaceSet.then reliably where a cold page
        or a fresh HID navigation does not.  Hold marker is checked before
        the eval; callers only invoke this on an unheld no-fake page.
        """
        import json as _json
        rec = {"ok": False, "mode": "eval-reload", "tag": tag or "",
               "page_id": "", "detail": ""}
        with _OPEN_GATE_LOCK:
            if self._read_hold_marker() is not None or _HELD_PAGES:
                rec.update({"verdict": "HOLD_REFUSED",
                            "detail": "valid hold marker exists"})
                return rec
        page_id = ""
        try:
            tabs = await self._opened_tabs()
        except Exception:
            tabs = None
        if isinstance(tabs, list):
            for ent in tabs:
                if not isinstance(ent, dict):
                    continue
                pt = ent.get("page_type")
                if pt and pt != "web_page":
                    continue
                u = str(ent.get("url") or "")
                if tag and (("u=" + tag) in u or ("/r/" + tag) in u):
                    page_id = str(ent.get("page_id") or ent.get("page_key")
                                  or "")
                    break
            if not page_id:
                for ent in tabs:
                    if not isinstance(ent, dict):
                        continue
                    pt = ent.get("page_type")
                    u = str(ent.get("url") or "")
                    if ((not pt or pt == "web_page")
                            and u and not u.startswith("about:")):
                        page_id = str(ent.get("page_id")
                                      or ent.get("page_key") or "")
                        break
        if not page_id:
            page_id = "1"
        rec["page_id"] = page_id
        expr = ("(()=>{try{location.reload();return 'ok';}"
                "catch(e){return 'err:'+String(e);}})()")
        with _OPEN_GATE_LOCK:
            if self._read_hold_marker() is not None or _HELD_PAGES:
                rec.update({"verdict": "HOLD_REFUSED",
                            "detail": "hold marker appeared before reload"})
                return rec
        try:
            rc, out, err = await self._exec(
                self._pmd_webinspector("eval", page_id, expr, "10"), 25)
        except Exception as exc:
            rec["detail"] = repr(exc)[:160]
            self.logline("RELOAD eval error tag=%s %s"
                         % (tag or "?", rec["detail"]), "OPEN", 0)
            return rec
        rec["ok"] = (rc == 0)
        rec["rc"] = rc
        rec["detail"] = (out or err or "").strip()[:200]
        self.logline("RELOAD same-page eval page_id=%s tag=%s rc=%s %s"
                     % (page_id, tag or "?", rc, rec["detail"][:100]),
                     "OPEN", 0)
        return rec

    async def bk_open_url(self, url, run=None):
        """Gate-verdict-driven HID open of `url` in Safari (no WebDriver).

        State machine: IDLE (quiescence + held guard) -> ADDR_TAPPED ->
        typing -> COMMITTED (immediately before Return; no taps/typing during
        verification) -> VERIFYING -> VERIFIED / held registration.

        Verdicts:
          VERIFIED          server saw the matching-tag GET with matching
                            effective-param digest AND the page beaconed
          NO_NAV            zero device GET/beacons: bounded retry from IDLE
                            after resetting the URL bar
          NAV_NO_BEACON     server saw the document GET (or an in-flight hop)
                            but no beacon: fail closed, no retry in the same
                            Safari; next attempt requires verified FQ
          NAV_WRONG_TAG     a chain page/hop for another tag was seen
          NAV_WRONG_PARAMS  effective digest differs from the expected plan
          IN_FLIGHT         waiting bounded by verify_s, then decays to
                            NAV_NO_BEACON (a hung GET cannot block forever)
        """
        tag = tag_of_url(url)
        mode = (os.environ.get("W18_OPEN_MODE") or "hid").strip().lower()
        if mode not in ("hid", "paste", "auto"):
            mode = "hid"
        rec = {"ok": False, "mode": mode, "seen": None, "return_key": None,
               "detail": "", "url_len": len(url or ""), "tag": tag,
               "state": "IDLE", "verdict": "", "fq_required": False}
        if self._open_guard(rec, tag):
            pass
        else:
            return rec
        if getattr(self, "_needs_fq", False):
            rec.update({"ok": False, "verdict": "FQ_REQUIRED",
                        "fq_required": True, "state": "FQ_REQUIRED",
                        "detail": "previous open saw a document GET without "
                                  "a verified beacon; verified FQ required "
                                  "before another open in this Safari"})
            self.logline("OPEN-REFUSED FQ_REQUIRED tag=%s" % (tag,), "OPEN", 0)
            return rec
        try:
            import server as _server
            plan = _server.chain_plan_from_url(url)
            expected_digest = plan.get("digest") or ""
            rec["plan_digest"] = expected_digest
            rec["provenance"] = plan.get("provenance") or {}
        except Exception:
            expected_digest = ""
        # IDLE baseline BEFORE ensure_safari so session-restore activity that
        # fires during the relaunch/ensure is seen by the first attempt.
        idle_ev_off = self._open_event_offset()
        try:
            idle_b_off = os.path.getsize(self._beacons_path())
        except OSError:
            idle_b_off = 0
        try:
            await self.bk_ensure_safari()
        except Exception as exc:
            self.logline("SAFARI-ENSURE error: %r" % (exc,), "OPEN", 0)
        if not self._open_guard(rec, tag):
            return rec
        x = env_float("W18_HID_URLBAR_X", 0.5)
        y = env_float("W18_HID_URLBAR_Y", 0.94)
        taps = max(1, env_int("W18_HID_URLBAR_TAPS", 1))
        step_delay = max(0.0, env_float("W18_HID_STEP_DELAY", 0.5))
        text_chunk = env_int("W18_HID_TEXT_CHUNK", 24)
        if text_chunk < 0:
            text_chunk = 0
        chunk_delay = max(0.0, env_float("W18_HID_TEXT_CHUNK_DELAY", 0.15))
        backspaces = max(0, min(300, env_int("W18_HID_CLEAR_BACKSPACES", 0)))
        verify_s = max(0.0, env_float("W18_OPEN_VERIFY_S", 20.0))
        attempts = max(1, min(6, env_int("W18_OPEN_ATTEMPTS", 3)))
        env_pad = os.environ.get("W18_HID_PAD")

        def padded(u):
            u = u or ""
            if env_pad is not None:
                return u + env_pad
            return u + ("&_pad=0000000000000000" if "?" in u
                        else "?_pad=0000000000000000")

        typed = padded(url)
        steps = []

        # IDLE tab hygiene (single-tab, read-only opened-tabs when enabled).
        # Opt-in as before; clean_start owns mandatory hygiene for recovery.
        close_tab = (os.environ.get("W18_HID_CLOSE_TAB") or "0").strip().lower()
        if close_tab not in ("0", "false", "no", "off"):
            if not self._open_guard(rec, tag):
                return rec
            cx = env_float("W18_HID_CLOSE_TAB_X", 0.85)
            cy = env_float("W18_HID_CLOSE_TAB_Y", 0.918)
            sx = env_float("W18_HID_START_TAB_X", 0.795)
            sy = env_float("W18_HID_START_TAB_Y", 0.154)
            cdelay = max(0.0, env_float("W18_HID_CLOSE_TAB_DELAY", 1.5))
            sdelay = max(0.0, env_float("W18_HID_START_DELAY", 1.8))

            async def _opened_tabs():
                return await self._opened_tabs()

            def _has_chain_tab(tv):
                if not tv:
                    return False
                for ent in tv:
                    if not isinstance(ent, dict):
                        continue
                    pt = ent.get("page_type")
                    if pt and pt != "web_page":
                        continue
                    tu = str(ent.get("url") or "")
                    if tu and not tu.startswith("about:"):
                        return True
                return False

            async def _close_round(label):
                close_fail = ""
                for nm, hx, hy, delay in (
                        ("close-tab", cx, cy, cdelay),
                        ("start-page", sx, sy, sdelay)):
                    crc, cerr = 1, "no attempt"
                    for _try in range(3):
                        if not self._open_guard(rec, tag):
                            return "held"
                        crc, _co, cerr = await self._hid(
                            "tap", "--x", hx, "--y", hy)
                        if crc == 0:
                            break
                        await asyncio.sleep(0.5)
                    steps.append("%s %s tap rc=%s" % (label, nm, crc))
                    if crc != 0:
                        close_fail = "%s rc=%s %s" % (
                            nm, crc, (cerr or "").strip()[:100])
                        break
                    if delay:
                        await asyncio.sleep(delay)
                return close_fail

            tabs = None
            wait_s = max(0.0, env_float("W18_HID_TABS_WAIT", 8.0))
            deadline = time.time() + wait_s
            while True:
                tabs = await _opened_tabs()
                if tabs is not None or time.time() >= deadline:
                    break
                await asyncio.sleep(0.5)
            close_fail = ""
            if tabs is None:
                close_fail = await _close_round("fallback")
                rec["close_tab"] = True
            else:
                max_rounds = max(1, min(8, env_int(
                    "W18_HID_CLOSE_ROUNDS", 6)))
                rounds_done = 0
                for _round in range(max_rounds):
                    if not _has_chain_tab(tabs):
                        break
                    rounds_done += 1
                    close_fail = await _close_round(
                        "close-round-%d" % rounds_done)
                    if close_fail:
                        break
                    rdead = time.time() + max(
                        0.0, env_float("W18_HID_CLOSE_REFRESH_S", 5.0))
                    while True:
                        await asyncio.sleep(0.5)
                        tabs = await _opened_tabs()
                        if tabs is not None or time.time() >= rdead:
                            break
                rec["close_tab"] = True
                rec["close_tab_rounds"] = rounds_done
                steps.append("close-tab rounds=%d remaining=%s" % (
                    rounds_done, ",".join(
                        "%s:%s" % (e.get("name") or e.get("page_id") or "?",
                                   str(e.get("url") or "")[:80])
                        for e in (tabs or []) if isinstance(e, dict))))
            if close_fail == "held":
                return rec
            if close_fail:
                rec["detail"] = close_fail
                rec["verdict"] = "HID_FAIL"
                self.logline("OPEN retry close-tab failed: %s tag=%s"
                             % (close_fail, tag), "OPEN", 0)
                return rec
            await asyncio.sleep(step_delay)

        warm = (os.environ.get("W18_WARMUP_URL") or "").strip()
        if warm:
            if not self._open_guard(rec, tag):
                return rec
            try:
                # Warmup uses the same pre-commit HID typing sequence.
                wrec = await self._open_warmup(warm, x, y, taps,
                                               step_delay, backspaces,
                                               text_chunk, chunk_delay)
                rec["warm"] = wrec
                self.logline("WARMUP %s -> %s %s"
                             % (warm, wrec.get("detail") or "ok",
                                _stream.stamp()), "OPEN", 1)
                await asyncio.sleep(env_float("W18_WARMUP_WAIT", 20.0))
            except Exception as exc:
                rec["warm"] = {"url": warm, "detail": repr(exc)}
            if not self._open_guard(rec, tag):
                return rec
            # Warmup is part of IDLE quiescence: its own traffic is not the
            # target navigation, so advance the baseline past it.
            idle_ev_off = self._open_event_offset()
            try:
                idle_b_off = os.path.getsize(self._beacons_path())
            except OSError:
                idle_b_off = 0

        first_attempt = True

        async def focus_and_type(how, url_override=None):
            """ADDR_TAPPED -> typing only; never sends Return."""
            rec["state"] = "ADDR_TAPPED"
            for i in range(taps):
                if not self._open_guard(rec, tag):
                    return "held"
                rc, _o, err = await self._hid("tap", "--x", x, "--y", y)
                steps.append("tap%d rc=%s" % (i + 1, rc))
                if rc != 0:
                    return "tap%d rc=%s %s" % (i + 1, rc,
                                               err.strip()[:120])
                await asyncio.sleep(step_delay)
            rec["state"] = "TYPING"
            for i in range(backspaces):
                if not self._open_guard(rec, tag):
                    return "held"
                rc, _o, err = await self._hid(
                    "key", os.environ.get("W18_HID_BACKSPACE_KEY") or "42")
                if rc != 0:
                    steps.append("backspace rc=%s" % rc)
                    return "backspace%d rc=%s %s" % (i + 1, rc,
                                                     err.strip()[:120])
            steps.append("backspace x%d" % backspaces)
            typed_use = padded(url_override or url)
            if how == "paste":
                if not self._open_guard(rec, tag):
                    return "held"
                rc, _o, err = await self._exec(
                    self._pmd("developer", "core-device", "copy",
                              (url_override or url)), 30)
                steps.append("pasteboard rc=%s" % rc)
                if rc != 0:
                    return "pasteboard rc=%s %s" % (rc, err.strip()[:120])
                hold = env_int("W18_HID_LONGPRESS_MS", 800)
                if not self._open_guard(rec, tag):
                    return "held"
                rc, _o, err = await self._hid(
                    "multitouch", "--points", "1:%s:%s" % (x, y),
                    "--hold-ms", hold)
                steps.append("longpress rc=%s" % rc)
                if rc != 0:
                    return "longpress rc=%s %s" % (rc, err.strip()[:120])
                await asyncio.sleep(step_delay)
                if not self._open_guard(rec, tag):
                    return "held"
                rc, _o, err = await self._hid(
                    "tap", "--x", env_float("W18_HID_PASTE_X", 0.5),
                    "--y", env_float("W18_HID_PASTE_Y", 0.86))
                steps.append("paste-tap rc=%s" % rc)
                if rc != 0:
                    return "paste-tap rc=%s %s" % (rc, err.strip()[:120])
            else:
                # Colon-safe typing: each colon is a shifted-semicolon key
                # sent through universal-hid-service type, which establishes
                # the Shift modifier in its own report on iOS 27.
                parts = typed_use.split(":")
                rc, err, nchunks = 0, "", 0
                for _pi, _part in enumerate(parts):
                    if _pi > 0:
                        if not self._open_guard(rec, tag):
                            return "held"
                        rc, _o, err = await self._hid("key", "51", "--shift")
                        if rc != 0:
                            break
                        if chunk_delay:
                            await asyncio.sleep(chunk_delay)
                    if _part:
                        if text_chunk > 0:
                            pieces = [_part[_off:_off + text_chunk]
                                      for _off in range(0, len(_part),
                                                        text_chunk)]
                        else:
                            pieces = [_part]
                        for _piece in pieces:
                            if not self._open_guard(rec, tag):
                                return "held"
                            rc, _o, err = await self._hid("text", _piece)
                            nchunks += 1
                            if rc != 0:
                                break
                            if chunk_delay:
                                await asyncio.sleep(chunk_delay)
                        if rc != 0:
                            break
                steps.append("text rc=%s len=%d colons=%d chunks=%d"
                             % (rc, len(typed_use), len(parts) - 1,
                                nchunks))
                if rc != 0:
                    return "text rc=%s %s" % (rc, (err or "").strip()[:120])
            await asyncio.sleep(step_delay)
            return ""

        async def commit_return():
            """COMMITTED immediately before Return; no taps/typing after."""
            if not self._open_guard(rec, tag):
                return "held", None
            rec["state"] = "COMMITTED"
            rec["committed_at"] = round(time.time(), 3)
            key, krc, kerr = await self._hid_key_first(
                return_key_candidates())
            steps.append("return key=%s rc=%s" % (key, krc))
            rec["return_key"] = key
            if key is None:
                return "return rc=%s %s" % (
                    krc, (kerr or "").strip()[:120]), None
            return "", key

        modes = (["paste"] if mode == "paste"
                 else (["hid", "paste"] if mode == "auto" else ["hid"]))
        fail_closed = False
        for how in modes:
            tries = attempts if how == "hid" else 1
            for attempt in range(1, tries + 1):
                rec["mode"] = how
                rec["attempt"] = attempt
                rec["seen"] = None
                rec["state"] = "IDLE"
                if not self._open_guard(rec, tag):
                    fail_closed = True
                    break
                # IDLE quiescence: capture offsets before any tap/type/Return.
                if first_attempt:
                    ev_off, b_off = idle_ev_off, idle_b_off
                    first_attempt = False
                else:
                    ev_off = self._open_event_offset()
                    try:
                        b_off = os.path.getsize(self._beacons_path())
                    except OSError:
                        b_off = 0
                detail = await focus_and_type(how)
                if detail == "held":
                    fail_closed = True
                    break
                rec["detail"] = detail
                if detail:
                    rec["verdict"] = "NO_NAV"
                    self.logline("OPEN retry %s %d/%d: HID type failed "
                                 "tag=%s: %s" % (how, attempt, tries, tag,
                                                 detail), "OPEN", 0)
                    continue
                # IDLE quiescence: no chain GET may appear between the IDLE
                # baseline and COMMITTED (restored old tab / chain hop);
                # fail closed instead of typing/navigating over it.  Only
                # chain-relevant GETs count: unrelated device requests
                # (/, /params, /live/stream, assets, HEAD) that the server
                # logs during IDLE must not abort the open.
                _pre_off, pre_rows = self._read_open_events(ev_off)
                chain_pre = idle_chain_rows(pre_rows)
                if chain_pre:
                    tags_pre = [open_row_tag(r) for r in chain_pre]
                    # A restored old-tag tab that starts loading after FQ is
                    # residue from the previous renderer: the address bar is
                    # already focused with the NEW url typed, so Return will
                    # navigate that active tab to the target (and stop the old
                    # page).  Ignore pre-commit foreign rows and advance the
                    # event baseline past them; same/unknown-tag chain
                    # activity still fails closed.
                    only_foreign_old = all(
                        t and t != tag for t in tags_pre) and not any(
                        str(r.get("path") or "").startswith("/r/")
                        for r in chain_pre)
                    if only_foreign_old:
                        old_tags = sorted(set(tags_pre))
                        rec["ignored_idle_tags"] = old_tags
                        ev_off = _pre_off
                        self.logline("OPEN IDLE restored-residue ignored "
                                     "tags=%s target=%s -- committing new URL"
                                     % (",".join(old_tags), tag or "?"),
                                     "OPEN", 1)
                    else:
                        foreign = any(t not in ("", tag) for t in tags_pre)
                        rec["verdict"] = ("NAV_WRONG_TAG" if foreign
                                          else "NAV_NO_BEACON")
                        rec["state"] = rec["verdict"]
                        rec["seen"] = False
                        rec["fq_required"] = True
                        self._needs_fq = True
                        rec["idle_chain"] = [
                            "%s %s" % (str(r.get("method") or "GET"),
                                       str(r.get("path") or "")[:100])
                            for r in chain_pre]
                        rec["detail"] = ("chain GET appeared during IDLE "
                                         "before commit (restored activity)")
                        fail_closed = True
                        break
                detail, _key = await commit_return()
                if detail == "held":
                    fail_closed = True
                    break
                if detail:
                    rec["detail"] = detail
                    rec["verdict"] = "NO_NAV"
                    self.logline("OPEN retry %s %d/%d: Return not accepted "
                                 "tag=%s: %s" % (how, attempt, tries, tag,
                                                 detail), "OPEN", 0)
                    continue
                # VERIFYING: no HID taps/typing from here until verdict.
                rec["state"] = "VERIFYING"
                t0 = time.time()
                rows = []
                verdict = "IN_FLIGHT"
                cur_off = ev_off
                while True:
                    if not self._open_guard(rec, tag):
                        fail_closed = True
                        break
                    cur_off, new_rows = self._read_open_events(cur_off)
                    if new_rows:
                        rows.extend(new_rows)
                    beacon_seen = bool(tag and self._tag_seen(tag, b_off))
                    elapsed = time.time() - t0
                    # Had a real event file/rows? If rows exist we require
                    # the document GET evidence; an empty/missing file keeps
                    # the beacon-only fallback for legacy/offline stubs.
                    had_ev = bool(rows) or bool(
                        self._open_event_offset() > ev_off)
                    verdict = open_gate_verdict(
                        rows, tag, expected_digest, beacon_seen, elapsed,
                        verify_s, had_event_file=had_ev)
                    if verdict in ("NAV_WRONG_TAG", "NAV_WRONG_PARAMS"):
                        break
                    if verdict == "VERIFIED":
                        rec["seen"] = True
                        break
                    if elapsed >= verify_s:
                        break
                    await asyncio.sleep(0.05)
                if fail_closed:
                    break
                rec["verdict"] = verdict
                rec["state"] = verdict
                if verdict == "VERIFIED":
                    rec["ok"] = True
                    rec["seen"] = True
                    rec["state"] = "VERIFIED"
                    rec["held_registered"] = True
                    rec["epoch"] = getattr(self, "_last_epoch", None)
                    with _OPEN_GATE_LOCK:
                        self._open_held_tag = tag
                    self.logline("OPEN-GATE VERIFIED tag=%s attempt=%d "
                                 "digest=%s" % (tag, attempt,
                                                expected_digest[:12]),
                                 "OPEN", 1)
                    break
                if verdict == "NO_NAV":
                    rec["seen"] = False
                    self.logline("OPEN retry %s %d/%d: NO_NAV for tag=%s "
                                 "(zero device GET/beacons) -- reset URL "
                                 "bar" % (how, attempt, tries, tag),
                                 "OPEN", 0)
                    # bounded retry from IDLE after resetting the URL bar
                    continue
                # Any document/hop evidence without matching verified proof:
                # fail closed, no retry in this Safari; next requires FQ.
                rec["seen"] = False
                self._needs_fq = True
                rec["fq_required"] = True
                if verdict == "IN_FLIGHT":
                    rec["verdict"] = "NAV_NO_BEACON"
                if rec["verdict"] in ("NAV_NO_BEACON", "NAV_WRONG_TAG",
                                      "NAV_WRONG_PARAMS"):
                    self.logline("OPEN-GATE %s tag=%s (fail closed; no "
                                 "retry in same Safari; verified FQ "
                                 "required)" % (rec["verdict"], tag),
                                 "OPEN", 0)
                fail_closed = True
                break
            if rec["ok"] or fail_closed:
                break
        if not rec.get("verdict"):
            rec["verdict"] = "NO_NAV" if not rec.get("seen") else "VERIFIED"
        self.logline(
            "OPEN mode=%s ok=%s seen=%s verdict=%s key=%s tag=%s len=%d "
            "url=%s %s"
            % (rec["mode"], rec["ok"], rec["seen"], rec.get("verdict"),
               rec["return_key"], tag, rec["url_len"], url,
               rec["detail"] or "ok"), "OPEN", 0)
        if run:
            try:
                os.makedirs(run, exist_ok=True)
                with open(os.path.join(run, "open.log"), "a",
                          encoding="utf-8") as fh:
                    fh.write("%s %s\n" % (_stream.stamp(), json.dumps(
                        dict(rec, steps=steps), sort_keys=True)))
            except OSError:
                pass
        return rec

    async def _open_warmup(self, warm, x, y, taps, step_delay,
                           backspaces, text_chunk, chunk_delay):
        """Warmup URL through the same HID typing sequence (pre-commit)."""
        rec = {"url": warm, "detail": ""}
        for i in range(taps):
            rc, _o, err = await self._hid("tap", "--x", x, "--y", y)
            if rc != 0:
                rec["detail"] = "tap%d rc=%s %s" % (i + 1, rc, err[:100])
                return rec
            await asyncio.sleep(step_delay)
        typed = warm
        parts = typed.split(":")
        rc, err = 0, ""
        for pi, part in enumerate(parts):
            if pi > 0:
                rc, _o, err = await self._hid("key", "51", "--shift")
                if rc != 0:
                    break
                if chunk_delay:
                    await asyncio.sleep(chunk_delay)
            if part:
                pieces = ([part[o:o + text_chunk]
                           for o in range(0, len(part), text_chunk)]
                          if text_chunk > 0 else [part])
                for piece in pieces:
                    rc, _o, err = await self._hid("text", piece)
                    if rc != 0:
                        break
                    if chunk_delay:
                        await asyncio.sleep(chunk_delay)
                if rc != 0:
                    break
        if rc != 0:
            rec["detail"] = "text rc=%s %s" % (rc, err[:100])
            return rec
        key, krc, kerr = await self._hid_key_first(return_key_candidates())
        rec["return_key"] = key
        if key is None:
            rec["detail"] = "return rc=%s %s" % (krc, kerr[:100])
        return rec

    async def bk_lockstate(self):
        """The device lock state (CoreDevice, read-only): raw text."""
        rc, out, err = await self._exec(
            self._pmd("developer", "core-device", "get-lockstate"), 30)
        return (out or err or "").strip()

    async def bk_power_assert(self, seconds=None):
        """Hold a PreventUserIdleSystemSleep assertion; returns its pid (0 = no).

        The subprocess IS the assertion, so it is kept (self._power) and
        released by bk_power_release(); a hold longer than the timeout re-arms.
        """
        if seconds is None:
            seconds = env_int("W18_POWER_ASSERT_S", 86400)
        await self.bk_power_release()
        atype = (os.environ.get("W18_POWER_ASSERT_TYPE")
                 or "PreventUserIdleSystemSleep")
        name = os.environ.get("W18_POWER_ASSERT_NAME") or "w18-air-awake"
        argv = self._pmd(
            "power-assertion", "--udid", self.cfg.udid, atype, name,
            str(int(seconds)))
        try:
            p = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL)
        except OSError as exc:
            self.logline("POWER-ASSERT failed: %r" % (exc,), "POWER", 0)
            return 0
        self._power = p
        await asyncio.sleep(0.5)
        if p.returncode is not None:
            self.logline("POWER-ASSERT exited rc=%s (not held)"
                         % p.returncode, "POWER", 0)
            self._power = None
            return 0
        self.logline("POWER-ASSERT pid=%d timeout=%ss type=%s"
                     % (p.pid, int(seconds), atype), "POWER", 1)
        return p.pid

    async def bk_power_release(self):
        """Stop the power assertion this instance started (bounded)."""
        p, self._power = self._power, None
        if p is None:
            return
        if p.returncode is None:
            try:
                p.terminate()
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(p.wait(), 5)
        except asyncio.TimeoutError:
            try:
                p.kill()
                await p.wait()
            except Exception:
                pass
        self.logline("POWER-RELEASE", "POWER", 1)

    async def bk_park(self):
        """Force-quit Safari + WebContent, no relaunch (failed-roll cleanup).

        The automation path parks by navigating to about:blank and closing the
        session; with no session the only non-automation park is the same DVT
        kill bk_fresh already uses -- minus the relaunch, so nothing restores
        the dead tab.
        """
        rc1, _o, _e = await self._exec(
            self._pmd("developer", "dvt", "pkill", "--bundle",
                      "com.apple.mobilesafari"), 60)
        rc2, _o, _e = await self._exec(
            self._pmd("developer", "dvt", "pkill", "WebContent"), 60)
        self.logline("PARK safari_rc=%s wc_rc=%s" % (rc1, rc2), "PARK", 1)
        return {"safari": rc1, "webcontent": rc2}

    async def bk_run_roll(self, tag, url, run):
        """One roll, in-process: `await arroll.main(...)`, run.log teed."""
        import arroll                       # lazy: needs W18_BEACONS/W18_PORT
        rl = open(os.path.join(run, "run.log"), "a", encoding="utf-8")
        tee = _stream.RollTee(rl, self.sink, threading.main_thread())
        old = sys.stdout
        try:
            sys.stdout = tee
            # Policy 2026-12-17: on a successful full-chain landing the hold
            # runs INDEFINITELY -- only the renderer dying or the operator
            # killing the pwn ends it (the hold probes + drv/cap ARE the
            # observability; nc120a's fixed windows silently ended it).
            # Failed rolls never reach the hold branch, so the big default is
            # invisible to them.  W18_HOLD_S bounds a hold on purpose.
            try:
                hold_s = max(60.0, float(os.environ.get("W18_HOLD_S")
                                        or HOLD_DEFAULT_S))
            except ValueError:
                hold_s = float(HOLD_DEFAULT_S)
            # RESEARCH.md §4.4.1: explicit run-dir pass-through so
            # arroll's eval_dir() lands the eval socket in THIS run's dir even
            # when the beacon file was overridden.  Restored afterwards so the
            # variable cannot leak into a later roll in the same process.
            old_run_dir = os.environ.get("W18_RUN_DIR")
            os.environ["W18_RUN_DIR"] = run
            # arroll's cap_s is the whole-roll wall cap (arroll.py:597).  The
            # page has no self-retry reload any more: a no-fake/done failure
            # ends this attempt and the supervisor retries with a fresh tag.
            # W18_CAP_S overrides the default 560.
            cap_s = env_int("W18_CAP_S", 560)
            try:
                try:
                    import server as _server
                    plan = _server.chain_plan_from_url(url)
                except Exception:
                    plan = None
                rc = await arroll.main(
                    self.cfg.udid, tag, url, hold_s, 180, cap_s,
                    automation=bool(getattr(self.cfg, "w18_automation", True)),
                    bk=self, plan=plan)
            finally:
                if old_run_dir is None:
                    os.environ.pop("W18_RUN_DIR", None)
                else:
                    os.environ["W18_RUN_DIR"] = old_run_dir
        finally:
            sys.stdout = old
            try:
                rl.close()
            except Exception:
                pass
        return rc

    def bk_status(self, tag, out_path):
        """status.json == the bytes `curl .../status?json=1&tag=<tag>` served."""
        srv = self.server
        grab = DocGrab()
        try:
            srv.Handler._run(grab, tag)
        except Exception as exc:            # never leave a half-written file
            body = json.dumps({"ok": False, "error": repr(exc)[:200]},
                              separators=(",", ":")).encode("utf-8")
            grab.body = body
        with open(out_path, "wb") as fh:
            fh.write(grab.body)
        return out_path

    async def bk_acquire(self):
        return 0

    async def bk_release(self):
        return 0
