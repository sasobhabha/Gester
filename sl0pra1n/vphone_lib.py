#!/usr/bin/env python3
# I seek to cure what's deep inside, frightened of this thing that I've become.
"""vphone_lib.py -- the vPhone transport for the campaign backend.

Everything that talks to a VM lives here: the vphone-launchpad-cli RPCs, the
wshub operator protocol, and the beacon stream (a local file, or a remote
`ssh HOST tail -f`).  The campaign loop never imports any of it: the backend
calls the verbs at the bottom, vphone-driver.py and vphone-ws.py import the
rest.

Why a hand-rolled WebSocket client: this checkout ships no third-party
dependencies (server.py is stdlib only) and the only thing needed here is a
text client for wshub's operator protocol.  The page keeps its own socket;
this one only queues, shows and reads back.

Verbs (used by the vPhone backend):

    python3 vphone_lib.py boot
    python3 vphone_lib.py info
    python3 vphone_lib.py wc
    python3 vphone_lib.py crash
    python3 vphone_lib.py fresh --tag c8a --run <run-dir> --log <loop-log>
    python3 vphone_lib.py selftest
"""
from __future__ import annotations

import argparse
import atexit
import base64
import hashlib
import json
import os
import re
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

SAFARI = "com.apple.mobilesafari"
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SSH_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=8")
LOCAL_HOSTS = ("", "local", "localhost", "127.0.0.1")


# --------------------------------------------------------------------- config
def env(name, default=""):
    v = os.environ.get(name)
    return v if v not in (None, "") else default


def cfg_ssh():
    return env("W18_VPHONE_SSH", "localhost")


def cfg_vm():
    return env("W18_VPHONE_VM", "Lemon")


def cfg_cli():
    return env("W18_VPHONE_CLI",
               "/Applications/vphone-launchpad.app/Contents/MacOS/vphone-launchpad-cli")


def cfg_serve():
    return env("W18_VPHONE_SERVE", "shunt")


def cfg_hub():
    hub = env("W18_VPHONE_HUB")
    if hub:
        return hub
    ssh = cfg_ssh()
    host = "127.0.0.1" if ssh in LOCAL_HOSTS else ssh
    return "ws://%s:8091/" % host


def cfg_beacon():
    spec = env("W18_VPHONE_BEACON")
    if spec:
        return spec
    ssh = cfg_ssh()
    if cfg_serve() == "repo":
        root = os.path.dirname(os.path.abspath(__file__))
        return "file:" + env("W18_BEACONS", os.path.join(root, "data", "beacons.log"))
    if ssh in LOCAL_HOSTS:
        return "file:" + os.path.expanduser("~/p4-beacon.log")
    return "ssh:%s:p4-beacon.log" % ssh


def cfg_wslog():
    spec = env("W18_VPHONE_WSLOG")
    if spec:
        return spec
    ssh = cfg_ssh()
    if ssh in LOCAL_HOSTS:
        return "file:" + os.path.expanduser("~/w18-ws.log")
    return "ssh:%s:w18-ws.log" % ssh


# ------------------------------------------------------------------- process
def _ssh_argv(host, argv):
    """One ssh command with every argv element shell-quoted for the far side.

    ssh joins its arguments with spaces and hands the result to the remote
    shell, so a JSON payload containing & or ? would be eaten without this.
    """
    return ["ssh", *SSH_OPTS, host, " ".join(shlex.quote(a) for a in argv)]


def run(argv, timeout=120):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except Exception as exc:                                  # noqa: BLE001
        return "", "exc:%r" % (exc,), -1


def ssh_run(host, argv, timeout=120):
    return run(_ssh_argv(host, argv), timeout)


def nowiso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------- one-writer VM lock
# The Air serialises itself: one phone, one driver, and the pwn's fresh-renderer
# step is the only thing that force-quits Safari.  The vPhone has none of that --
# vphone-driver.py reaches the VM over ssh, so a second process (or a second
# agent) can open a page on the same VM while the first is mid-roll, and ITS
# fresh-renderer kills the first one's renderer.  That is not hypothetical: on
# 2026-12-15 two drivers shared Guava, the loser's roll died 3.5 min into its
# pool build, and the roll it was hunting a crash with was void.
#
# The lock lives on the VM HOST, not in this checkout: mkdir is atomic there, and
# two drivers may legitimately run on two different machines.  The owner line
# names host/pid/tag so the refusal can say who to wait for.
LOCK_ROOT = "/var/tmp/w18-vphone-locks"


class VmLocked(Exception):
    """The per-VM one-writer lock is held by somebody else."""

    def __init__(self, vm, holder):
        self.vm, self.holder = vm, holder
        super().__init__("%s is held by %s" % (vm, holder or "another driver"))


def _lock_sh(ssh, cmd, timeout=30):
    if ssh in LOCAL_HOSTS:
        return run(["/bin/sh", "-c", cmd], timeout)
    return ssh_run(ssh, ["/bin/sh", "-c", cmd], timeout)


def lock_acquire(vm, tag, ssh=None, steal=False):
    """Take the per-VM lock on the VM host; return a release callable.

    `steal` is for a lock whose driver is provably gone (the owner line carries
    the pid and host, but a foreign host's pid cannot be checked from here, so
    stealing is an explicit act, never automatic).
    """
    ssh = cfg_ssh() if ssh is None else ssh
    path = "%s/%s.lock" % (LOCK_ROOT, vm)
    q = shlex.quote
    _lock_sh(ssh, "mkdir -p %s" % q(LOCK_ROOT))
    out, _err, rc = _lock_sh(ssh, "mkdir %s 2>/dev/null" % q(path))
    held = ""
    if rc != 0:
        held = _lock_sh(ssh, "cat %s/owner 2>/dev/null" % q(path))[0].strip()
        if not steal:
            raise VmLocked(vm, held)
        _lock_sh(ssh, "rm -rf %s" % q(path))
        _lock_sh(ssh, "mkdir %s" % q(path))
        held = "stolen from " + (held or "unknown owner")
    owner = "%s pid=%d host=%s tag=%s%s" % (
        nowiso(), os.getpid(), socket.gethostname(), tag,
        (" (%s)" % held) if held else "")
    _lock_sh(ssh, "printf %s > %s/owner" % (q(owner), q(path)))

    def release(*_a):
        _lock_sh(ssh, "rm -rf %s" % q(path), timeout=20)

    atexit.register(release)
    return release


# -------------------------------------------------------------------- the VM
class Vm:
    """vphone-launchpad-cli, locally or over ssh (the CLI runs on the Mac)."""

    def __init__(self, name=None, ssh=None, cli=None):
        self.name = name or cfg_vm()
        self.ssh = cfg_ssh() if ssh is None else ssh
        self.cli = cli or cfg_cli()

    def local(self):
        return self.ssh in LOCAL_HOSTS

    def cli_run(self, args, timeout=120):
        argv = [self.cli] + list(args)
        if not self.local():
            argv = _ssh_argv(self.ssh, argv)
        return run(argv, timeout)

    def rpc_outer(self, method, params=None, timeout=120):
        body = json.dumps(params if params is not None else {}, separators=(",", ":"))
        out, err, rc = self.cli_run(["guest", "rpc", self.name, method, body], timeout)
        try:
            outer = json.loads(out)
        except Exception:                                     # noqa: BLE001
            return None, (err or out).strip()[:300], rc
        return outer, err.strip()[:300], rc

    def rpc(self, method, params=None, timeout=120):
        outer, _err, _rc = self.rpc_outer(method, params, timeout)
        if isinstance(outer, dict) and outer.get("ok") is True:
            return outer.get("result")
        return None

    # -- read-only -----------------------------------------------------------
    def info(self, timeout=60):
        return self.rpc("device.info", {}, timeout)

    def boot_id(self, timeout=60):
        r = self.info(timeout)
        return (r or {}).get("boot_session_uuid") or ""

    def procs(self, timeout=60):
        """processes.list, or None when the RPC itself failed.

        None and [] must stay distinguishable: an empty list is a real
        measurement (no WebContent), a failed RPC is not.
        """
        r = self.rpc("processes.list", {}, timeout)
        if not isinstance(r, dict):
            return None
        return r.get("processes") or []

    def crash(self, timeout=60):
        return self.rpc("logs.crashes", {}, timeout)

    # -- actions -------------------------------------------------------------
    def unlock(self, timeout=60):
        return self.rpc("screen.unlock", {}, timeout)

    def open_url(self, url, timeout=90):
        return self.rpc("apps.open_url", {"url": url}, timeout)

    def terminate(self, bundle, timeout=60):
        return self.rpc("apps.terminate", {"bundle_id": bundle}, timeout)

    def launch(self, bundle, url=None, timeout=90):
        params = {"bundle_id": bundle}
        if url:
            params["url"] = url
        return self.rpc("apps.launch", params, timeout)


def safari_pid(procs):
    for p in procs or []:
        ex = str(p.get("executable") or "")
        if ex.endswith("/MobileSafari"):
            return int(p.get("pid") or 0)
    return 0


def wc_pids(procs):
    out = []
    for p in procs or []:
        if "WebContent" in str(p.get("executable") or "") and p.get("pid") is not None:
            out.append(int(p["pid"]))
    return out


def _write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def fresh(tag, rundir, logpath="", vm=None):
    """Replace the renderer: terminate + relaunch MobileSafari, record pids.

    The vphone twin of campaign8.sh's fresh_safari(): the same per-roll files
    (saf-pre.txt, saf-new.txt, wc-pre.txt) and the same FQ/RELAUNCH lines in
    the loop log, so c8classify.py reads the roll without knowing the
    transport.  Returns 0 when the RPCs worked, 2 when they did not.
    """
    vm = vm or Vm()
    os.makedirs(rundir, exist_ok=True)

    def log(msg):
        if logpath:
            try:
                with open(logpath, "a", encoding="utf-8") as fh:
                    fh.write(msg + "\n")
            except OSError:
                pass

    procs = vm.procs()
    if procs is None:
        log("FQ %s RPC-FAIL processes.list (cannot verify a fresh renderer) %s"
            % (tag, nowiso()))
        return 2
    sp = safari_pid(procs)
    wp = wc_pids(procs)
    _write(os.path.join(rundir, "saf-pre.txt"), str(sp or 0))
    _write(os.path.join(rundir, "wc-pre.txt"),
           json.dumps([{"pid": p} for p in wp]) + "\n")
    log("FQ %s safari_pre=[%s] wc_pre=[%s] %s"
        % (tag, sp or "?", ",".join(str(p) for p in wp), nowiso()))

    vm.terminate(SAFARI)
    waited, s, w = 0, 1, 1
    while waited < 25:
        procs = vm.procs()
        if procs is not None:
            s, w = safari_pid(procs), len(wc_pids(procs))
            if s == 0 and w == 0:
                break
        time.sleep(1)
        waited += 1
    log("FQ-DONE %s wait=%ss safari=%s wc=%s %s"
        % (tag, waited, s or "?", w, nowiso()))

    rc = 0 if vm.launch(SAFARI) else 1
    waited, s = 0, 0
    while waited < 25:
        procs = vm.procs()
        if procs is not None:
            s = safari_pid(procs)
            if s:
                break
        time.sleep(1)
        waited += 1
    _write(os.path.join(rundir, "saf-new.txt"), str(s or ""))
    log("RELAUNCH %s rc=%s safari_new=[%s] wait=%ss %s"
        % (tag, rc, s or "?", waited, nowiso()))
    return 0


# --------------------------------------------------------------- web sockets
def ws_frame(payload, opcode=0x1):
    """One masked client frame (RFC 6455 5.2).  Split out so selftest can
    check the header arithmetic without a socket."""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    head = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head.append(0x80 | n)
    elif n < 65536:
        head.append(0x80 | 126)
        head += struct.pack("!H", n)
    else:
        head.append(0x80 | 127)
        head += struct.pack("!Q", n)
    mask = os.urandom(4)
    head += mask
    return bytes(head) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class WSClient:
    """Minimal blocking text client.  Only what wshub's operator socket needs."""

    def __init__(self, url, timeout=10.0):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "ws":
            raise ValueError("only ws:// is supported (got %r)" % url)
        host = parts.hostname or "127.0.0.1"
        port = parts.port or 80
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        req = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
               "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n" % (path, host, port, key))
        self.sock.sendall(req.encode("ascii"))
        self._buf = b""
        head = self._read_until(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0]
        if b" 101 " not in status:
            raise IOError("websocket handshake refused: %r" % status[:160])
        accept = base64.b64encode(
            hashlib.sha1((key + _GUID).encode("ascii")).digest())
        if accept not in head:
            raise IOError("websocket accept mismatch")

    def _read_until(self, sep):
        data = b""
        while sep not in data:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise IOError("closed during handshake")
            data += chunk
        head, self._buf = data.split(sep, 1)
        return head

    def _read_exact(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("socket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_text(self, text):
        self.sock.sendall(ws_frame(text, 0x1))

    def recv_text(self, timeout=6.0):
        """Next text message.  Answers pings; EOFError on close."""
        deadline = time.time() + timeout
        while True:
            left = max(0.05, deadline - time.time())
            self.sock.settimeout(left)
            b1, b2 = self._read_exact(2)
            op = b1 & 0x0F
            masked = b2 & 0x80
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            data = self._read_exact(n) if n else b""
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x8:
                raise EOFError("websocket closed")
            if op == 0x9:
                self.sock.sendall(ws_frame(data, 0xA))
                continue
            if op == 0xA:
                continue
            if op in (0x1, 0x2, 0x0):
                return data.decode("utf-8", "replace")
            # unknown opcode: skip it

    def close(self):
        try:
            self.sock.sendall(ws_frame(b"", 0x8))
        except Exception:                                     # noqa: BLE001
            pass
        try:
            self.sock.close()
        except Exception:                                     # noqa: BLE001
            pass


class Hub:
    """wshub operator protocol: show / queue_clear / queue_add / seal."""

    def __init__(self, url=None):
        self.url = url or cfg_hub()

    def op(self, messages, settle=0.7, timeout=8.0):
        """Send operator messages, collect every note that comes back.

        A connect failure returns no notes rather than raising: every caller
        treats "no answer" as "do not touch the queue", which is the safe
        default.
        """
        notes = []
        try:
            ws = WSClient(self.url, timeout=min(10.0, timeout))
        except Exception:                                     # noqa: BLE001
            return notes
        try:
            ws.send_text(json.dumps({"type": "operator"}))
            for m in messages:
                ws.send_text(m if isinstance(m, str) else json.dumps(m))
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    notes.append(ws.recv_text(max(0.1, min(settle, deadline - time.time()))))
                except (socket.timeout, TimeoutError):
                    break
                except EOFError:
                    break
        finally:
            ws.close()
        return notes

    def show(self):
        return [d for d in parse_notes(self.op([{"type": "show"}]))
                if d.get("what") == "queue"]

    def for_tag(self):
        """The hub's --for-tag, read back from its own show note."""
        for d in self.show():
            m = re.search(r"for-tag=(?:'([^']*)'|\"([^\"]*)\")", str(d.get("detail")))
            if m:
                return m.group(1) if m.group(1) is not None else m.group(2)
        return None

    def seal(self, tag, cmds):
        """Clear, add and seal a queue -- but only for a hub that serves TAG.

        queue_clear is GLOBAL on the hub (it is not tag-scoped), so a sweep
        must never clear a queue staged for another tag.  The hub's own show
        note carries --for-tag, and that is the guard.  Anything short of a
        positive match refuses: no answer, no for-tag, another tag, or an
        unfiltered hub (unless W18_VPHONE_HUB_ANY=1 says it is ours alone).
        """
        notes = [d for d in parse_notes(self.op([{"type": "show"}], settle=1.0))
                 if d.get("what") == "queue"]
        if not notes:
            return False, "hub did not answer show; refusing to touch the queue"
        m = re.search(r"for-tag=(?:'([^']*)'|\"([^\"]*)\")", str(notes[0].get("detail")))
        if not m:
            return False, "hub show did not report for-tag; refusing"
        ft = m.group(1) if m.group(1) is not None else m.group(2)
        if ft == "":
            if os.environ.get("W18_VPHONE_HUB_ANY") != "1":
                return False, ("hub has no --for-tag; refusing to clear a shared "
                               "queue (set W18_VPHONE_HUB_ANY=1 if this hub is only ours)")
        elif ft != tag:
            return False, "hub --for-tag=%r refuses a queue for %r" % (ft, tag)
        cmds = list(cmds)[:24]
        self.op([{"type": "queue_clear"},
                 {"type": "queue_add", "cmds": cmds},
                 {"type": "seal"}], settle=0.8)
        return True, "sealed n=%d for-tag=%r" % (len(cmds), ft or "")


def parse_notes(raw):
    out = []
    for n in raw:
        try:
            d = json.loads(n)
        except Exception:                                     # noqa: BLE001
            continue
        if isinstance(d, dict) and d.get("type") == "note":
            out.append(d)
    return out


# ---------------------------------------------------------------- beacon tail
class Tail:
    """Follow a beacon log: `file:/path` or `ssh:host:/path`.

    The offset is taken at start() and the reader is started from it, so a
    caller that starts the tail BEFORE the navigation cannot miss a beacon
    that lands in between.
    """

    def __init__(self, spec):
        self.spec = spec
        self.kind, self.host, self.path = parse_spec(spec)
        self.offset = 0
        self._fh = None
        self._proc = None
        self._q = []
        self._lock = threading.Lock()

    def start(self, pos="end"):
        if self.kind == "file":
            self._fh = open(self.path, "rb")
            if pos == "end":
                self._fh.seek(0, 2)
            self.offset = self._fh.tell()
            return self.offset
        out, err, rc = ssh_run(self.host, ["wc", "-c", self.path], timeout=20)
        if rc != 0:
            raise IOError("cannot size %s:%s: %s" % (self.host, self.path, err.strip()[:160]))
        try:
            self.offset = int(out.split()[0])
        except Exception:                                     # noqa: BLE001
            raise IOError("cannot parse wc -c output: %r" % out[:120])
        start_at = 1 if pos == "start" else self.offset + 1
        argv = _ssh_argv(self.host, ["tail", "-c", "+%d" % start_at, "-f", self.path])
        self._proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True, bufsize=1)
        threading.Thread(target=self._pump, daemon=True).start()
        return self.offset

    def _pump(self):
        try:
            for line in self._proc.stdout:
                with self._lock:
                    self._q.append(line)
        except Exception:                                     # noqa: BLE001
            pass

    def read(self):
        """Everything appended since the last read, as text."""
        if self.kind == "file":
            if self._fh is None:
                return ""
            # A truncated/replaced file restarts at 0; keep it simple and
            # re-seek rather than silently returning nothing.
            try:
                size = os.path.getsize(self.path)
            except OSError:
                return ""
            if size < self.offset:
                self._fh.seek(0)
                self.offset = 0
            self._fh.seek(self.offset)
            data = self._fh.read()
            self.offset += len(data)
            return data.decode("utf-8", "replace")
        with self._lock:
            chunk, self._q = "".join(self._q), []
        return chunk

    def stop(self):
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        if self._proc is not None:
            try:
                self._proc.terminate()
            except Exception:                                 # noqa: BLE001
                pass
            self._proc = None


def parse_spec(spec):
    if spec.startswith("file:"):
        return "file", "", spec[len("file:"):]
    if spec.startswith("ssh:"):
        rest = spec[len("ssh:"):]
        host, _, path = rest.partition(":")
        if not host or not path:
            raise ValueError("ssh spec must be ssh:HOST:/path (got %r)" % spec)
        return "ssh", host, path
    raise ValueError("unknown beacon spec %r (file:/path or ssh:host:/path)" % spec)


def read_since(spec, offset):
    """One-shot read of everything after OFFSET (no follow)."""
    kind, host, path = parse_spec(spec)
    if kind == "file":
        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                return fh.read().decode("utf-8", "replace")
        except OSError:
            return ""
    out, _err, _rc = ssh_run(host, ["tail", "-c", "+%d" % (offset + 1), path],
                             timeout=30)
    return out


def size_of(spec):
    kind, host, path = parse_spec(spec)
    if kind == "file":
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    out, _err, rc = ssh_run(host, ["wc", "-c", path], timeout=20)
    if rc != 0:
        return 0
    try:
        return int(out.split()[0])
    except Exception:                                         # noqa: BLE001
        return 0


# ------------------------------------------------------------ beacon parsing
# These functions mirror arroll.py's parse rules on purpose: a vphone roll
# must be classified by the same rules as an Air roll, and importing arroll
# would drag pymobiledevice3 into the VM path.  selftest pins the three
# recorded beacon-log shapes (Air, p4 bare, p4 clock-only).
BEACON_RE = re.compile(r"^(?:(\S+)\s+(\S+)\s+)?/beacon/([^?\s]+)\??(\S*)")


def parse_beacon(raw):
    """One beacon-log line -> (ts, decoded tag path, q) or None."""
    m = BEACON_RE.match(raw.strip())
    if not m:
        return None
    ts = m.group(1) or ""
    dec = urllib.parse.unquote(m.group(3))
    q = None
    if m.group(4):
        try:
            q = json.loads(urllib.parse.unquote(m.group(4)))
        except Exception:                                     # noqa: BLE001
            q = urllib.parse.unquote(m.group(4))
    return ts, dec, q


def own(dec, tag):
    if dec == tag:
        return True
    if not dec.startswith(tag):
        return False
    return dec[len(tag)] in "/b"


def qget(q, key):
    if isinstance(q, dict):
        return q.get(key)
    if isinstance(q, str):
        m = re.search(r'"%s"\s*:\s*(?:"([^"]*)"|"([^"]*)$|([^",}\s\]]+))'
                      % re.escape(key), q)
        if m:
            return next(g for g in m.groups() if g is not None)
    return None


def xint(v):
    try:
        return int(str(v), 16)
    except Exception:                                         # noqa: BLE001
        return None


def dump_clientx(q):
    if isinstance(q, dict):
        return qget(q.get("dump"), "clientX")
    return qget(q, "clientX")


def carried_claim(uc1_x, pe_x):
    u, p = xint(uc1_x), xint(pe_x)
    return u is not None and u != 0 and p == u


def truthy(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes")
    return False


def results_line_tag(line, tag):
    return "page-in" in line and "| results " in line and ('"tag":"%s"' % tag) in line


def parse_results_line(line):
    """`<ts> | page-in | results | {json}` -> (outer, inner)."""
    parts = line.split(" | ", 3)
    if len(parts) < 4:
        return None, None
    try:
        outer = json.loads(parts[3])
    except Exception:                                         # noqa: BLE001
        return None, None
    inner = None
    if isinstance(outer, dict) and outer.get("json"):
        try:
            inner = json.loads(outer["json"])
        except Exception:                                     # noqa: BLE001
            inner = None
    return outer, inner


def rows_from_inner(inner):
    rows = []
    if not isinstance(inner, dict):
        return rows
    for r in (inner.get("results") or []):
        v = r.get("v")
        try:
            vv = json.loads(v) if isinstance(v, str) else v
        except Exception:                                     # noqa: BLE001
            vv = v
        rows.append({"i": r.get("i"), "ok": r.get("ok"), "ems": r.get("ems"),
                     "c": (r.get("c") or "")[:60], "v": vv, "e": r.get("e")})
    return rows


# ------------------------------------------------------------------- selftest
def selftest():
    fails = []

    def check(name, got, want):
        if got != want:
            fails.append("%s: got %r want %r" % (name, got, want))

    # 1. Air shape: timestamp + IP prefix
    ts, dec, q = parse_beacon(
        '2026-12-10T09:49:53Z 169.254.1.3 /beacon/c8a%2Fleak?%7B%22R%22%3A%220x1234%22%7D')
    check("air.ts", ts, "2026-12-10T09:49:53Z")
    check("air.dec", dec, "c8a/leak")
    check("air.R", qget(q, "R"), "0x1234")
    # 2. p4 bare shape
    ts, dec, q = parse_beacon('/beacon/lc2%2Fstage%2Fpe?%7B%22dump%22%3A%7B%22clientX%22%3A%220x22%22%7D%7D')
    check("p4.ts", ts, "")
    check("p4.dec", dec, "lc2/stage/pe")
    check("p4.clientX", dump_clientx(q), "0x22")
    # 3. p4 clock-only shape
    ts, dec, _q = parse_beacon('14:12:00 169.254.0.20 /beacon/x%2Fprobe?%7B%7D')
    check("p4acc.ts", ts, "14:12:00")
    check("p4acc.dec", dec, "x/probe")
    # 4. own(): ar1 must not match ar10
    check("own.exact", own("c8a", "c8a"), True)
    check("own.slash", own("c8a/leak", "c8a"), True)
    check("own.nextchar", own("ar10/leak", "ar1"), False)
    check("own.other", own("c8b/leak", "c8a"), False)
    # 5. carried-claim rule
    check("carried.hit", carried_claim("0x10", "0x10"), True)
    check("carried.zero", carried_claim("0x0", "0x0"), False)
    check("carried.diff", carried_claim("0x10", "0x11"), False)
    # 6. WS frame header arithmetic (small + 16-bit length)
    f = ws_frame("hi", 0x1)
    check("ws.small.len", len(f), 2 + 4 + 2)
    check("ws.small.fin", f[0], 0x81)
    check("ws.small.masked", f[1] & 0x80, 0x80)
    check("ws.small.n", f[1] & 0x7F, 2)
    mask, body = f[2:6], f[6:]
    check("ws.small.unmask", bytes(b ^ mask[i % 4] for i, b in enumerate(body)), b"hi")
    f = ws_frame("x" * 200, 0x1)
    check("ws.med.code", f[1] & 0x7F, 126)
    check("ws.med.n", struct.unpack("!H", f[2:4])[0], 200)
    # 7. specs
    check("spec.file", parse_spec("file:/tmp/b"), ("file", "", "/tmp/b"))
    check("spec.ssh", parse_spec("ssh:host:p4-beacon.log"),
          ("ssh", "host", "p4-beacon.log"))
    if fails:
        for f_ in fails:
            print("FAIL " + f_)
        return 1
    print("selftest: 24 checks OK")
    return 0


# ------------------------------------------------------------------------ cli
def main(argv=None):
    ap = argparse.ArgumentParser(prog="vphone_lib.py")
    sub = ap.add_subparsers(dest="verb", required=True)
    sub.add_parser("boot")
    sub.add_parser("info")
    sub.add_parser("wc")
    sub.add_parser("crash")
    p = sub.add_parser("fresh")
    p.add_argument("--tag", required=True)
    p.add_argument("--run", required=True)
    p.add_argument("--log", default="")
    sub.add_parser("selftest")
    args = ap.parse_args(argv)

    if args.verb == "selftest":
        return selftest()
    vm = Vm()
    if args.verb == "boot":
        print(vm.boot_id())
        return 0
    if args.verb == "info":
        r = vm.info()
        if r is None:
            print("vphone_lib: device.info failed", file=sys.stderr)
            return 1
        print(json.dumps(r, indent=1, sort_keys=True))
        return 0
    if args.verb == "wc":
        procs = vm.procs()
        if procs is None:
            print("[]")
            print("vphone_lib: processes.list failed", file=sys.stderr)
            return 1
        print(json.dumps([{"pid": p} for p in wc_pids(procs)]))
        return 0
    if args.verb == "crash":
        r = vm.crash()
        if r is None:
            print("vphone_lib: logs.crashes failed", file=sys.stderr)
            return 1
        print(json.dumps(r, indent=1, sort_keys=True))
        return 0
    if args.verb == "fresh":
        return fresh(args.tag, args.run, args.log)
    return 2


if __name__ == "__main__":
    sys.exit(main())
