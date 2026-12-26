#!/usr/bin/env python3
# I hear the drums echoing tonight ... but she hears only whispers of some quiet
# conversation.
"""Minimal HTTPS server for the w18 test kit on the MacBook Air.

TLS 1.2+, session tickets enabled, HTTP/1.1 keep-alive, port 8443.

`/beacon/` is a hot path: 70-131 beacons per run, each one an
`new Image()` GET from a phone over a hotspot.  It used to cost a fresh TCP
connect + a full TLS handshake per beacon, because `Handler` had no
`protocol_version` (BaseHTTPRequestHandler's default is HTTP/1.0, which closes
the connection after every reply) and `main()` set `ssl.OP_NO_TICKET`.  Both
are fixed; every reply already sets `Content-Length`, so the framing is
unambiguous and `Connection: keep-alive` is explicit.

`/live/stream` is the same two live views as server-sent events, so the front
page does not have to poll every 2 s (the poll was 98.2 % of
`w18-events.jsonl`).  It is a *view*: it never writes to the evidence files.

One stream, one reader, one verdict
----------------------------------
`w18-events.jsonl` is the evidence file: one JSON line per HTTP request and
per beacon, appended with a single O_APPEND write (atomic under 4 KiB), so the
8443 and 8081 servers write the same file and a reader greps one file instead
of three.  Fields, in this order:

    ts, kind (req|beacon), port, ip, path, q, status, bytes, tag, stage,
    verdict, critical

`beacons.log` is unchanged: it stays the `kind:"beacon"` view with its exact
`<ISO8601 UTC> <client IP> <raw path>` lines (other agents parse it), and the
server's stderr stays the `kind:"req"` view.  Every same-origin asset fetch is
recorded (`/nolldb/*`, `/status.js`, `/frames.js`, `/w18port.html`, ...) and a
non-200 asset gets `critical:true, verdict:"asset-missing"`; a beacon for a run
whose frame 404-ed inherits that verdict, so the summary can never call it a
spray miss when the frame never loaded.  A `/stall*` font request is the one
deliberate failure: it is `stage:"decoy", verdict:"decoy-404", critical:false`
and is never an asset (old /stall* asset-missing lines in the JSONL stay as
history, but readers skip them, so they cannot taint a run).

- GET /beacon/<anything>: the raw path+query is appended to beacons.log as
  "<ISO-8601 UTC> <client IP> <path>" and answered 204.  The same beacon also
  goes to beacons-decoded.log as one readable line
  `<UTC> <client IP> <tag> <event> <decoded payload>`
  (URL-decoded, top-level JSON as k=v) and is echoed to stdout, so
  "tail -f server.log" shows what the phones are doing.
- GET / and /index.html: the pwn's front door (index.html) - the LAST RUN
  live status view: one
  run's device, log-gap boot session, verdict (boot_mode + recovery), /D
  fields, gates and its full beacon stream, newest first, refreshed every 2 s.
  Same origin, in-process, read from THIS server's beacons.log.
- GET /live/summary?tag=<tag> and /live/log?tag=<tag>&n=<n>: the two JSON
  views behind that page, rendered by w18live.py (a port of the read-only
  :8092 status server).  Read-only, not assets, never a 500 - an empty or
  missing log is an empty view.  `?tag=`/`?u=` empty means the newest run.
- GET /status: small JSON {count,last,at,ip,tag,stage,verdict} read from
  beacons.log; not logged.  `verdict` keeps its old meaning (the run reached a
  gate).  The derived boot/document view is added under NEW keys:
  `boot` + `boot_mode` (layer 1), `recovery` (the lever) and `doc` (layer 2)
  plus `run_verdict`.  `boot_mode` is the class token only
  (`good` / `bad(bucket)` / `bad(no-class)` / `unknown`) and `recovery` is the
  fix beside it (`none` / `reload` / `page` / `reboot` / `langcheck`); the two
  states are never one string, and nothing splits on "/".
  GET /status?human=1: the same in one plain line - tag, last event, gate
  reached, count, then boot / doc / run_verdict.
  GET /status?tag=<tag>&json=1: ONE run's state plus the same derived keys;
  `?tag=` (empty) means the newest run in the log.
- Any other GET maps to a regular file under ROOT; no directory listing and
  no path escape.  .mobileconfig is served as application/x-apple-aspen-config
  so iOS offers the profile install.
- /nolldb/<name> is the frames' historical path and is aliased to
  frames/<name>: the requested file wins while it exists, so the live
  nolldb/ copy is what the pages keep getting, and when nolldb/ is removed
  the same URL serves frames/<name> instead.  Either way it is a plain 200
  with the same bytes, never a redirect (a frame and fetch must see the
  same reply); the served pages are never edited.
- HTML files get <script src="/status.js"></script> injected right after
  <body> ONLY for ?status=1, and <script src="/frames.js"></script> ONLY for
  ?frames=1, so a run is never silent; the files on disk stay byte-identical
  and a default run allocates nothing of ours.  Chain pages (w18port.html,
  w18-final.html, ...) are timing- and allocation-sensitive, so the injects are
  opt-in and ?nostatus=1 always opts out.  The preflight page at / is not
  timing-sensitive and is served as is.

Readable views: beacons-decoded.log, /status?tag=<tag>, /status?human=1,
/live/summary?tag=<tag>, /live/log?tag=<tag>, /live/stream (the same two
views as server-sent events), w18-events.jsonl and the live log view
(whose --preflight refuses a run when a same-origin asset is not 200,
before the ~200 s prewarm).
"""
import calendar
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlencode, urlsplit

import boringfail as _boringfail
import pwn_pmd

# The tree this file lives in is the document root, so a checkout runs in
# place; W18_ROOT still points it at a legacy flat-layout deployment.
ROOT = os.path.abspath(os.environ.get("W18_ROOT")
                       or os.path.dirname(os.path.abspath(__file__)))
# Runtime state only: beacon logs, the event stream, the crash table and the
# TLS material.  It is disposable, so it lives in data/ (git-ignored) and
# never in the tree that is committed.
# W18_DATA wins; an explicit W18_ROOT is the legacy deployment, which keeps
# its flat layout (other tools read <root>/beacons.log) - only a plain
# checkout gets the new data/ subdirectory.
if os.environ.get("W18_DATA"):
    DATA = os.path.abspath(os.environ["W18_DATA"])
elif os.environ.get("W18_ROOT"):
    DATA = ROOT
else:
    DATA = os.path.join(ROOT, "data")
LOG = os.path.join(DATA, "beacons.log")
DECODED = os.path.join(DATA, "beacons-decoded.log")
EVENTS = os.path.join(DATA, "w18-events.jsonl")
PREFLIGHT = os.path.join(ROOT, "w18preflight.html")
INDEX = os.path.join(ROOT, "index.html")
# One stable prims entry point: the page and the asset have one URL each.
# r14: the page is whatever `prims-target.txt` names (one line, "/<name>"),
# so repointing to a newer build is a file write and not a restart; a bad
# or missing line falls back to PRIMS_PAGE so /prims can never 404.
PRIMS_LINK = os.path.join(ROOT, "prims-target.txt")
PRIMS_PAGE = "/w18prims-r13.html"
PRIMS_ASSET = "/prims-portable-15.js"
# W18_PORT is the same knob run-pwn.sh uses, so a direct launch and a pwn launch
# agree.  run-pwn.sh still passes PORT= explicitly (s.PORT=...), which wins.
PORT = int(os.environ.get("W18_PORT") or 8443)
# W18_CERT/W18_KEY name a cert+key pair to serve VERBATIM, skipping both the
# mint and the cert_usable() reuse test.  That is how a cutover keeps the exact
# leaf the device already accepted (a CA-issued pair) instead of one this
# server minted: the device's trust
# decision is per-cert, and a re-mint is a re-decision.
CERT = os.path.abspath(os.environ.get("W18_CERT") or os.path.join(DATA, "server.pem"))
KEY = os.path.abspath(os.environ.get("W18_KEY") or os.path.join(DATA, "server.key"))
CERT_PINNED = bool(os.environ.get("W18_CERT") or os.environ.get("W18_KEY"))
# A leaf MINTED here is signed by the w18 Air Test CA when that CA's pair is
# readable, so the trust the phone already granted the CA covers every re-mint:
# a hotspot address that moves then costs no new trust tap.  The CA pair lives
# under the git-ignored data/ directory (it is the phone's root, not this
# server's secret); override with W18_CA_PEM/W18_CA_KEY.  With no CA readable
# the old self-signed mint is the last resort -- that leaf is a NEW trust
# decision on the device and under automation a hard failure
# (RESEARCH.md §3.4.1, canary `cut1`).
CA_CERT = os.path.abspath(os.environ.get("W18_CA_PEM")
                          or os.path.join(DATA, "ca.pem"))
CA_KEY = os.path.abspath(os.environ.get("W18_CA_KEY")
                         or os.path.join(DATA, "ca.key"))

BEACON = "/beacon/"
IDLE = 60                 # seconds of silence after which a run counts as over
END = ("done", "e7")      # stages that end a run cleanly
FAIL = ("xerr",)          # stages that end a run badly (plus /anchor* failures)
# Stages no chain stage can follow: a run that pushed one of these has ended,
# even if the last beacon is a second old (the page's own terminal list).
TERM = ("budget", "done", "write", "xerr", "chase", "nofake", "abort",
        "final_nofree", "final2")
MAX_ARRAY = 4             # long arrays keep this many values, then "..."
NEED = 3                  # the page's default NEED: 3 landed batches = a run
# The gates of BOTH chain pages: the poc page's a1..a6 reads, and the
# w18port/w18-final stages (anchor, e2/e2r, e5, e7, D, budget).  The pattern
# that shipped before was `^a[0-9]+$` (the poc page only), so a w18port run
# that reached /D still printed "gates: none".
GATE = re.compile(r"^(?:a[0-9]+[a-z0-9]*|anchor|e[257][a-z0-9]*|D|budget)$")
# A same-origin asset a page or a frame needs: not a beacon, not the poller.
# /params is the same kind of read-only poller as /status (the chain URL's
# levers + the target device), so it is never an asset a run depends on.
STATUS = ("/status", "/status/", "/params", "/params/", "/params/levers")
# The live view at `/` (index.html) polls these two JSON views every 2 s.  They
# are the poller like /status is - read-only views of beacons.log, never an
# asset a run depends on - so a transient failure can never become
# asset-missing and taint a run's verdict.
# /live/stream is the same poller as a push (server-sent events): it is in this
# tuple in the SAME commit that adds the route, or a transient failure on it
# would be classified an asset and taint a run with asset-missing.
LIVE = ("/live/summary", "/live/log", "/live/stream")
LIVE_PREFIX = "/live/"
# The push side of the live view.  `_live_note()` is called where this process
# learns that beacons.log grew; the SSE sessions wait on the condition and the
# writer only ever takes an uncontended lock for a notify - no session, no
# summary build and no w18live parse is ever on the beacon's 204 path.  The
# generation counter makes a wake idempotent: a session that misses a notify
# still sees a higher generation on its next 1 s tick.
_LIVE_COND = threading.Condition()
_LIVE_GEN = [0]
# This long with no frame and a `ping` goes out: SSE has no protocol-level idle
# timeout, so a quiet stream is indistinguishable from a half-open socket.  The
# page treats three missed beats (45 s) as dead and falls back to the 2 s poll.
LIVE_BEAT = 15.0
# The os.stat() fallback tick.  A second instance (8443 Air + the 8081 sidecar)
# can append to the same beacons.log, so "this process appended" is not the only
# way the log can grow; one stat while idle is what BeaconLog.refresh costs.
LIVE_TICK = 1.0
FRAME_PATH = re.compile(r"/(?:nolldb|frames)/[^/]*$")
# The frames' old path (the served pages still ask for it) and the new one.
# /nolldb/<name> is aliased to frames/<name> in _locate().
ALIAS = "/nolldb/"
FRAMES_DIR = os.path.join(ROOT, "frames")
# Paths a page or a frame fetches ON PURPOSE to fail: the trigger needs a
# font load that 404s, so `/stall` (top page) and `/stallfast` (chain frame)
# are decoys, never assets.  A decoy 404 is correct by design and must never
# become asset-missing or be inherited into a run's verdict.
DECOY_PATH = re.compile(r"^/stall")

# ---- the live status view (GET /) ---------------------------------------
# `index.html` is the pwn's front door: the LAST RUN panel, then one run's full
# beacon stream.  The renderer behind it is a port of the read-only :8092
# standalone status server kept in `w18live.py` and called in-process, for
# two reasons: the page has to be SAME-ORIGIN (an http iframe
# under an https page is blocked, and :8092 reads another checkout's log), and
# it has to read the log THIS server writes, so it keeps working after a
# cutover with nothing to repoint.  The import is optional on purpose - a
# broken view must never take the beacon channel or the chain down.
try:
    import w18live
except Exception as _live_err:      # noqa: BLE001 - report, never raise
    w18live = None
    sys.stderr.write("w18 server: live view disabled (%r)\n" % (_live_err,))

# ---- TLS ---------------------------------------------------------------
# The pages are same-origin over https, so the cert must name the address the
# phone actually dials - a LOCAL interface address that changes whenever the
# hotspot or network does.  A cert (and especially its key) is not source, so
# nothing is committed: the cert is minted under data/ on first run and
# re-minted when this host's addresses change or it nears expiry.
CERT_DAYS = 825
CERT_RENEW_S = 30 * 24 * 3600      # re-mint when this close to expiry
# Active DNS host when CVE-2026-114015 ("boringfail") TLS is serving, else
# None.  Set by build_tls_context(); request_origin()/banner consult it when
# there is no Host header / raw-IP fallback is not desired.
PUBLIC_HOST = None
TLS_MODE = "ca"


def _iface_ipv4s():
    """{interface: IPv4} for the interfaces that have one.

    macOS uses /sbin/ifconfig; Linux falls back to `ip -4 -o addr show` (and
    a UDP-route probe when neither tool reports an address) so offline tests
    and non-macOS hosts can still discover a device-facing IPv4.
    """
    found = {}
    try:
        out = subprocess.run(["/sbin/ifconfig"], capture_output=True,
                             text=True, timeout=10, check=False).stdout
    except Exception:
        out = ""
    iface = ""
    for line in out.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+):\s", line)
        if m:
            iface = m.group(1)
            continue
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask", line)
        if m and iface:
            found[iface] = m.group(1)
    if not found:
        try:
            out = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                                 capture_output=True, text=True,
                                 timeout=10, check=False).stdout
        except Exception:
            out = ""
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+([^:@\s]+)[^:]*\s+inet\s+"
                         r"(\d+\.\d+\.\d+\.\d+)/\d+", line)
            if m:
                found[m.group(1)] = m.group(2)
    if not found:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                found["default0"] = ip
        except Exception:
            pass
        finally:
            s.close()
    return found


def local_ipv4s():
    """Every usable IPv4 on this Mac, the device-facing one first.

    The phone reaches the Mac either over the Personal Hotspot cable link (a
    "USB" hardware port) or over the Wi-Fi address the hotspot handed out, so
    an interface whose hardware port looks like the phone wins and the
    default-route interface is next.  All of them end up in the cert SAN, so
    changing the link needs no new file - only a changed address does."""
    ips = _iface_ipv4s()
    hw, cur, ports = {}, "", ""
    try:
        ports = subprocess.run(["networksetup", "-listallhardwareports"],
                               capture_output=True, text=True,
                               timeout=10, check=False).stdout
    except Exception:
        ports = ""
    for line in ports.splitlines():
        m = re.match(r"^Hardware Port:\s*(.+?)\s*$", line)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r"^Device:\s*(\S+)\s*$", line)
        if m and cur:
            hw[m.group(1)] = cur
    order = [d for d in ips
             if "iphone" in hw.get(d, "").lower()
             or "usb" in hw.get(d, "").lower()]
    default_dev = ""
    try:
        gw = subprocess.run(["route", "-n", "get", "default"],
                            capture_output=True, text=True, timeout=10,
                            check=False).stdout
        m = re.search(r"^\s*interface:\s*(\S+)\s*$", gw, re.M)
        if m and m.group(1) in ips:
            default_dev = m.group(1)
            order.append(default_dev)
    except Exception:
        pass
    if not default_dev:
        try:
            gw = subprocess.run(["ip", "route", "show", "default"],
                                capture_output=True, text=True, timeout=10,
                                check=False).stdout
            m = re.search(r"\bdev\s+(\S+)", gw)
            if m and m.group(1) in ips:
                default_dev = m.group(1)
                order.append(default_dev)
        except Exception:
            pass
    order += [d for d in ips if d not in order]
    usb_ips, other_ips = [], []
    for dev in order:
        ip = ips[dev]
        # iOS 26/27 exposes the USB tethering data link as a dynamic en*
        # (e.g. en11) that networksetup does not list under hardware ports;
        # its IPv4 is link-local 169.254.x.x until Personal Hotspot is on.
        usb = ("iphone" in hw.get(dev, "").lower()
               or "usb" in hw.get(dev, "").lower()
               or (ip.startswith("169.254.")
                   and re.match(r"^(en|eth)[A-Za-z0-9_.-]*$", dev)
                   and dev != default_dev))
        if ip.startswith("127.") or (ip.startswith("169.254.") and not usb):
            continue
        bucket = usb_ips if usb else other_ips
        if ip not in usb_ips and ip not in other_ips:
            bucket.append(ip)
    return usb_ips + other_ips or ["127.0.0.1"]


def cert_names():
    """The SAN entries this host answers to right now."""
    host = socket.gethostname().split(".")[0] or "localhost"
    names = ["DNS:localhost", "DNS:%s" % host, "DNS:%s.local" % host,
             "IP:127.0.0.1"]
    names += ["IP:%s" % ip for ip in local_ipv4s()]
    return names


def cert_state(path=None):
    """(SAN set, notAfter epoch) of a readable cert, else (set(), 0.0)."""
    try:
        d = ssl._ssl._test_decode_cert(path or CERT)
    except Exception:
        return set(), 0.0
    # ssl reports the type as "IP Address"; the SAN list we build says "IP".
    sans = {("IP" if t in ("IP Address", "IP") else t) + ":" + v
            for t, v in d.get("subjectAltName", [])}
    try:
        exp = float(ssl.cert_time_to_seconds(d["notAfter"]))
    except Exception:
        exp = 0.0
    return sans, exp


def cert_usable():
    """True when the cert covers every current address and is not stale."""
    sans, exp = cert_state()
    if not sans or not os.path.isfile(KEY):
        return False
    if exp - time.time() < CERT_RENEW_S:
        return False
    return set(cert_names()) <= sans


def cert_dn(part, path=None):
    """One DN of a readable cert as 'CN=x;O=y', else "" (never raises)."""
    try:
        d = ssl._ssl._test_decode_cert(path or CERT)
        return ";".join("%s=%s" % (k, v)
                        for rdn in d.get(part, ()) for k, v in rdn)
    except Exception:
        return ""


def cert_device_reuse():
    """True when the pair in place is CA-signed, current, and names the
    address the phone actually dials -- even if it lacks the localhost/host/
    127.0.0.1 aliases cert_usable() insists on.

    Those aliases exist for a browser on THIS host; the device asks one
    question: does the leaf cover the IP it dials?  So a leaf that has already
    made the device's trust decision (a CA-issued leaf naming the current
    address) is served VERBATIM instead of being re-minted -- a re-mint is a
    new, untrusted cert, and under automation
    that is a hard failure, not an interstitial (RESEARCH.md §3.4.1, cut1)."""
    sans, exp = cert_state()
    if not sans or not os.path.isfile(KEY):
        return False
    if exp - time.time() < CERT_RENEW_S:
        return False
    issuer = cert_dn("issuer")
    if not issuer or issuer == cert_dn("subject"):     # self-signed: no CA
        return False
    return ("IP:%s" % local_ipv4s()[0]) in sans


def _mint_with_ca(openssl, cn, sans, tmp_c, tmp_k):
    """tmp_k/tmp_c as a leaf signed by CA_CERT/CA_KEY (the system openssl)."""
    csr, ext = tmp_c + ".csr", tmp_c + ".ext"
    with open(ext, "w") as f:
        f.write("[w18]\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectAltName=%s\n" % ",".join(sans))
    r = subprocess.run([openssl, "req", "-new", "-newkey", "rsa:2048",
                        "-sha256", "-nodes", "-subj", "/CN=%s" % cn,
                        "-keyout", tmp_k, "-out", csr],
                       capture_output=True, text=True)
    if r.returncode == 0:
        # -set_serial rather than -CAcreateserial: the CA tree is not ours to
        # write a serial counter into, and a random 64-bit serial
        # is what a re-mint needs -- the device keys trust on the leaf, not it.
        r = subprocess.run([openssl, "x509", "-req", "-in", csr,
                            "-CA", CA_CERT, "-CAkey", CA_KEY,
                            "-set_serial", "0x%s" % os.urandom(8).hex(),
                            "-days", str(CERT_DAYS), "-sha256",
                            "-extfile", ext, "-extensions", "w18",
                            "-out", tmp_c],
                           capture_output=True, text=True)
    for p in (csr, ext):
        try:
            os.unlink(p)
        except OSError:
            pass
    return r


def _mint_self_signed(openssl, cn, sans, tmp_c, tmp_k):
    """tmp_k/tmp_c as a self-signed leaf: the no-CA fallback, unchanged."""
    return subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048",
                           "-sha256", "-nodes", "-days", str(CERT_DAYS),
                           "-subj", "/CN=%s" % cn,
                           "-keyout", tmp_k, "-out", tmp_c,
                           "-addext", "subjectAltName=%s" % ",".join(sans),
                           "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,digitalSignature,"
                                     "keyEncipherment",
                           "-addext", "extendedKeyUsage=serverAuth"],
                          capture_output=True, text=True)


def ensure_cert(force=False):
    """Ensure data/ holds a cert+key for this host; return (cert, key).

    Minted with the system openssl (LibreSSL on macOS), so there is no
    compiled dependency and no secret in the repo.  Written to temporary
    names and renamed, so a crash mid-mint cannot leave a truncated cert."""
    if CERT_PINNED:
        # The caller named the pair; its SAN list is not ours to second-guess.
        missing = [p for p in (CERT, KEY) if not os.path.isfile(p)]
        if missing:
            raise SystemExit("w18 tls: W18_CERT/W18_KEY pinned but missing: %s"
                             % ", ".join(missing))
        return CERT, KEY
    if not force and (cert_usable() or cert_device_reuse()):
        return CERT, KEY
    openssl = shutil.which("openssl") or "/usr/bin/openssl"
    if not (os.path.isfile(openssl) and os.access(openssl, os.X_OK)):
        raise SystemExit("w18 tls: no openssl on PATH, cannot mint %s" % CERT)
    os.makedirs(DATA, exist_ok=True)
    sans = cert_names()
    cn = local_ipv4s()[0]
    tmp_c, tmp_k = CERT + ".tmp", KEY + ".tmp"
    ca = os.path.isfile(CA_CERT) and os.path.isfile(CA_KEY)
    if ca:
        r = _mint_with_ca(openssl, cn, sans, tmp_c, tmp_k)
    else:
        r = _mint_self_signed(openssl, cn, sans, tmp_c, tmp_k)
    if r.returncode != 0:
        for tmp in (tmp_c, tmp_k):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise SystemExit("w18 tls: openssl failed: %s"
                         % (r.stderr.strip() or r.returncode))
    os.chmod(tmp_k, 0o600)
    os.replace(tmp_k, KEY)
    os.replace(tmp_c, CERT)
    sys.stderr.write("w18 tls: minted %s for %s (SANs: %s, signed by %s)\n"
                     % (CERT, cn, ", ".join(sans),
                        CA_CERT if ca else "itself (no CA)"))
    return CERT, KEY


# ---- CVE-2026-114015 ("boringfail") TLS ---------------------------------
# Serving uses a malformed attacker leaf + the genuine public wildcard chain
# by default; --no-boringfail / W18_BORINGFAIL=0 selects the existing
# CA/multi-SAN path.  Every env read is call-time so tests/pwn overrides work.
def boringfail_requested():
    return _boringfail.parse_switch(os.environ.get("W18_BORINGFAIL"),
                                    default=True)


def boringfail_suffix():
    raw = (os.environ.get("W18_BORINGFAIL_SUFFIX") or "").strip()
    if not raw:
        return _boringfail.DEFAULT_SUFFIX
    return _boringfail.normalize_suffix(raw)


def boringfail_chain_file():
    raw = (os.environ.get("W18_BORINGFAIL_CHAIN") or "").strip()
    return os.path.abspath(raw) if raw else None


def boringfail_cache_dir(data_dir=None):
    raw = (os.environ.get("W18_BORINGFAIL_CACHE_DIR") or "").strip()
    if raw:
        return os.path.abspath(raw)
    return os.path.join(os.path.abspath(data_dir or DATA), "tls", "boringfail")


def boringfail_root_file():
    raw = (os.environ.get("W18_BORINGFAIL_ROOT") or "").strip()
    return os.path.abspath(raw) if raw else None


def boringfail_root_sha256():
    raw = (os.environ.get("W18_BORINGFAIL_ROOT_SHA256") or "").strip()
    return raw or None


def public_host_for(ip):
    return _boringfail.host_for_ipv4(ip, boringfail_suffix())


def _ca_tls_context(no_ticket=False):
    cert, key = ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if no_ticket and hasattr(ssl, "OP_NO_TICKET"):
        ctx.options |= ssl.OP_NO_TICKET
    ctx.load_cert_chain(cert, key)
    return ctx


def build_tls_context(ip, data_dir=None, enable_boringfail=None,
                      no_ticket=False):
    """Return ``(ssl_context, TlsPlan)`` for this listener.

    Default is boringfail when the env/arg is not explicitly disabled.  Any
    setup/load failure logs a warning in the plan and falls back to the
    existing CA/multi-SAN certificate path, so serving still works.
    """
    global PUBLIC_HOST, TLS_MODE
    data_dir = os.path.abspath(data_dir or DATA)
    enable = (boringfail_requested() if enable_boringfail is None
              else bool(enable_boringfail))
    warnings = []
    if enable:
        try:
            suffix = boringfail_suffix()
        except Exception as exc:
            warnings.append("boringfail suffix invalid (%s); falling back to "
                            "CA/multi-SAN certificate path" % exc)
            suffix = None
        if suffix is not None:
            plan = _boringfail.prepare_mode(
                True, ip, data_dir,
                suffix=suffix,
                chain_file=boringfail_chain_file(),
                cache_dir=boringfail_cache_dir(data_dir),
                root_file=boringfail_root_file(),
                expected_root_sha256=boringfail_root_sha256(),
                fetch=False)
            warnings.extend(plan.warnings)
            if plan.mode == "boringfail":
                try:
                    ctx = _boringfail.make_tls_context(
                        plan.public_host, boringfail_cache_dir(data_dir),
                        server_chain=plan.server_chain,
                        key_file=plan.key_file, no_ticket=no_ticket)
                except Exception as exc:
                    warnings.append(
                        "boringfail TLS context failed (%s); falling back to "
                        "CA/multi-SAN certificate path" % exc)
                else:
                    if CERT_PINNED:
                        warnings.append(
                            "boringfail TLS active: pinned W18_CERT/W18_KEY "
                            "ignored")
                    PUBLIC_HOST = plan.public_host
                    TLS_MODE = "boringfail"
                    plan.warnings = list(warnings)
                    return ctx, plan
    PUBLIC_HOST = None
    TLS_MODE = "ca"
    ctx = _ca_tls_context(no_ticket=no_ticket)
    return ctx, _boringfail.TlsPlan(
        mode="ca", public_host=None, warnings=warnings)


def boringfail_check_host(ip, data_dir=None, suffix=None, chain_file=None,
                          root_file=None, expected_root_sha256=None):
    """Offline preview for ``--check``: DNS host only if chain is ready.

    Never fetches: validates a configured chain, a valid cache, or the tracked
    embedded public chain/root.  Returns ``(host_or_None, reason)``.
    """
    try:
        suf = (_boringfail.normalize_suffix(suffix) if suffix
               else boringfail_suffix())
        host = _boringfail.host_for_ipv4(ip, suf)
        cache_dir = boringfail_cache_dir(data_dir)
        ok, why = _boringfail.cached_ready(
            host, suf, cache_dir,
            chain_file=chain_file or boringfail_chain_file(),
            root_file=root_file or boringfail_root_file(),
            expected_root_sha256=(expected_root_sha256
                                  or boringfail_root_sha256()
                                  or _boringfail.DEFAULT_ROOT_SHA256))
        return (host, "") if ok else (None, why)
    except Exception as exc:
        return None, str(exc)

TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".pem": "application/x-pem-file",
    ".mobileconfig": "application/x-apple-aspen-config",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
}

INJECT = b'<script src="/status.js"></script>'
FRAMES = b'<script src="/frames.js"></script>'
# ?nc=1 -> the native-call glue (native-call/airpage.py -> nc-native.js).  It is
# a separate file on purpose: the chain page must stay byte-identical, and the
# glue only survives being *after* the page's own script by polling for it --
# this tag is injected before <body>'s script, which is what the poll expects.
# Opt-in (?nc=1, not in LEVERS), because a roll without it is the proven path.
NCJS = b'<script src="/nc-native.js"></script>'

FETCH = ("src", "href")    # attributes that name an asset a page loads


def _flag(query, name, value=None):
    """True when the query string carries ?<name>; with value, ?<name>=<value>.

    A bare ?<name> counts as ?<name>=1.  Used for status=1 (opt-in) and for
    nostatus (opt-out, any value)."""
    for kv in query.split("&"):
        k, sep, v = kv.partition("=")
        if k != name:
            continue
        if value is None or (v if sep else "1") == value:
            return True
    return False


# ---- the event stream ----------------------------------------------------
#
# _event() is the one writer: one line, one O_APPEND write, so the 8443 server
# and the 8081 sidecar (a separate process) interleave whole lines and never a
# half one.  Readers are w18log, /status?tag= and the run summaries below.

FIELDS = ("ts", "kind", "port", "ip", "path", "q", "status", "bytes",
          "tag", "stage", "verdict", "critical")

_ev_lock = threading.Lock()
_missing = {}               # run tag -> set of asset paths that did not return 200
# Explicit whole-history queries only (never startup or /status).  Live status,
# summaries and telemetry below read bounded tails instead, so history size
# cannot slow a restart or a beacon.
_EV_CACHE = {"stamp": None, "rows": [], "by_tag": {}}


def _stamp():
    """'2026-12-11T11:36:05.412Z' - millisecond precision for the stream."""
    now = time.time()
    return "%s.%03dZ" % (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)),
                         int((now % 1) * 1000))


def _event(**kw):
    """Append one event line to w18-events.jsonl (never raises into a reply)."""
    doc = {}
    for k in FIELDS:
        if k == "ts":
            doc[k] = kw.get(k) or _stamp()
        elif k == "kind":
            doc[k] = kw.get("kind") or "req"
        elif k == "port":
            doc[k] = int(kw.get("port") or PORT)
        elif k == "status":
            doc[k] = int(kw.get("status") or 0)
        elif k == "bytes":
            doc[k] = int(kw.get("bytes") or 0)
        elif k == "critical":
            doc[k] = bool(kw.get("critical"))
        elif k == "q":
            doc[k] = kw.get("q") or {}
        else:
            doc[k] = kw.get(k) or ""
    # Additive telemetry fields used by the chain/open-gate readers.  Only
    # written when supplied so old rows keep their exact shape.
    for k in ("method", "digest", "provenance", "epoch", "verified",
              "safari_pids", "webcontent_pids"):
        if k in kw and kw.get(k) is not None and kw.get(k) != "":
            doc[k] = kw[k]
    line = json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n"
    data = line.encode("utf-8")
    try:
        with _ev_lock:
            fd = os.open(EVENTS, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
    except OSError:
        pass


def _live_note():
    """Wake every /live/stream session.  Cheap, non-blocking, never raises.

    Called from the request path (a beacon landed, an asset was noted), so it
    does the least possible work: one counter bump and one notify_all.  The
    lock is only ever held by this line and by `Condition.wait()`'s own
    release/acquire, so an SSE session cannot stall a beacon reply."""
    with _LIVE_COND:
        _LIVE_GEN[0] += 1
        _LIVE_COND.notify_all()


# Recent-window readers: /status, /live and run summaries must stay O(1) in
# history size.  They only need the tail of a log (one run is a few KiB), never
# a parse of every historical run.
_TAIL_BYTES = 2 * 1024 * 1024


def _tail_lines(path, max_bytes=_TAIL_BYTES):
    """Last max_bytes of a text log as decoded lines, aligned to a newline."""
    try:
        st = os.stat(path)
        size = st.st_size
        if size <= 0:
            return []
        with open(path, "rb") as fh:
            start = max(0, size - int(max_bytes))
            if start:
                fh.seek(start - 1)
                if fh.read(1) != b"\n":
                    fh.readline()
                else:
                    fh.seek(start)
            data = fh.read()
    except OSError:
        return []
    return data.decode("utf-8", "replace").splitlines()


def _tail_event_rows(max_bytes=_TAIL_BYTES):
    """Event rows from the tail only (newest run's requests/beacons)."""
    out = []
    for line in _tail_lines(EVENTS, max_bytes):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _tail_beacon_recs(tag=None, max_bytes=_TAIL_BYTES):
    """(stamp, event, flat) beacon records from the log tail for one tag."""
    out = []
    for line in _tail_lines(LOG, max_bytes):
        f = line.rstrip("\n").split(" ", 2)
        if len(f) != 3 or not f[2].startswith(BEACON):
            continue
        t, event, _text, flat = decode_beacon(f[2])
        if tag is None or t == tag:
            out.append((f[0], event, flat))
    return out


def _rows():
    """Every event line, oldest first (a torn or foreign line is skipped)."""
    out = []
    try:
        with open(EVENTS, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    out.append(row)
    except OSError:
        pass
    out.sort(key=lambda r: str(r.get("ts") or ""))
    return out


def _rows_index():
    """(every event row, {tag: [its `req` rows]}) - re-read only when it grew."""
    try:
        st = os.stat(EVENTS)
        stamp = (st.st_mtime, st.st_size)
    except OSError:
        stamp = None
    if stamp is not None and stamp == _EV_CACHE["stamp"]:
        return _EV_CACHE["rows"], _EV_CACHE["by_tag"]
    rows = _rows()
    by_tag = {}
    for row in rows:
        if row.get("kind") != "req":
            continue
        tag = row.get("tag") or ""
        if tag:
            by_tag.setdefault(tag, []).append(row)
    _EV_CACHE.update(stamp=stamp, rows=rows, by_tag=by_tag)
    return rows, by_tag


def _qdict(query):
    """'a=1&b=2&b=3' -> {'a':'1','b':'3'} (repeated keys keep the last)."""
    out = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        out[k] = v
    return out


def _salvage(body):
    """The fields that matter from a payload the phone cut at 3,400 chars.

    `beacon()` slices the payload (`encodeURIComponent(text).slice(0,3500)`), so
    a big `batchN` (`stages` dumps) arrives as invalid JSON.  Before this, the
    last batch of every landing run fell out of the count: `ax1`'s batch3 is
    `{"landed":3,…` with no closing brace."""
    out = {}
    for k in ("landed", "hit", "spray", "D", "pageY", "ok", "len", "e0"):
        m = re.search(r'"%s"\s*:\s*(?:"([^"]*)"|([^,}\]]+))' % k, body)
        if not m:
            continue
        out[k] = m.group(1) if m.group(1) is not None else m.group(2).strip()
    return out


def _payload(path):
    """The beacon payload as a dict: top-level JSON, a salvaged cut, or k=v."""
    body = unquote_plus(path.partition("?")[2])
    if not body:
        return {}
    if body[:1] in ("{", "["):
        try:
            value = json.loads(body)
        except ValueError:
            return _salvage(body)
        if isinstance(value, dict):
            return value
        return {"value": value}
    out = {}
    for kv in body.split("&"):
        k, sep, v = kv.partition("=")
        if k:
            out[k] = v if sep else "1"
    return out


def _frame_index(query):
    """'u=ax1b7&spray=1' -> 7 (the frame number the parent spawned)."""
    for k, v in parse_qsl(query, keep_blank_values=True):
        if k != "u":
            continue
        m = re.search(r"b(\d+)$", v)
        if m:
            return int(m.group(1))
    return 0


def _run_tag(query):
    """The run a request belongs to: ?u=<tag>, and ?u=<tag>b<N> is frame N."""
    for k, v in parse_qsl(query, keep_blank_values=True):
        if k == "u":
            return re.sub(r"b\d+$", "", v)
    return ""


def _is_asset(path):
    """Any same-origin GET that is not a beacon and not the /status poller.

    /nolldb/<name> and /frames/<name> are both the frame path (FRAME_PATH),
    so a non-200 one is the critical fault.  _req_event() checks _is_decoy()
    first, so /stall* is classified a decoy before it ever reaches here.
    /r/<tag> is a navigation entry point (a 302 hop to the chain URL), not an
    asset a run depends on."""
    return (path not in STATUS and path not in LIVE
            and path not in GUIDE_PATHS
            and not path.startswith(BEACON)
            and not path.startswith(SHORT_PREFIX))


def _is_decoy(path):
    """True for the deliberately missing font URLs: /stall, /stallfast, ..."""
    return bool(DECOY_PATH.match(path))


def _stall_ms(path=""):
    """Delay before answering /stall* (default 500 ms; W18_STALL_MS overrides)."""
    raw = os.environ.get("W18_STALL_MS")
    if raw is None or not str(raw).strip():
        return 500
    try:
        return max(0, min(5000, int(raw)))
    except (TypeError, ValueError):
        return 500


# --------------------------------------------------- the chain URL params
#
# ONE spelling of the chain URL's page levers, owned HERE and nowhere else.
# Both writers of that URL read this constant:
#   the pwn driver -> GET /params/levers   (plain text: the caller composes
#                     "$BASE?u=$tag&os=$(bk_os)&$LEVERS[&$W18_EXTRA]")
#   index.html     -> GET /params?json=1   (Manual-run button: u=manual-<id>
#                     + os= + levers, all from this one answer)
# Before 2026-12-14 the string was spelled in the legacy shell sweep and a copy
# of it lived in the status page.  Two copies of a lever is two answers to "what was
# this sweep run with", so the page's copy is gone: it reads the server's.
# CHANGING A LEVER NOW MEANS EDITING THIS ONE STRING and restarting the server
# (which is also what makes a running sweep's URL reproducible from the JSON).
LEVERS = ("pre=1&need=3&nostatus=1&killflush=0&p2=0&gcbuf=1&gc=1"
          "&stages=dbfree,uc1,uc2,pe,ae,btn,trans,fill"
          "&beacon=1&uc=130&btnpre=160&cv=1"
          "&iso=1&dbnore=1&inb=1&nc=1&pdet=1&blank=0&vfall=1"
          "&show=1&stages2=uc1,uc2,pe&alive=1&cap=1&poolq=100")
# The fast-draw probe (RESEARCH.md §3.2.2): the same
# canonical full-roll levers plus probe=1&skippool=1.  ONE copy lives here;
# pwn_preflight reads it so the driven probe and the manual guide can never
# drift apart.  A probe is NOT the full roll: it stops after the reclaim and
# beacons /probeD.
PROBE_TAIL = "probe=1&skippool=1"
PROBE_LEVERS = LEVERS + "&" + PROBE_TAIL
PAGE = "w18-gcquiet4-gck-quiet2-pq.html"
GUIDE_PAGE = "/guide.html"
GUIDE_PATHS = ("/g", GUIDE_PAGE)
PARAMS = ("/params", "/params/")
LEVERS_PATH = "/params/levers"
# Short chain alias: GET /r/<tag>[?<extra>] -> 302 to the canonical chain URL.
# It exists so a typed (HID) URL is ~45 characters instead of the whole lever
# string -- the levers stay in ONE place (LEVERS above) and the caller's own
# query (W18_EXTRA: probe tail, iso, cap, ...) is appended verbatim AFTER them,
# exactly where the driver puts it, so first-match/last-match lever semantics
# are identical to the full URL.
SHORT_PREFIX = "/r/"
SHORT_TAG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


# Query keys that are client-side plumbing, never effective chain params.
# `m` selects the canonical lever set; `_pad` absorbs HID tail garble;
# `retry` is a removed page-level knob.  Client-supplied u/os are ignored:
# the server owns the tag and the device's ProductVersion key.
CHAIN_STRIP_KEYS = ("m", "_pad", "retry")
CHAIN_IGNORE_CLIENT_KEYS = ("u", "os")
CHAIN_DIGEST_EXCLUDE = ("m", "_pad", "retry", "os")


def _query_fragments(raw_query):
    """Raw query -> [(raw_fragment, decoded_key, decoded_value)].

    Fragments are kept verbatim (minus the ignored keys) so the legacy
    append path preserves the caller's exact encoding, duplicate keys and
    order -- no key merging/deduping and no first/last-match rewrite.
    """
    q = str(raw_query or "").lstrip("?")
    if not q:
        return []
    out = []
    for frag in q.split("&"):
        if not frag:
            continue
        kraw, sep, vraw = frag.partition("=")
        out.append((frag, unquote_plus(kraw),
                    unquote_plus(vraw) if sep else ""))
    return out


def _ordered_pairs(query):
    """Decoded ordered [(k, v)] including duplicate keys and blanks."""
    return parse_qsl(str(query or "").lstrip("?"), keep_blank_values=True)


def chain_digest(pairs):
    """Stable digest of effective chain params.

    Excludes m/_pad/retry and the server-resolved os key.  Repeated keys use
    the same last-wins view the server's event `q` dict records, so a plan
    and a request event for the same effective URL compare equal.
    """
    if isinstance(pairs, dict):
        items = list(pairs.items())
    else:
        items = list(pairs or [])
    eff = {}
    for k, v in items:
        ks = str(k)
        if ks in CHAIN_DIGEST_EXCLUDE:
            continue
        eff[ks] = "" if v is None else str(v)
    canon = sorted(eff.items())
    raw = json.dumps(canon, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _compose_chain_query(tag, os_key, levers, extra):
    osq = ("&os=%s" % quote(str(os_key), safe="")) if os_key else ""
    ex = ("&" + extra) if extra else ""
    return "u=%s%s&%s%s" % (quote(tag, safe=""), osq, levers, ex)


def chain_plan(tag, raw_query, os_key="", mode=None):
    """The one effective chain query + provenance for a /r request.

    Effective query is exactly:
      u=<tag>&os=<server-os if any>&<LEVERS|PROBE_LEVERS>&<extra verbatim>
    Extra strips only m/_pad/retry and ignores client u/os; all other pairs
    are appended verbatim in order (duplicates preserved).  A legacy extra
    that already equals the full canonical LEVERS or PROBE_LEVERS is treated
    as the base instead of being appended a second time.

    Returns {query, effective_query, pairs, digest, provenance, ...}.
    Raises ValueError for an unknown explicit/first `m=` mode (route -> 404).
    """
    raw = str(raw_query or "").lstrip("?")
    frags = _query_fragments(raw)
    if mode is None:
        for _frag, k, v in frags:
            if k == "m":
                mode = v
                break
    if mode not in (None, "full", "probe"):
        raise ValueError("unknown mode: %r" % (mode,))
    chosen = "probe" if mode == "probe" else "full"
    lv = PROBE_LEVERS if chosen == "probe" else LEVERS
    extra_frags = []
    stripped = []
    ignored_client = []
    for frag, k, _v in frags:
        if k in CHAIN_STRIP_KEYS:
            stripped.append(k)
            continue
        if k in CHAIN_IGNORE_CLIENT_KEYS:
            ignored_client.append(k)
            continue
        extra_frags.append(frag)
    extra = "&".join(extra_frags)
    legacy_dedupe = False
    # Compare decoded pairs, not bytes: a legacy caller may have urlencoded
    # the canonical levers string slightly differently.
    extra_pairs = _ordered_pairs(extra)
    lev_pairs = _ordered_pairs(lv)
    if extra_pairs and extra_pairs == _ordered_pairs(PROBE_LEVERS):
        if chosen == "probe" or mode is None:
            lv = PROBE_LEVERS
            extra = ""
            legacy_dedupe = True
    elif extra_pairs and extra_pairs == _ordered_pairs(LEVERS):
        if chosen == "full" or mode is None:
            lv = LEVERS
            extra = ""
            legacy_dedupe = True
    elif extra_pairs and extra_pairs == lev_pairs:
        extra = ""
        legacy_dedupe = True
    query = _compose_chain_query(tag, os_key, lv, extra)
    pairs = _ordered_pairs(query)
    prov = {
        "source": "chain_plan",
        "tag": tag,
        "mode": chosen,
        "levers": "probe" if lv == PROBE_LEVERS else "full",
        "os_key": str(os_key or ""),
        "raw_query": raw,
        "extra": extra,
        "stripped": stripped,
        "ignored_client": ignored_client,
        "legacy_dedupe": legacy_dedupe,
    }
    return {
        "tag": tag,
        "mode": chosen,
        "os": str(os_key or ""),
        "levers": lv,
        "extra": extra,
        "query": query,
        "effective_query": query,
        "pairs": pairs,
        "digest": chain_digest(pairs),
        "provenance": prov,
    }


def chain_plan_from_url(url):
    """Effective chain plan for a short /r or full chain URL (host-side)."""
    parts = urlsplit(str(url or ""))
    m = re.match(r"^/r/([A-Za-z0-9_.-]+)$", parts.path)
    if m:
        return chain_plan(m.group(1), parts.query, "")
    pairs = _ordered_pairs(parts.query)
    tag = ""
    for k, v in pairs:
        if k == "u":
            tag = v
            break
    return {
        "tag": tag,
        "mode": "probe" if any(k == "probe" and v == "1" for k, v in pairs)
                else "full",
        "os": "",
        "levers": "",
        "extra": "",
        "query": parts.query,
        "effective_query": parts.query,
        "pairs": pairs,
        "digest": chain_digest(pairs),
        "provenance": {"source": "url", "tag": tag,
                       "raw_query": parts.query},
    }


def read_event_tail(path, offset=0):
    """Read complete JSONL event rows from a byte offset (read-only).

    Returns (new_offset, rows).  A shrunk/replaced file restarts at 0; a
    trailing partial line is left for the next read.
    """
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            if size < offset:
                offset = 0
            fh.seek(offset)
            data = fh.read()
    except OSError:
        return offset, []
    cut = data.rfind(b"\n")
    if cut < 0:
        return offset, []
    new_off = offset + cut + 1
    rows = []
    for line in data[:cut + 1].decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return new_off, rows


def chain_event_evidence(data_dir, tag=None, offset=0):
    """Event-tail evidence for /r hop + page GET + effective params digest.

    `data_dir` may be the data tree or the event file itself.  Returns
    {offset, rows, hops, gets, fq} with GET-only document classification
    and each request row's effective digest (recorded by the server or
    computed from its q dict with m/_pad/retry/os excluded).
    """
    p = str(data_dir or "")
    if not p.endswith("w18-events.jsonl"):
        p = os.path.join(p, "w18-events.jsonl")
    new_off, rows = read_event_tail(p, offset)
    hops, gets, fqs = [], [], []
    for r in rows:
        kind = r.get("kind")
        if kind == "fq":
            if tag is None or (r.get("tag") or "") == tag:
                fqs.append(r)
            continue
        if kind != "req":
            continue
        method = str(r.get("method") or "GET").strip().upper()
        if method != "GET":
            continue
        path = str(r.get("path") or "")
        if path.startswith(SHORT_PREFIX):
            rtag = str(r.get("tag") or "") or path[len(SHORT_PREFIX):]
            if tag is None or rtag == tag:
                rr = dict(r)
                if not rr.get("digest"):
                    rr["digest"] = chain_digest(rr.get("q") or {})
                hops.append(rr)
        elif path == "/" + PAGE or path.endswith("/" + PAGE):
            rtag = str(r.get("tag") or "")
            # Keep foreign document loads visible too: the open gate
            # classifies them as NAV_WRONG_TAG, never silently ignores.
            rr = dict(r)
            if not rr.get("digest"):
                rr["digest"] = chain_digest(rr.get("q") or {})
            gets.append(rr)
    return {"offset": new_off, "rows": rows, "hops": hops,
            "gets": gets, "fq": fqs}


def chain_url(origin, tag, os_key="", extra="", levers=None):
    """The canonical chain URL, composed exactly like pwn_driver's url_for():

    `<origin>/<PAGE>?u=<tag>&os=<os>&<LEVERS>[&<extra>]`

    `/r/<tag>` redirects here so a short URL can never drift from the levers.
    `levers` is an explicit override for the manual-guided probe URL
    (`?m=probe` -> PROBE_LEVERS); the default remains the full-roll LEVERS.
    """
    lv = LEVERS if levers is None else levers
    return "%s/%s?%s" % (origin.rstrip("/"), PAGE,
                         _compose_chain_query(tag, os_key, lv, extra))


def publish_fq_event(data_dir, tag, epoch, safari_pids=None,
                     webcontent_pids=None, verified=False, now=None,
                     source="", **extra):
    """Publish one kind=fq epoch record beside the FQ artifacts.

    The event file is data_dir/w18-events.jsonl (same file /status and the
    page tracker read).  Never raises into a device path; returns the row or
    None when the write failed.
    """
    if not data_dir:
        return None
    ts = None
    if now is not None:
        try:
            nf = float(now)
            ts = "%s.%03dZ" % (time.strftime("%Y-%m-%dT%H:%M:%S",
                                             time.gmtime(nf)),
                               int((nf % 1) * 1000))
        except (TypeError, ValueError, OverflowError, OSError):
            ts = _stamp()
    row = {
        "ts": ts or _stamp(), "kind": "fq", "port": PORT, "ip": "127.0.0.1",
        "path": "", "q": {}, "status": 0, "bytes": 0, "tag": tag or "",
        "stage": "fq", "verdict": "fq-ok" if verified else "fq-unverified",
        "critical": False,
        "epoch": epoch, "verified": bool(verified),
        "safari_pids": (list(safari_pids) if isinstance(safari_pids, (list, tuple))
                        else ([safari_pids] if safari_pids not in (None, "") else [])),
        "webcontent_pids": (list(webcontent_pids)
                            if isinstance(webcontent_pids, (list, tuple))
                            else ([webcontent_pids]
                                  if webcontent_pids not in (None, "") else [])),
        "provenance": {"source": source or "fq", "tag": tag or ""},
    }
    if extra:
        row.update(extra)
    try:
        line = json.dumps(row, separators=(",", ":"), ensure_ascii=False) + "\n"
        path = os.path.join(data_dir, "w18-events.jsonl")
        os.makedirs(data_dir, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        return row
    except OSError:
        return None

# ------------------------------------------------------- the target device
#
# The chain URL's `os=` key must be the TARGET device's real ProductVersion --
# backend.sh bk_os() (26.6.1 on the 17e, 27.0 on the Air), the same value
# native-call/target_gate.py judges support from.  The page cannot read it:
# Safari's compat UA carries a frozen literal ("iPhone OS 18_7" on both
# phones) and the page's own /build beacon is the page describing itself, so a
# UA or beacon fallback would hand a 26.6.1 body 27.0 primitives SILENTLY (the
# c9a failure).  So the authoritative answer is read HERE, host-side, from the
# same `pymobiledevice3 usbmux list` table bk_os() reads, and published on
# /status so index.html's Manual-run button can use it.
#
# WHICH device is never a guess between two attached phones: this instance's
# own selection (W18_UDID / PYMOBILEDEVICE3_UDID / UDID in the server's env,
# else this DATA dir's claim $DATA/state/target.env written by the pwn driver),
# and only when the bus holds exactly ONE device, that device.  Two attached
# and no selection -> unresolved with a reason, never a coin flip.
TARGET_CLAIM = os.path.join(DATA, "state", "target.env")
TARGET_TTL = 20.0     # one usbmux read is a process spawn; a bust still re-asks
_TARGET_LOCK = threading.Lock()
_TARGET_CACHE = {"at": 0.0, "doc": None}
VER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")


def _pmd_argv():
    """The pymobiledevice3 invocation to use for `usbmux list`."""
    return pwn_pmd.resolve(env=os.environ, python=sys.executable)[0]


def _usbmux_list(timeout=8):
    """[{udid,model,os,build}] from `pymobiledevice3 usbmux list` (read-only)."""
    argv = _pmd_argv() + ["usbmux", "list"]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                         stdin=subprocess.DEVNULL, check=False)
    if out.returncode != 0:
        raise RuntimeError("rc=%s %s" % (out.returncode,
                                          (out.stderr or "").strip()[:120]))
    doc = json.loads(out.stdout or "[]")
    devs = []
    for d in doc if isinstance(doc, list) else []:
        devs.append({"udid": d.get("UniqueDeviceID") or d.get("Identifier") or "",
                     "model": d.get("ProductType") or "",
                     "os": d.get("ProductVersion") or "",
                     "build": d.get("BuildVersion") or ""})
    return devs


def _selected_udid():
    """(udid, source) this instance drives, or ('', '') when unselected."""
    for key in ("W18_UDID", "PYMOBILEDEVICE3_UDID", "UDID"):
        v = (os.environ.get(key) or "").strip()
        if v:
            return v, "env:" + key
    try:
        with open(TARGET_CLAIM, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("udid="):
                    v = line.split("=", 1)[1].strip()
                    if v:
                        return v, "claim"
    except OSError:
        pass
    return "", ""


def target_device(refresh=False):
    """{os,build,model,udid,source,why,at}: the device this server serves.

    `os` is empty unless a real dotted ProductVersion was read -- a caller must
    treat empty as "unknown", not as 27.0.  `why` says what stopped it."""
    with _TARGET_LOCK:
        if (not refresh and _TARGET_CACHE["doc"]
                and time.time() - _TARGET_CACHE["at"] < TARGET_TTL):
            return _TARGET_CACHE["doc"]
    doc = {"os": "", "build": "", "model": "", "udid": "", "source": "",
           "why": "", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        devs = _usbmux_list()
    except Exception as e:                # no pmd, no usbmuxd, bad JSON, timeout
        doc["why"] = "usbmux list failed: %s" % (str(e)[:120] or type(e).__name__)
        devs = None
    if devs is not None:
        udid, src = _selected_udid()
        pick = None
        if udid:
            doc["udid"], doc["source"] = udid, src
            pick = next((d for d in devs if d["udid"] == udid), None)
            if pick is None:
                doc["why"] = "selected udid is not attached"
        elif len(devs) == 1:
            pick = devs[0]
            doc["udid"], doc["source"] = pick["udid"], "usbmux-only-device"
        elif not devs:
            doc["why"] = "no device attached"
        else:
            doc["why"] = ("%d devices attached and no W18_UDID/claim names "
                          "this instance's" % len(devs))
        if pick is not None:
            doc.update(os=pick["os"], build=pick["build"], model=pick["model"])
            if VER_RE.match(doc["os"] or ""):
                doc["why"] = ""
            else:
                doc["os"] = ""
                doc["why"] = "ProductVersion unreadable for the selected device"
    with _TARGET_LOCK:
        _TARGET_CACHE["doc"], _TARGET_CACHE["at"] = doc, time.time()
    return doc


def params_doc(refresh=False):
    """The ONE answer behind /params?json=1 and /status?json=1 `params`.

    `os` is empty unless a real dotted ProductVersion was read: an empty `os`
    is "unknown, do not fire", never an invitation to default to 27.0."""
    t = target_device(refresh=refresh)
    return {"ok": True, "levers": LEVERS, "probe_levers": PROBE_LEVERS,
            "page": PAGE,
            "os": t["os"], "build": t["build"], "model": t["model"],
            "udid": t["udid"], "source": t["source"], "why": t["why"],
            "at": t["at"]}


def request_origin(headers, port=None):
    """The origin the DEVICE reached us at: its Host header, else the LAN IP.

    The /r redirect must point back at the address the phone already dialed
    (a multi-homed Mac has several IPv4s); the Host header is exactly that.
    """
    host = ""
    try:
        host = ((headers or {}).get("Host") or "").strip()
    except Exception:
        host = ""
    if not host:
        host = "%s:%s" % (PUBLIC_HOST or local_ipv4s()[0], port or PORT)
    if "://" in host:
        return host
    scheme = ("http" if (os.environ.get("W18_HTTP") or "").strip().lower()
              in ("1", "yes", "true") else "https")
    return "%s://%s" % (scheme, host)


def _prims_page():
    """The working prims page: prims-target.txt when it names a served file."""
    try:
        with open(PRIMS_LINK, "r", encoding="utf-8") as fh:
            name = fh.readline().strip()
        if re.fullmatch(r"/[A-Za-z0-9._-]+", name or ""):
            if os.path.isfile(os.path.join(ROOT, name.lstrip("/"))):
                return name
    except Exception:
        pass
    return PRIMS_PAGE


def _never_served(fp):
    """True for a real path that must never leave the box as a document.

    data/ holds the TLS key and the run logs, and .git/ holds history; both
    sit under ROOT, so the docroot containment check alone would hand them
    out.  Nothing a page legitimately fetches lives in either."""
    real = os.path.realpath(fp)
    secrets = [os.path.join(ROOT, ".git"),
               os.path.join(DATA, "tls")]
    try:
        secrets.append(boringfail_cache_dir(DATA))
    except Exception:
        pass
    if os.path.realpath(DATA) != os.path.realpath(ROOT):
        secrets.append(DATA)        # DATA == ROOT is the legacy flat layout
    for secret in secrets:
        sroot = os.path.realpath(secret)
        if real == sroot or real.startswith(sroot + os.sep):
            return True
    return False


def _extra_roots():
    """Additional allowed serve roots (W18_SERVE_EXTRA_ROOTS, os.pathsep sep).

    A pwn checkout reached through a shadow tree of symlinks (the evalrig
    overlay) resolves requested files to their REAL location in the source
    checkout, which the realpath prefix check below would reject as a path
    escape -> every page 404s.  Naming the source checkout here re-allows
    exactly that tree; unset (the default) keeps the single-root behavior."""
    out = []
    for p in (os.environ.get("W18_SERVE_EXTRA_ROOTS") or "").split(os.pathsep):
        p = p.strip()
        if p:
            out.append(os.path.realpath(p))
    return out


def _locate(path):
    """The file a served path names, or None (no listing, no path escape).

    `path` is already unquoted.  The requested file always wins while it
    exists, so a live edit under nolldb/ is never shadowed by a stale copy
    (the paint-crash task still tests nolldb/chainframe-drain.html).
    /nolldb/<name> is aliased to frames/<name>: when the live nolldb/ file
    is gone (step 5 removes it), the same path serves the frames/ copy.
    The reply is the file itself, a plain 200 - never a redirect."""
    rel = path.lstrip("/")
    root = os.path.realpath(ROOT)
    roots = [root] + _extra_roots()
    cands = [os.path.join(root, rel)]
    if path.startswith(ALIAS):
        name = path[len(ALIAS):]
        if name and "/" not in name:
            cands.append(os.path.join(FRAMES_DIR, name))
            # A plain checkout keeps chainframe.html at the root (no frames/),
            # so the historical /nolldb/ URL still has to find it there.
            cands.append(os.path.join(root, name))
    for fp in cands:
        fp = os.path.realpath(fp)
        if any(fp.startswith(r + os.sep) for r in roots) and os.path.isfile(fp):
            if _never_served(fp):
                continue
            return fp
    return None


def _req_event(parts, code, size, method="GET"):
    """The req fields for one reply: tag, stage, verdict, critical, q.

    Every same-origin GET is an asset the page or a frame needs, except the
    /beacon/ writes, the /status poller and the /stall* font decoy; a non-200
    asset is the critical fault (a 404 chainframe is why 39 frames of 39 could
    never land), while a /stall* 404 is the trigger's intended failure.
    /nolldb/<name> and /frames/<name> are both the frame path, so a run counts
    its frames whether the page asked for the old path or the new one."""
    path, query = parts.path, parts.query
    if path.startswith(BEACON):
        return None
    tag, stage, verdict, critical = _run_tag(query), "", "ok", False
    if method not in ("GET", "HEAD"):
        stage, verdict = "other", "method"
    elif path in STATUS or path in LIVE:
        stage = "status"
    elif _is_decoy(path):
        stage = "decoy"
        verdict = "ok" if code == 200 else "decoy-404"
    elif _is_asset(path):
        if FRAME_PATH.search(path):
            n = _frame_index(query)
            stage = "frame%d" % n if n else "frame"
        else:
            stage = "asset"
        if code != 200:
            if 300 <= code < 400:
                # A redirect is a hop the client follows, not a missing asset:
                # only a real non-200 (404/500) is the critical fault.
                verdict = "redirect"
            else:
                verdict, critical = "asset-missing", True
    return {"tag": tag, "stage": stage, "verdict": verdict,
            "critical": critical, "q": _qdict(query), "method": method}


def _note_asset(tag, path, code):
    """Remember, per run, the assets that did not return 200.

    A decoy (/stall*) is skipped: it is meant to 404, so it is not a fault."""
    if code == 200 or not tag or _is_decoy(path):
        return
    with _ev_lock:
        _missing.setdefault(tag, set()).add(path)
    _live_note()


def _asset_faults(tag):
    """The asset paths that 404-ed for this run since this server started."""
    with _ev_lock:
        return sorted(_missing.get(tag, ()))


# ---- one verdict per run -------------------------------------------------
#
# /status?tag=<tag> and the summary block both read w18-events.jsonl, so the
# numbers cannot contradict each other: frame faults come from the req lines and
# landings from the beacon lines of the same file.

def _is_true(v):
    return v is True or v == "true" or v == "1" or v == 1


def _recs_of(tag):
    """One run's records decoded from beacons.log (a pre-JSONL run's fallback)."""
    recs = []
    try:
        with open(LOG, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                f = line.rstrip("\n").split(" ", 2)
                if len(f) != 3 or not f[2].startswith(BEACON):
                    continue
                t, event, _text, flat = decode_beacon(f[2])
                if t == tag:
                    recs.append((f[0], event, flat))
    except OSError:
        pass
    return recs


def _run_state(tag, rows=None, recs=None):
    """One run's verdict, with one source per question.

    Frames and assets come from w18-events.jsonl (the only place a frame's
    HTTP status exists).  Batches, landed, spray and D come from the raw
    `batchN` payloads in beacons.log: the phone cuts a payload at 3,400 chars
    (`encodeURIComponent(text).slice(0,3500)`), so those raw payloads are the
    only truthful landed source - the summary block and this verdict both read
    them through _landed() and therefore cannot disagree.  A run that predates
    the JSONL says its frames are unrecorded; a run still emitting is
    "running", and it is never reported as a miss."""
    # The events file is only ever read for ONE tag's `req` rows, so ask the
    # index (built once per file state) instead of re-parsing the whole 19 MB
    # per call - that is what made a restart take minutes.
    if rows is None:
        rows = [r for r in _tail_event_rows()
                if r.get("kind") == "req"
                and (r.get("tag") or "") == tag]
    st = {"tag": tag, "events": False, "verdict": "no-events",
          "frames": {"served": 0, "missing": 0}, "frames_recorded": False,
          "batches": 0, "landed": 0, "spray": False, "stopped_at": "",
          "D": "", "assets": [], "beacons": 0, "reqs": 0, "frame_reports": 0,
          "decoys": 0, "source": "beacons.log", "live": False, "last": ""}
    seen = set()
    for row in rows:
        if (row.get("tag") or "") != tag or row.get("kind") != "req":
            continue
        path = row.get("path") or ""
        st["reqs"] += 1
        st["events"] = True
        st["source"] = "w18-events.jsonl + beacons.log"
        if _is_decoy(path):
            st["decoys"] += 1     # expected font 404, never a fault
            continue
        if not FRAME_PATH.search(path):
            continue
        st["frames_recorded"] = True
        code = row.get("status")
        if code == 200:
            st["frames"]["served"] += 1
        elif isinstance(code, int) and 300 <= code < 400:
            pass          # a redirect hop: the client follows it, not a fault
        else:
            st["frames"]["missing"] += 1
            if path not in seen:
                seen.add(path)
                st["assets"].append(path)
    # The beacon records come from the caller when it already decoded them;
    # otherwise use the bounded tail reader, never a whole-history scan.
    last_ts = 0.0
    for stamp, stage, flat in (_tail_beacon_recs(tag) if recs is None
                               else recs):
        st["beacons"] += 1
        st["stopped_at"] = stage
        st["last"] = stamp
        last_ts = max(last_ts, _epoch(stamp))
        if stage.startswith("frame"):
            st["frame_reports"] += 1
        elif stage.startswith("batch"):
            st["batches"] += 1
            st["landed"] = max(st["landed"], _landed(flat))
            if _flag_in(flat, "spray"):
                st["spray"] = True
        elif stage == "D":
            st["D"] = _field(flat, "D")
    st["assets"].sort()
    st["live"] = (bool(last_ts) and st["stopped_at"] not in TERM
                  and (time.time() - last_ts) < IDLE)
    if not st["beacons"] and not st["reqs"]:
        return st
    if st["events"] and st["assets"]:
        st["verdict"] = "asset-missing"     # a 404 frame never becomes a landing
    elif st["live"]:
        st["verdict"] = "running"
    elif not st["batches"]:
        st["verdict"] = "no-reclaim-report"
    elif st["landed"] >= NEED:
        st["verdict"] = "landed"
    elif st["landed"] > 0:
        st["verdict"] = "partial"
    else:
        st["verdict"] = "reclaim-miss"
    return st


# ---- boot/document verdict (derived, read-only) --------------------------
#
# layer1 is the freeing frame's stage probe: one dump per allocation class, and
# a class takes the chunk when its dump's clientX is a pointer instead of 0x0.
# uc1 is the 150-resolver stage, pe the 3000-PointerEvent stage, so the pair
# names the wall:
#   both hit        -> GOOD (our allocations take the chunk)
#   one hit         -> BAD (bucket): the chunk went to a class inside the bucket
#   neither hit     -> BAD (no-class): no class we allocate took it at all
# A run with stage records missing is UNKNOWN, never a miss.
#
# layer2 is the page's own /D read: any non-zero D is LANDED.  The verdict is
# READY only when layer2 is LANDED and /pl/install ret:true, /pl/selftest
# ok:true and /pl/phasec ok:true all arrived.
L1_GOOD = "\u2705 GOOD"
L1_BUCKET = "\u274c BAD (bucket)"
L1_NOCLASS = "\u274c BAD (no-class)"
L1_UNKNOWN = "\u26a0 UNKNOWN"
L2_LANDED = "\u2705 LANDED"
L2_MISSED = "\u274c MISSED"
L2_UNKNOWN = "\u26a0 UNKNOWN"
V_READY = "\u2705 READY"
V_NOT = "\u274c NOT READY"


def _nonzero_hex(value):
    s = str(value if value is not None else "").strip().strip('"').lower()
    if not s or s == "0":
        return False
    try:
        return int(s, 16 if s.startswith("0x") else 10) != 0
    except ValueError:
        return False


def _bool_in(text, name):
    """'ret=true', '"ret":true', 'ok=1' -> True/False; absent -> None."""
    m = re.search(r'"%s"\s*:\s*(true|false|1|0)(?![0-9a-z])' % name, text or "")
    if not m:
        m = re.search(r'(?:^|[ ])%s=(?:"?)(true|false|1|0)(?![0-9a-z])' % name,
                      text or "")
    if not m:
        return None
    return m.group(1) in ("true", "1")


def _probe_hit(text):
    """One stage dump's clientX: pointer -> True, 0x0 -> False, absent -> None."""
    m = re.search(r'"clientX"\s*:\s*"(0x[0-9a-fA-F]+)"', text or "")
    return None if not m else _nonzero_hex(m.group(1))


def _stage_hit(text, name):
    """One entry of a batch/done `stages` array: did `name` take the chunk?.

    The compact flat form separates stage objects with `},{`; splitting there
    keeps a truncated entry from borrowing the next stage's clientX."""
    for part in (text or "").split("},{"):
        if '"stage":"%s"' % name in part:
            return _probe_hit(part)
    return None


# Why a stage probe is unavailable.  A missing uc1/pe is never guessed, and
# the three real causes have different fixes, so the derived view names one:
#   page-no-stage      the page (or its run URL) does not ask for the absent
#                      stage: w18-final.html's default list has no uc1.  The
#                      run's page request is resolved from w18-events.jsonl.
#   run-early-exit     the run stopped before the stages ran: no /D at all,
#                      or no /batch* payload.  /D precedes the stage spray.
#   payload-truncated  /batch3 was cut at the phone's 3,400-char slice while
#                      separate stage/* beacons prove the page did run them.
#   no-data            nothing in the log for this tag.
UNKNOWN_REASONS = ("page-no-stage", "run-early-exit", "payload-truncated",
                   "no-data")


def _page_file(path):
    """Map a served page path to its file on disk (or '' when it is gone)."""
    if not path:
        return ""
    if path.startswith(ALIAS):
        name = path[len(ALIAS):]
        fp = os.path.join(FRAMES_DIR, name)
        if not os.path.isfile(fp) and name and "/" not in name:
            # A plain checkout keeps chainframe.html at the root (no frames/).
            fp = os.path.join(ROOT, name)
        return fp
    return os.path.join(ROOT, path.lstrip("/"))


def _run_page(tag):
    """(path, query) of the page request that started one run.

    w18-events.jsonl records the request with q.u == the run tag.  A later
    viewer load (w18preflight.html?u=<tag>) carries the same tag, so the first
    asset request wins; it is the page whose JS built the stage list."""
    fallback = None
    rows = _tail_event_rows()
    for row in rows:
        if row.get("kind") != "req" or (row.get("tag") or "") != tag:
            continue
        path = row.get("path") or ""
        if not path.lower().endswith(".html"):
            continue
        q = row.get("q") or {}
        if fallback is None:
            fallback = (path, q)
        if str(q.get("u") or "") == tag and row.get("stage") == "asset":
            return path, q
    return fallback or ("", {})


def _page_stages(path, q):
    """The stage names a run asked its page for (None when unreadable).

    The run URL's ?stages2= (the page's override key, which wins there) or
    ?stages= wins -- that is what the page passes to its chain frame;
    otherwise the page's own default list is read from the file."""
    raw = str(q.get("stages2") or q.get("stages") or "").strip()
    if raw:
        return {s.strip() for s in raw.split(",") if s.strip()}
    fp = _page_file(path)
    if not fp or not os.path.exists(fp):
        return None
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    m = re.search(r"STAGES\s*=\s*(?:q\.get\(['\"]stages2?['\"]\)\s*\|\|\s*)?"
                  r"(?:q\.get\(['\"]stages['\"]\)\s*\|\|\s*)?"
                  r"['\"]([^'\"]+)['\"]", text)
    if not m:
        return None
    return {s.strip() for s in m.group(1).split(",") if s.strip()}


def _boot_class(boot):
    """`boot_mode`: the class token only, no lever and no slash.

    The states are kept apart: `boot_mode` is what the draw was, `recovery`
    is what changes it.  `boot` (the label) keeps its own wording; this is
    the machine-readable class beside it.
    """
    if boot == "good":
        return "good"
    if boot == "bucket":
        return "bad(bucket)"
    if boot == "no-class":
        return "bad(no-class)"
    return "unknown"


def _recovery(boot, doc, ready, reason):
    """`recovery`: the lever, one row per case, from the corrected brief.

    | case                                    | recovery |
    |-----------------------------------------|----------|
    | good + none (doc LANDED, all3)           | none     |
    | good + doc MISSED                        | reload   |
    | run-early-exit                           | reload   |
    | bucket                                   | page     |
    | no-class                                 | reboot   |
    | page-no-stage                            | page     |
    | payload-truncated / no-data              | none     |

    `reload` is a new process on the same boot (the class is right, the free
    list missed, or the run stopped before its stages); `page` is a
    stage-carrying page (or a 416-class carrier instead of our 408), reachable
    with no reboot; `reboot` is a class we do not have, so only a new boot
    changes which class takes the chunk; `none` is nothing left to fix here.
    `langcheck` is outside the eight rows: the boot is good and LANDED, but
    all3 is short or /D is missing, so the open question is the page's own
    build/gates, not the draw (same reading as the fold-in version).
    """
    if boot == "good":
        if doc == L2_MISSED:
            return "reload"
        if doc == L2_LANDED and ready:
            return "none"
        return "langcheck"               # LANDED without all3, or no /D yet
    if boot == "bucket":
        return "page"
    if boot == "no-class":
        return "reboot"
    return {
        "run-early-exit": "reload",
        "page-no-stage": "page",
        "payload-truncated": "none",
        "no-data": "none",
    }.get(reason or "", "none")


def _unknown_reason(missing, records, has_d, has_batch, batch3_bad,
                    separate_stage, page, q):
    """Name the cause of an UNKNOWN boot from the log, never by guessing."""
    if not records:
        return "no-data"
    expected = _page_stages(page, q)
    if expected is not None and any(name not in expected for name in missing):
        return "page-no-stage"
    if not has_d or not has_batch:
        return "run-early-exit"
    if batch3_bad and separate_stage:
        return "payload-truncated"
    return "no-data"


def _verdict_fields(tag):
    """layer1/layer2/verdict for one run, derived from its beacons only.

    Stage probes may be pushed under the run tag or under its per-batch tag
    (<tag>b<N>), so both are read; batch/done payloads carrying `stages` are
    the fallback when the separate stage beacons are absent."""
    uc1 = pe = D = install = selftest = phasec = None
    run_at = ""
    records = 0
    has_d = has_batch = batch3_bad = separate_stage = False
    fam = re.compile(r"^%sb\d+$" % re.escape(tag)) if tag else None
    for line in _tail_lines(LOG):
        f = line.rstrip("\n").split(" ", 2)
        if len(f) != 3 or not f[2].startswith(BEACON):
            continue
        t, event, _text, flat = decode_beacon(f[2])
        if not t:
            continue
        same = bool(tag) and t == tag
        family = bool(fam and fam.match(t))
        if not (same or family):
            continue
        records += 1
        if event.startswith("stage/"):
            separate_stage = True
        if same and event == "D":
            has_d = True
        if same and event.startswith("batch"):
            has_batch = True
        if same and event == "batch3":
            body = unquote_plus(f[2].partition("?")[2])
            try:
                json.loads(body)
            except ValueError:
                batch3_bad = True
        if event != "preflight" and not event.startswith("drv/"):
            run_at = f[0]      # the run's own end, not the viewer's beacon
        if same:
            if event == "D":
                D = _field(flat, "D")
            elif event == "pl/install":
                install = _bool_in(flat, "ret")
            elif event == "pl/selftest":
                selftest = _bool_in(flat, "ok")
            elif event == "pl/phasec":
                phasec = _bool_in(flat, "ok")
        if event == "stage/uc1":
            uc1 = _probe_hit(flat)
        elif event == "stage/pe":
            pe = _probe_hit(flat)
        elif "stages" in flat:
            hit = _stage_hit(flat, "uc1")
            if hit is not None:
                uc1 = hit
            hit = _stage_hit(flat, "pe")
            if hit is not None:
                pe = hit
    missing = []
    if uc1 is None:
        missing.append("uc1")
    if pe is None:
        missing.append("pe")
    if D is None:
        missing.append("D")
    if install is None:
        missing.append("pl/install.ret")
    if selftest is None:
        missing.append("pl/selftest.ok")
    if phasec is None:
        missing.append("pl/phasec.ok")
    unknown_reason = None
    page = ""
    if uc1 is None or pe is None:
        page, q = _run_page(tag)
        unknown_reason = _unknown_reason(
            [n for n in missing if n in ("uc1", "pe")], records, has_d,
            has_batch, batch3_bad, separate_stage, page, q)
        layer1 = "%s (%s)" % (L1_UNKNOWN, unknown_reason)
        boot = "unknown"
    elif uc1 and pe:
        layer1, boot = L1_GOOD, "good"
    elif uc1 or pe:
        layer1, boot = L1_BUCKET, "bucket"
    else:
        layer1, boot = L1_NOCLASS, "no-class"
    if D is None or str(D).strip() == "":
        layer2 = L2_UNKNOWN
    else:
        layer2 = L2_LANDED if _nonzero_hex(D) else L2_MISSED
    ready = (layer2 == L2_LANDED and install is True
             and selftest is True and phasec is True)
    no_auto_equiv = (boot == "unknown" and _nonzero_hex(D)
                     and install is True and selftest is True
                     and phasec is True)
    if no_auto_equiv:
        # no-automation holds have no stage dumps (uc1/pe) but the gates +
        # nonzero D are the documented equivalent of a GOOD boot.
        layer1 = L1_GOOD + " (no-automation gates)"
        boot = "good"
        unknown_reason = None
    return {"boot": layer1, "boot_mode": _boot_class(boot),
            "recovery": _recovery(boot, layer2, ready, unknown_reason),
            "doc": layer2,
            "run_verdict": V_READY if ready else V_NOT,
            "run_at": run_at, "unknown_reason": unknown_reason,
            "run_page": page,
            "probe": {"uc1": uc1, "pe": pe, "D": D, "install": install,
                      "selftest": selftest, "phasec": phasec,
                      "no_automation": bool(no_auto_equiv)},
            "missing": missing}


def _read_boot_lock_readonly():
    """Boot lock summary for /status (session/mode/draw only, no UDID)."""
    path = os.path.join(DATA, "state", "boot-lock.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            j = json.load(fh)
        if not isinstance(j, dict):
            return {}
        return {"session": j.get("session") or "",
                "mode": j.get("mode") or "",
                "draw": j.get("draw") or "",
                "locked_at": j.get("locked_at") or ""}
    except (OSError, ValueError):
        return {}


def _recovery_telemetry(tag=None):
    """Read-only recovery telemetry for /status: boot/probe/reload/listener.

    Never exposes device UDID, key material or cookies; only session ids
    already published by the boot lock and derived counters/timestamps.
    """
    import pwn_preflight as _pf
    tag = tag if tag is not None else _newest_tag()
    now = time.time()
    stages = []
    probe_d = None
    probe_d_evidence = None
    last_event = ""
    last_ts = None
    first_ts = None
    stage_times = {}
    for line in _tail_lines(LOG):
        ev_any = _pf.parse_beacon_line(line) if tag else None
        if ev_any and ev_any.get("stage") == "probeD":
            pp = ev_any.get("payload") or {}
            probe_d_evidence = {
                "tag": ev_any.get("tag") or "",
                "D": str(pp.get("D") or ""),
                "ts": ev_any.get("ts") or "",
            }
        ev = ev_any if (ev_any and
                        (tag is None or ev_any.get("tag") == tag)) else None
        if not ev or not ev.get("stage"):
            continue
        st = ev["stage"]
        stages.append(st)
        last_event = st
        ts = _pf._ts_epoch(ev.get("ts") or "")
        if ts is not None:
            if first_ts is None or ts < first_ts:
                first_ts = ts
            last_ts = ts
            if st not in stage_times:
                stage_times[st] = ts
        if st == "probeD":
            p = ev.get("payload") or {}
            probe_d = p.get("D", probe_d)
    page_gets = 0
    reloads = 0
    first_req_ts = None
    try:
        for row in _tail_event_rows():
            if (row.get("kind") != "req"
                    or (row.get("tag") or "") != (tag or "")):
                continue
            p = str(row.get("path") or "")
            if p.endswith(".html"):
                page_gets += 1
                ts = _pf._ts_epoch(row.get("ts") or "")
                if ts is not None and first_req_ts is None:
                    first_req_ts = ts
        reloads = max(0, page_gets - 1)
    except Exception:
        pass
    def _rel(name, base=None):
        if name not in stage_times:
            return None
        base = base if base is not None else first_ts
        if base is None:
            return None
        return round(max(0.0, stage_times[name] - base), 1)
    if "hold" in stages or "final" in stages or "sum" in stages:
        phase = "hold"
    elif "pl/phasec" in stages or "pl/selftest" in stages:
        phase = "gates"
    elif "pl/restored" in stages or "nc/done" in stages:
        phase = "restored"
    elif "D" in stages:
        phase = "landing"
    elif "pool" in stages:
        phase = "pool"
    elif stages:
        phase = "open"
    else:
        phase = "unknown"
    active = []
    try:
        active = _pf.active_tags(DATA, now=now)
    except Exception:
        pass
    lock = _read_boot_lock_readonly()
    recovery_probe = None
    recovery_probe_d = None
    try:
        with open(os.path.join(DATA, "state", "recovery.json"), "r",
                  encoding="utf-8") as fh:
            rj = json.load(fh)
        if isinstance(rj, dict):
            recovery_probe_d = rj.get("probeD")
            recovery_probe = rj.get("probe")
    except (OSError, ValueError):
        pass
    listener = {
        "port": PORT,
        "scheme": "http" if TLS_MODE == "http" else "https",
        "tls_mode": TLS_MODE,
        # Additive read-only identity: the boringfail DNS host this listener
        # is actually serving (None for CA/HTTP/fallback).  Never a secret.
        "public_host": PUBLIC_HOST,
    }
    return {
        "tag": tag,
        "boot_session": lock.get("session") or "",
        "boot_lock_mode": lock.get("mode") or "",
        "boot_lock_draw": lock.get("draw") or "",
        "probe_phase": phase,
        "first_req_s": (round(max(0.0, first_req_ts - first_ts), 1)
                        if first_req_ts is not None and first_ts is not None
                        else None),
        "s1built_s": _rel("s1built"),
        "setup_s": _rel("setup"),
        "probeD": probe_d,
        "probeD_evidence": probe_d_evidence,
        "recovery_probeD": recovery_probe_d,
        "recovery_probe": recovery_probe,
        "age_s": round(max(0.0, now - last_ts), 1) if last_ts else None,
        "last_event": last_event,
        "page_gets": page_gets,
        "reloads": reloads,
        "active_tags": active,
        "duplicate_tags": active if len(active) > 1 else [],
        "listener": listener,
    }


def _newest_tag():
    """The tag on the newest beacon line ("" when the log is empty)."""
    tag = ""
    for line in _tail_lines(LOG):
        f = line.rstrip("\n").split(" ", 2)
        if len(f) != 3 or not f[2].startswith(BEACON):
            continue
        t, _event = _split(f[2])
        if t:
            tag = t
    return tag


def _verdict_line(st):
    """One plain line: tag, what the evidence says, and why."""
    if st["verdict"] == "asset-missing":
        return "%s \u00b7 asset 404: %s \u00b7 %d frame(s) missing, %d served \u00b7 " \
               "NOT a reclaim miss: the frame never loaded" % (
                   st["tag"], ", ".join(st["assets"][:3]), st["frames"]["missing"],
                   st["frames"]["served"])
    if st["verdict"] == "no-events" and not st["batches"]:
        return "%s \u00b7 no beacons and no event lines yet" % st["tag"]
    frames = st["frames"]["served"] + st["frames"]["missing"]
    if st["frames_recorded"]:
        frame_txt = "frames %d/%d served" % (st["frames"]["served"], frames)
    elif st["events"]:
        frame_txt = "no frame request seen"
    else:
        frame_txt = "frames unrecorded (pre-events run)"
    if st["verdict"] == "running":
        return "%s \u00b7 running (not final) \u00b7 reclaim landed %d/%d so far \u00b7 " \
               "%s \u00b7 last %s \u00b7 from %s" % (
                   st["tag"], st["landed"], st["batches"], frame_txt,
                   st["stopped_at"] or "?", st["source"])
    return "%s \u00b7 %s \u00b7 reclaim landed %d/%d \u00b7 %s \u00b7 " \
           "spray %s \u00b7 stopped at %s \u00b7 from %s" % (
               st["tag"], st["verdict"], st["landed"], st["batches"], frame_txt,
               "yes" if st["spray"] else "no", st["stopped_at"] or "?", st["source"])


# ---- error taxonomy ------------------------------------------------------
#
# One run gets exactly one code.  CODE is the complete set (E_GATE:<name> is
# one code per gate), WHY is the one-line cause, HINT is the one-line next
# step.  This is the repo's error-taxonomy classifier carried
# onto this server's _run_state(), so `w18log --diagnose <tag>` can name a
# code here without the taxonomy's own server.py.  A code derived from the
# absence of a beacon is always marked `mapping-only`, never a miss.
CRASHES = os.path.join(DATA, "crashes.tsv")

CODE = {
    "E_RENDERER": (
        "the page did not run in plain com.apple.WebKit.WebContent",
        "load the page in plain WebContent (https, no hardened mode); a "
        "hardened renderer has not measured the reclaim"),
    "E_ASSET_MISSING": (
        "a required same-origin asset 404-ed, so the frame never ran",
        "run `w18log --preflight <page-url>`; a missing frame reads exactly "
        "like a spray miss"),
    "E_FRAME": (
        "the frame was served but never ran (no frame beacon)",
        "assert the frame itself (`/frames/chainframe.html`); a 200 page "
        "that never beacons is a frame that never ran"),
    "E_NO_DRAW": (
        "the reclaim never landed (0 of N batches)",
        "preflight, spend bare wheel loads, and reboot on a cold draw - a "
        "miss is a per-boot property, not a build property"),
    "E_PAINT": (
        "the renderer died in RenderLayer::paintLayer",
        "pull the crash report; a paintLayer death after the last stage is "
        "not a gate and not a reclaim miss"),
    "E_STALL": (
        "a decode write never settled (pageY=0 or err:\"pw\")",
        "fix the write stage before reading the chain; a stalled write is not "
        "a missed reclaim"),
    "E_TIMEOUT": (
        "no terminal beacon arrived within the idle window",
        "treat the run as unknown, not as a miss; rerun a fresh tag after "
        "`w18log --preflight`"),
    "E_PROFILE": (
        "the page's build is not one the chain knows",
        "use a known profile (27.0, 27.0.1 or 26.6) before attributing "
        "anything to the reclaim"),
    "E_BAD_CTX": (
        "plain http to a non-loopback host runs in WebContent.EnhancedSecurity",
        "load over https (or localhost) and rerun; that process is not the "
        "one the constants were measured in"),
    "E_DONE": (
        "the run reached a terminal stage",
        "read the terminal stage and the landed/gates line, not the absence "
        "of a beacon"),
}
GATES = ("anchor", "e2", "e2r", "e5", "e7", "D", "budget")
# A gate name that is *not* on the chain but still stops it: the E3 nopool
# check and the two retarget probes.  They are named the same way.
GATE_EXTRA = ("w2", "ta", "nopool", "e3")

def _crash_of(tag):
    """The crash receipt for a run: a `crashes.tsv` row, or {}.

    One row per real crash report, tab-separated:
        <tag>   <procName>   <faulting frame>
    It is evidence, never a guess: a run without a row has no crash receipt.
    The file is optional, so the live pwn keeps working before one exists."""
    try:
        with open(CRASHES, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                f = line.split("\t")
                if len(f) >= 2 and f[0] == tag:
                    return {"proc": f[1], "frame": (f[2] if len(f) > 2 else ""),
                            "raw": line}
    except OSError:
        pass
    return {}


def _last_rec(recs, name):
    """The newest (stage, payload) whose stage is exactly `name` (or starts)."""
    for _stamp, stage, text in reversed(recs):
        if stage == name or stage.startswith(name):
            return stage, text
    return "", ""


def _false(text):
    """True when a payload says ok:false / "ok":false."""
    return bool(re.search(r'"ok"\s*:\s*false|(?:^|[ ])ok=(?:false|0)(?![0-9a-z])',
                          text or ""))


def _write_miss(text):
    """True when a write payload says pageY=0 or err:"pw" (never settled)."""
    if not text:
        return False
    if re.search(r'"err"\s*:\s*"', text) or re.search(r"(?:^|[ ])err=", text):
        return True
    pagey = _field(text, "pageY")
    return pagey in ("0", "0x0", "0x0000000000000000")


def _classify(st, recs, crash):
    """(code, why, hint, receipt) for one run - exactly one code.

    Precedence is a real terminal fact first, then a gate, then a draw.  A
    crash report is evidence for E_PAINT / E_BAD_CTX / E_RENDERER; absence of
    a beacon alone is never used without saying "mapping-only" in `receipt`."""
    stopped = st.get("stopped_at") or "?"
    if not st.get("beacons") and not st.get("reqs"):
        return ("", "no beacon and no event line for this tag yet",
                "run the page once, then read it back", "mapping-only")
    if st.get("live") and not st.get("assets"):
        return ("", "still running (not final); last %s" % stopped,
                "wait for a terminal beacon before scoring the run",
                "mapping-only")
    if st.get("assets"):
        path = st["assets"][0]
        return ("E_ASSET_MISSING",
                "%s 404 -> frame never ran; run `w18log --preflight`" % path,
                CODE["E_ASSET_MISSING"][1],
                "beacon+req" if st.get("events") else "beacon")
    if crash:
        proc = crash.get("proc") or ""
        frame = crash.get("frame") or ""
        if "paintLayer" in frame:
            return ("E_PAINT",
                    "died in %s after %s" % (frame, stopped),
                    CODE["E_PAINT"][1], "crash")
        if "EnhancedSecurity" in proc:
            return ("E_BAD_CTX",
                    "crash in %s (plain http + non-loopback)" % proc,
                    CODE["E_BAD_CTX"][1], "crash")
        if "WebContent" not in proc:
            return ("E_RENDERER",
                    "crash in %s (not plain WebContent)" % (proc or "?"),
                    CODE["E_RENDERER"][1], "crash")
    # A preflight beacon carries its own disposition.
    pre_stage, pre = _last_rec(recs, "preflight")
    if pre_stage and len(recs) == 1 and _field(pre, "v") == "READY":
        return ("E_DONE", "preflight READY; the chain may run",
                CODE["E_DONE"][1], "beacon")
    if pre_stage:
        proto = _field(pre, "p")
        known = _field(pre, "known")
        if (proto == "http" or proto.startswith("http:")) and \
                _field(pre, "r") == "hardened":
            return ("E_BAD_CTX",
                    "preflight p=%s r=hardened; the run is not in plain WebContent"
                    % (proto or "http"),
                    CODE["E_BAD_CTX"][1], "mapping-only")
        if known in ("0", "false") or _field(pre, "v") == "BLOCKED":
            if _field(pre, "sc") in ("0", "false"):
                return ("E_RENDERER",
                        "preflight sc=0; not a secure context",
                        CODE["E_RENDERER"][1], "mapping-only")
            return ("E_PROFILE",
                    "preflight known=0 ver=%s" % (_field(pre, "ver") or "unknown"),
                    CODE["E_PROFILE"][1], "mapping-only")
    # A frame that was served but never reported is not a reclaim miss.
    if _last_rec(recs, "frame_timeout")[0]:
        return ("E_FRAME",
                "frame_timeout at %s; the frame never ran" % stopped,
                CODE["E_FRAME"][1], "mapping-only")
    # The build gate comes before any reclaim number.
    build_stage, build = _last_rec(recs, "build")
    if build_stage and _field(build, "known") in ("0", "false"):
        return ("E_PROFILE",
                "build %s known:false" % (_field(build, "key") or "unknown"),
                CODE["E_PROFILE"][1], "beacon")
    # A write that never settled is not a missed reclaim.
    write_stage, write = _last_rec(recs, "write")
    if write_stage and _write_miss(write):
        detail = _field(write, "err")
        if not detail:
            pagey = _field(write, "pageY")
            detail = ("pageY=%s" % pagey) if pagey else "err=pw"
        return ("E_STALL",
                "decode write never settled (%s)" % detail,
                CODE["E_STALL"][1], "beacon")
    # A named gate that stopped the chain, not the build.
    for name in GATE_EXTRA + GATES:
        if name == "nopool":
            continue
        stage, text = _last_rec(recs, name)
        if not stage:
            continue
        if name == "D":
            continue
        if _false(text):
            return ("E_GATE:%s" % name,
                    "gate %s ok:false at %s" % (name, stage),
                    "inspect %s in the raw beacons; the chain stopped "
                    "there, not the build" % name,
                    "beacon")
    np_stage, np = _last_rec(recs, "nopool")
    if np_stage:
        return ("E_GATE:e3",
                "E3 nopool stopped the chain (%s)" % (
                    _field(np, "b") and "b=%s" % _field(np, "b") or "nopool"),
                "inspect E3: a nopool class is not a missed reclaim",
                "beacon")
    if stopped in GATES and stopped != "budget":
        _stage, text = _last_rec(recs, stopped)
        if not _false(text):
            return ("E_GATE:%s" % stopped,
                    "the chain stopped at gate %s" % stopped,
                    "inspect %s in the raw beacons; the chain stopped "
                    "there, not the build" % stopped, "beacon")
    # A live run is not a miss, and a finished one is not a claim.
    if not st.get("live") and st.get("batches") and st.get("landed", 0) == 0:
        return ("E_NO_DRAW",
                "reclaim never landed: 0/%d batches" % st["batches"],
                CODE["E_NO_DRAW"][1], "beacon")
    if st.get("batches") and st.get("landed", 0) > 0:
        return ("E_DONE",
                "reclaim landed %d/%d; stopped at %s" % (
                    st["landed"], st["batches"], stopped),
                CODE["E_DONE"][1], "beacon")
    if stopped in ("done", "budget", "probeok", "wdone") or (
            stopped == "final" and st.get("landed", 0) > 0):
        return ("E_DONE",
                "terminal stage %s; reclaim landed %d/%d" % (
                    stopped, st.get("landed", 0), st.get("batches", 0)),
                CODE["E_DONE"][1], "beacon (the code field is new)")
    if not st.get("live") and st.get("beacons"):
        return ("E_TIMEOUT",
                "no terminal beacon; last %s, %d beacon(s)" % (
                    stopped, st["beacons"]),
                CODE["E_TIMEOUT"][1], "mapping-only")
    if not st.get("beacons") and st.get("reqs"):
        return ("E_TIMEOUT",
                "no beacon for this run; only %d req line(s) (the page was "
                "served, the chain never reported)" % st["reqs"],
                CODE["E_TIMEOUT"][1], "mapping-only")
    return ("E_DONE",
            "terminal stage %s" % stopped,
            CODE["E_DONE"][1], "beacon (the code field is new)")



def diagnose(tag, rows=None):
    """The one code for a run, plus its hint and raw evidence.

    `rows` is the w18-events.jsonl view (for frames/assets); the raw
    beacons.log lines are read here so --diagnose prints them unchanged."""
    st = _run_state(tag, rows)
    recs = _recs_of(tag)
    crash = _crash_of(tag)
    code, why, hint, receipt = _classify(st, recs, crash)
    stages = []
    for _stamp, stage, _flat in recs:
        if stage and (not stages or stages[-1] != stage):
            stages.append(stage)
    keep = {"batch1", "batch2", "batch3", "batch4", "nopool", "xerr", "write",
            "D", "frame_timeout", "build", "probeok"}
    if st["stopped_at"]:
        keep.add(st["stopped_at"])
    evidence = []
    try:
        with open(LOG, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                f = line.rstrip("\n").split(" ", 2)
                if len(f) != 3 or not f[2].startswith(BEACON):
                    continue
                t, event, _text, _flat = decode_beacon(f[2])
                if t == tag and event in keep:
                    evidence.append(line.rstrip("\n"))
    except OSError:
        pass
    events = []
    for row in (_rows() if rows is None else rows):
        if (row.get("tag") or "") != tag or row.get("kind") != "req":
            continue
        if (row.get("verdict") or "") == "asset-missing":
            events.append(json.dumps(row, separators=(",", ":"),
                                     ensure_ascii=False))
    return {"tag": tag, "code": code, "why": why, "hint": hint,
            "stages": stages, "receipt": receipt,
            "evidence": evidence[-4:], "events": events[-3:], "crash": crash}


# ---- readable beacons ----------------------------------------------------
#
# decode_beacon() is the one place a raw "/beacon/..." path becomes fields,
# so beacons-decoded.log, /status?human=1 and the live log view always agree.

def _json(value):
    """One JSON value, compact, single line; long arrays keep the head + "...".

    With no long array this is exactly json.dumps(value, ensure_ascii=False,
    separators=(",", ":"))."""
    if isinstance(value, list):
        head = [_json(v) for v in value[:MAX_ARRAY]]
        if len(value) > MAX_ARRAY:
            head.append("\u2026")
        return "[" + ",".join(head) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _json(v)
                              for k, v in value.items()) + "}"
    return json.dumps(value, ensure_ascii=False)


def _kv(text):
    """'ok=true&spray=false' -> 'ok=true spray=false' (a bare flag keeps its name)."""
    return " ".join(p for p in text.split("&") if p)


def _split(path):
    """'/beacon/a1b2c%2Fpool?...' -> ('a1b2c', 'pool'); the payload is skipped."""
    p = path.partition("?")[0]
    seg = unquote_plus(p[len(BEACON):]) if p.startswith(BEACON) else unquote_plus(p)
    tag, _, event = seg.partition("/")
    return tag, event


def decode_beacon(path):
    """'/beacon/a1b2c%2Fpool?%7B%22b%22%3A128%7D' -> (tag, event, text, line).

    text is the payload as a human reads it: compact JSON when the payload
    is JSON, 'k=v' pairs otherwise.  line is the flattened log form:
    top-level JSON keys as k=v, nested objects and arrays as compact JSON."""
    tag, event = _split(path)
    body = unquote_plus(path.partition("?")[2])
    if body[:1] in ("{", "["):
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        else:
            text = _json(value)
            if isinstance(value, dict):
                line = " ".join("%s=%s" % (k, _json(v)) for k, v in value.items())
            else:
                line = text
            return tag, event, text, line or "-"
    text = _kv(body)
    return tag, event, text, text or "-"


def fmt_line(line):
    """One raw '<stamp> <ip> <path>' line -> one decoded log line."""
    f = line.rstrip("\n").split(" ", 2)
    if len(f) != 3:
        return ""
    tag, event, _text, flat = decode_beacon(f[2])
    return "%s %s %s %s %s" % (f[0], f[1], tag or "-", event or "-", flat)


# ---- run grouping (the decoded view) -------------------------------------
#
# No timers and no threads in the request path: a run is summarised when the
# next beacon arrives and sees it finished (or at start-up for old runs).  The
# decoded log is derived from beacons.log and rebuilt once at start-up, so a
# restart never duplicates a summary and history reads correctly.

_runs = {}      # tag -> [(stamp, event, flat payload), ...]
_ended = {}     # tag -> len(_runs[tag]) at its last summary
_LOCK = threading.Lock()


def _epoch(stamp):
    try:
        return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return 0.0


def _failed(rec):
    """True when a stage is how a chain dies (/anchor with ok=false, /xerr...)."""
    _stamp, event, text = rec
    if event in END or not event:
        return False
    return event in FAIL or "fail" in event or (
        event.startswith("anchor") and ("fail" in text or "false" in text))


def _over(rec, now, after=None):
    """True when a run's last beacon looks like its end.

    after: the next record's stamp, when this is not the newest beacon."""
    if rec[1] in END or _failed(rec):
        return True
    quiet = (_epoch(after) - _epoch(rec[0])) if after else (now - _epoch(rec[0]))
    return quiet >= IDLE


def _field(text, name):
    """One payload field as text: 'k=v' or '"k":"v"' (a cut JSON too)."""
    m = re.search(r'"%s"\s*:\s*"([^"]*)"' % name, text)
    if m:
        return m.group(1)
    m = re.search(r'(?:^|[ ])%s=("?)([^" ]*)' % name, text)
    return m.group(2) if m else ""


def _flag_in(text, name):
    """True when a payload says <name>=true or "<name>":true."""
    if re.search(r'"%s"\s*:\s*(?:true|1)(?![0-9a-z])' % name, text):
        return True
    return bool(re.search(r"(?:^|[ ])%s=(?:true|1)(?![0-9a-z])" % name, text))


def _landed(text):
    """The numeric 'landed' of one batch payload, on a 0..N scale.

    'landed=3 hit=true' -> 3, and a cut JSON '{"landed":3,…' -> 3.  The old
    counter matched only the literal `landed=(1|true)`, so a 1,2,3 run printed
    'reclaim landed 1/3'; the second half of that bug was the phone's
    `.slice(0,3500)`, which cuts every big `batchN` into invalid JSON."""
    m = re.search(r"""landed"?\s*[:=]\s*([0-9]+)(?![0-9a-z])""", text)
    if m:
        return int(m.group(1))
    return 1 if re.search(r"""landed"?\s*[:=]\s*(?:true)(?![0-9a-z])""", text) else 0


def _gates(recs):
    return [e for _s, e, _t in recs if GATE.match(e)]


def _sentence(recs):
    """The run in one plain line: 'reclaim landed 2/3; stopped at a5'."""
    batches = [t for _s, e, t in recs if e.startswith("batch")]
    landed = sum(1 for t in batches if _landed(t) > 0)
    lead = ("reclaim landed %d/%d" % (landed, len(batches))) if batches else \
        "no reclaim report"
    return "%s; stopped at %s%s" % (lead, recs[-1][1] or "?",
                                    " (failed)" if _failed(recs[-1]) else "")


def _block(tag, recs, st=None):
    """The short summary block for one run (no leading blank line)."""
    st = _run_state(tag) if st is None else st
    out = ["== %s == %d beacons, last %s" % (tag, len(recs), recs[-1][0])]
    if st["frames_recorded"]:
        frame_faults = st["frames"]["missing"]
        out.append("frames: %d/%d served, %d missing" % (
            st["frames"]["served"], st["frames"]["served"] + frame_faults,
            frame_faults))
        if st["assets"]:
            out.append("assets: %s" % ", ".join(
                p + " 404" for p in st["assets"][:3]))
            out.append("run did not start: asset 404, not a reclaim miss")
    else:
        out.append("frames: unrecorded (this run predates w18-events.jsonl)"
                   if not st["events"]
                   else "frames: none seen (no /nolldb/ request for this run)")
    out.append("gates: %s" % (", ".join(_gates(recs)) or "none"))
    out.append(_sentence(recs))
    return "\n".join(out)


def _write(tag, recs, st=None):
    """Append one summary block to the decoded log and stdout (lock held)."""
    try:
        empty = os.path.getsize(DECODED) == 0
    except OSError:
        empty = True
    text = _block(tag, recs, st)
    _ended[tag] = len(recs)
    with open(DECODED, "a", encoding="utf-8") as fh:
        fh.write(("\n" if not empty else "") + text + "\n")
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _remember(line):
    """Feed one raw log line into the run table (lock held)."""
    f = line.rstrip("\n").split(" ", 2)
    if len(f) != 3 or not f[2].startswith(BEACON):
        return
    tag, event, _text, flat = decode_beacon(f[2])
    recs = _runs.setdefault(tag, [])
    recs.append((f[0], event, flat))
    del recs[:-400]                     # a run is small; keep the newest 400


def _flush(now):
    """Summarise every finished run that has none yet (lock held)."""
    for tag, recs in list(_runs.items()):
        if len(recs) <= _ended.get(tag, 0):
            continue
        if not _over(recs[-1], now):
            continue
        _write(tag, recs)
        if now - _epoch(recs[-1][0]) > 600:      # summarised and cold: forget
            del _runs[tag]
            del _ended[tag]


def _beacon_verdict(stage, payload, assets):
    """What one beacon means, with the run's asset faults taking precedence."""
    if assets:
        return "asset-missing"
    q = payload or {}
    if stage.startswith("batch"):
        try:
            n = int(q.get("landed"))
        except (TypeError, ValueError):
            n = 1 if _is_true(q.get("landed")) else 0
        return "landed" if (n > 0 or _is_true(q.get("hit"))) else "miss"
    if stage == "D":
        return "reclaim" if str(q.get("D") or "") not in ("", "0", "0x0") else \
            "write-miss"
    if stage in END:
        return "ended"
    return "ok"


class Handler(BaseHTTPRequestHandler):
    server_version = "w18test/1.4"
    sys_version = ""
    # The whole point of this line: without it BaseHTTPRequestHandler speaks
    # HTTP/1.0, so every reply carries an implicit `Connection: close` and each
    # beacon pays a new TCP connect + full TLS handshake.  HTTP/1.1 keeps the
    # connection open after the 204 and the next /beacon/ reuses it (and, with
    # session tickets enabled in main(), even a new connection resumes).
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        # The phone's renderer dies / navigates mid-request every roll (the
        # fresh-per-roll kill + fire-and-forget beacon GETs reset the socket),
        # so a ConnectionResetError while reading the request line is normal
        # traffic, not a fault.  Keep the one-line error, drop the stdlib's
        # noisy full traceback for it.
        try:
            super().handle_one_request()
        except ConnectionError:
            self.close_connection = True
            if self.client_address:
                sys.stderr.write("client reset: %s\n" % self.client_address[0])

    def _client_disconnect(self, exc):
        """A renderer/tab closing mid-reply is normal traffic, never a 500."""
        self.close_connection = True
        self.last_disconnect = repr(exc)
        ip = (self.client_address[0]
              if getattr(self, "client_address", None) else "?")
        try:
            sys.stderr.write("w18 server: client disconnect ip=%s %r on %s\n"
                             % (ip, exc, getattr(self, "path", "?")))
        except Exception:
            pass

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", event=None):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if not self.close_connection:
                # Explicit, not inferred: a keep-alive that has to be guessed
                # is a keep-alive that gets it wrong at some intermediate.
                # Every reply sets Content-Length, so persistence is safe on
                # all of them.
                self.send_header("Connection", "keep-alive")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionError,
                OSError) as exc:
            self._client_disconnect(exc)
            return
        self._record(code, len(body), event)

    def _moved(self, location, event=None):
        """A stable entry point: one 302 to the file that is the working build."""
        try:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, ConnectionError,
                OSError) as exc:
            self._client_disconnect(exc)
            return
        self._record(302, 0, event)

    def _record(self, code, size, event=None):
        """One req line per HTTP request; a beacon writes its own line."""
        parts = urlsplit(self.path)
        if parts.path.startswith(BEACON):
            return
        row = _req_event(parts, code, size, self.command) if event is None else dict(event)
        if row is None:
            return
        row["status"] = code
        row["bytes"] = size
        row["path"] = parts.path or "/"
        row["ip"] = self.client_address[0]
        if "method" not in row:
            row["method"] = self.command
        # The chain page's effective parameter digest is recorded on every
        # request row so the open gate can compare params (not just tag).
        if (parts.path == "/" + PAGE or parts.path.endswith("/" + PAGE)):
            if not row.get("digest"):
                row["digest"] = chain_digest(_qdict(parts.query))
        _event(kind="req", **row)
        if row.get("critical"):
            _note_asset(row.get("tag") or "", parts.path or "/", code)

    def _file(self, fp, inject=b"", ctype=None):
        ctype = ctype or TYPES.get(os.path.splitext(fp)[1].lower(),
                                   "application/octet-stream")
        with open(fp, "rb") as fh:
            data = fh.read()
        if inject and ctype.startswith("text/html") and inject not in data:
            i = data.lower().find(b"<body")
            if i >= 0:
                j = data.find(b">", i)
                if j > 0:
                    data = data[:j + 1] + inject + data[j + 1:]
        self._send(200, data, ctype)

    def _status(self):
        lines = [l for l in _tail_lines(LOG) if l.strip()]
        last = lines[-1].rstrip("\n") if lines else ""
        doc = {"count": len(lines)}
        tag = ""
        if last:
            f = last.split(" ", 2)
            if len(f) == 3:
                doc["at"] = f[0]
                doc["ip"] = f[1]
                p = unquote(f[2]).split("?")[0]
                tag, event = _split(f[2])
                doc["tag"] = tag
                if p.startswith(BEACON):
                    doc["last"] = p[len(BEACON):][:60]
                else:
                    doc["last"] = p[:60]
                doc["stage"] = event
                # `verdict` keeps its old meaning: the run reached a gate.
                doc["verdict"] = (
                    _run_state(tag, rows=(),
                               recs=_tail_beacon_recs(tag))["verdict"]
                    if tag else "")
        doc.update(_verdict_fields(tag))
        # The chain URL's levers + the device this instance drives, read
        # host-side (pymobiledevice3) and NOT from the page or its UA: the
        # Manual-run button takes `os=` and every lever from here.  Additive
        # key; an empty os means "unknown", never 27.0.  Same builder as
        # /params?json=1, so the two routes can never disagree.
        doc["params"] = params_doc()
        tel = _recovery_telemetry(tag or None)
        doc["telemetry"] = tel
        doc["boot_session"] = tel["boot_session"]
        doc["probe_phase"] = tel["probe_phase"]
        doc["duplicate_tags"] = tel["duplicate_tags"]
        doc["page_gets"] = tel["page_gets"]
        doc["reloads"] = tel["reloads"]
        doc["last_event"] = tel["last_event"]
        doc["listener"] = tel["listener"]
        body = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8")

    def _live(self, leaf, query):
        """`/live/summary` and `/live/log`: the ported status views as JSON.

        Both are read-only over beacons.log through w18live.BeaconLog, which
        grows incrementally, so the page's 2 s poll re-parses only the tail.
        An empty or missing log is a normal state (-\u003e empty rows, zeroed
        stats), so it is never an error; a real fault is reported in the body
        with `ok:false` instead of a 500 traceback the page could not read."""
        if w18live is None:
            return self._send(503, b'{"ok":false,"error":"live view disabled"}',
                              "application/json; charset=utf-8")
        q = {}
        for k, v in parse_qsl(query, keep_blank_values=True):
            q[k] = v
        try:
            if leaf in ("", "summary"):
                doc = w18live.summary(q, LOG)
            elif leaf in ("log", "rows"):
                doc = w18live.rows(q, LOG)
            else:
                return self._send(404, b"not found\n")
        except Exception as e:      # a bug here must not empty the page
            sys.stderr.write("w18 server: live %r: %r\n" % (leaf, e))
            return self._send(200, b'{"ok":false,"error":"live view failed"}',
                              "application/json; charset=utf-8")
        body = json.dumps(doc, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8")

    def _stream(self, query):
        """`GET /live/stream`: the live view as server-sent events.

        The frames are exactly what /live/summary and /live/log answer - same
        JSON, same builder (w18live.summary / w18live.rows), so the page's
        renderer and w18live.py are untouched.  Two named events:

            event: summary   data: <the /live/summary body>
            event: log       data: <the /live/log body>
            event: ping      data: {}          (a 15 s heartbeat)

        A frame is pushed when this process appends a beacon (_live_note) and
        on a 1 s os.stat fallback, which is what catches a *second* instance
        writing the same file.  The first snapshot goes out immediately so the
        page paints on connect without waiting for a change.

        Nothing here is on the beacon's path: the wake is a counter bump, each
        session is its own thread (ThreadingHTTPServer), and w18live's parse
        happens in the session, not in _beacon().  No frame is recorded - this
        is the one request line for the whole session, which is the entire
        point of not polling."""
        if w18live is None:
            return self._send(503, b'{"ok":false,"error":"live view disabled"}',
                              "application/json; charset=utf-8")
        q = {}
        for k, v in parse_qsl(query, keep_blank_values=True):
            q[k] = v
        # The same default the page uses, so a reconnect cannot change the
        # run of rows the operator is looking at.
        if not q.get("n"):
            q["n"] = "50"
        self.close_connection = True
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        # No Content-Length and no chunking: the end of the reply is the end of
        # the connection, which is why close_connection is set above.
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self._record(200, 0)

        def frame(name, doc):
            body = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
            # json.dumps never emits a bare newline, so one data: line is all
            # a frame ever needs (the SSE parser joins them with \n anyway).
            self.wfile.write(("event: %s\ndata: %s\n\n" % (name, body))
                             .encode("utf-8"))
            self.wfile.flush()

        stat = None
        gen = -1
        beat = 0.0
        try:
            while True:
                now = time.time()
                try:
                    st = os.stat(LOG)
                    cur = (st.st_size, st.st_mtime_ns)
                except OSError:
                    cur = None      # no log yet: an empty view, not an error
                with _LIVE_COND:
                    live_gen = _LIVE_GEN[0]
                if cur != stat or live_gen != gen:
                    stat, gen = cur, live_gen
                    got = 0
                    for name, build in (("summary", w18live.summary),
                                        ("log", w18live.rows)):
                        try:
                            frame(name, build(q, LOG))
                        except Exception as e:   # a bug here must not end the
                            sys.stderr.write("w18 server: live/stream %s: %r\n"
                                             % (name, e))
                        else:
                            got += 1
                    if not got:
                        frame("error", {"ok": False, "error": "live view failed"})
                    beat = now
                elif now - beat >= LIVE_BEAT:
                    frame("ping", {})
                    beat = now
                with _LIVE_COND:
                    _LIVE_COND.wait(LIVE_TICK)
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            self._client_disconnect(exc)
            return              # the page closed the tab or lost the network

    def _run(self, tag):
        """One run: the existing run state plus the boot/document verdict."""
        st = _run_state(tag)
        st.update(_verdict_fields(tag))     # boot/doc/run_verdict: new keys only
        tel = _recovery_telemetry(tag)
        st["telemetry"] = tel
        st["boot_session"] = tel["boot_session"]
        st["probe_phase"] = tel["probe_phase"]
        st["duplicate_tags"] = tel["duplicate_tags"]
        st["page_gets"] = tel["page_gets"]
        st["reloads"] = tel["reloads"]
        st["last_event"] = tel["last_event"]
        st["listener"] = tel["listener"]
        body = json.dumps(st, separators=(",", ":"), ensure_ascii=False)
        self._send(200, body.encode("utf-8"), "application/json; charset=utf-8")

    def _human(self):
        """One plain line: tag, that run's beacons, last event, gate, verdict."""
        total, count, last, gate = 0, 0, None, ""
        for line in _tail_lines(LOG):
            f = line.rstrip("\n").split(" ", 2)
            if len(f) != 3:
                continue
            tag, event = _split(f[2])
            total += 1
            if last is None or tag != last[1]:
                gate, count = "", 0
            if GATE.match(event):
                gate = event
            count, last = count + 1, (f[0], tag, event)
        if not last:
            return self._send(200, b"no beacons yet\n")
        st = _run_state(last[1]) if last[1] else None
        line = _verdict_line(st) if st else "-"
        cut = line.split(" \u00b7 ", 2)
        if len(cut) == 3:              # drop the repeated tag
            line = cut[2]
        vf = _verdict_fields(last[1] or "")
        body = "%s \u00b7 %d beacons of %d in the log \u00b7 last %s %sZ \u00b7 " \
               "gate %s \u00b7 %s \u00b7 boot %s \u00b7 doc %s \u00b7 " \
               "run_verdict %s\n" % (
                   last[1] or "-", count, total, last[2] or "-", last[0][11:19],
                   gate or "none", line, vf["boot"], vf["doc"],
                   vf["run_verdict"])
        self._send(200, body.encode("utf-8"))

    def _beacon(self):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        ev_ts = _stamp()
        ip = self.client_address[0]
        parts = urlsplit(self.path)
        raw = "%s %s %s" % (stamp, ip, self.path.replace("\r", "").replace("\n", ""))
        row = fmt_line(raw)
        tag, stage = _split(self.path)
        assets = _asset_faults(tag)
        payload = _payload(self.path)
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(raw + "\n")
        # The record is on disk before anything else happens, and the view is
        # told now (a counter bump, not a build): /live/stream then reads the
        # log itself, in its own thread.  WRITE ORDER IS THE CONTRACT - the
        # line above is what every consumer parses, this must not move it.
        _live_note()
        with _LOCK:
            with open(DECODED, "a", encoding="utf-8") as fh:
                fh.write(row + "\n")
            sys.stdout.write(row + "\n")
            sys.stdout.flush()
            _remember(raw)
        _event(kind="beacon", ts=ev_ts, port=PORT, ip=ip, path=parts.path,
               q=payload, status=204, bytes=0, tag=tag, stage=stage,
               verdict=_beacon_verdict(stage, payload, assets),
               critical=bool(assets))
        with _LOCK:
            _flush(_epoch(stamp))
        self._send(204)

    def do_GET(self):
        try:
            return self._route()
        except (BrokenPipeError, ConnectionResetError, ConnectionError) as e:
            self._client_disconnect(e)
        except Exception as e:      # a bug here must never empty a reply
            sys.stderr.write("w18 server: %r on %s\n" % (e, self.path))
            try:
                self._send(500, b"server error\n")
            except (BrokenPipeError, ConnectionResetError, ConnectionError) as de:
                self._client_disconnect(de)
            except Exception:
                pass

    def _route(self):
        parts = urlsplit(self.path)
        if parts.path.startswith(BEACON):
            return self._beacon()
        if parts.path in ("", "/", "/index.html"):
            return self._file(INDEX)
        if parts.path in ("/prims", "/prims/"):
            # One URL, one 200: the page `prims-target.txt` names is resolved
            # here and served as the file itself, never a 302 hop (a 3xx would
            # still be recorded per run and reads like an asset fault).
            fp = _locate(_prims_page())
            if fp is None:
                return self._send(404, b"not found\n")
            return self._file(fp)
        if parts.path == "/prims.js":
            # The blessed API for the served page (prims-portable-15.js), also
            # a plain 200 rather than a second redirect.
            fp = _locate(PRIMS_ASSET)
            if fp is None:
                return self._send(404, b"not found\n")
            return self._file(fp)
        if parts.path == "/status":
            want = None
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "tag":
                    want = v
            if want is not None:
                # ?tag=<tag> is one run; ?tag= (empty) is the newest run.
                return self._run(want or _newest_tag())
            if _flag(parts.query, "human", "1"):
                return self._human()
            return self._status()
        if parts.path == LEVERS_PATH:
            # Plain text for the driver: it composes the same URL the button
            # does, from the same constant, with no JSON parser here.
            return self._send(200, (LEVERS + "\n").encode("utf-8"))
        if parts.path in PARAMS:
            body = json.dumps(params_doc(), separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")
            return self._send(200, body, "application/json; charset=utf-8")
        if parts.path == "/g":
            # The manual-guided conductor page: a short typed/bookmarked URL
            # (RESEARCH.md §3.2.2).  The static file is
            # served by the ordinary root-file path at /guide.html.
            return self._moved(GUIDE_PAGE)
        if parts.path.startswith(SHORT_PREFIX):
            # GET /r/<tag>[?<extra>] -> 302 canonical chain URL.  The device
            # types ~45 characters instead of the whole lever string; the
            # levers and os= still come from this server.  chain_plan() is the
            # single builder/bookkeeping source so the redirect, its event
            # digest/provenance and the open gate can never disagree.
            tag = unquote(parts.path[len(SHORT_PREFIX):])
            if not tag or not SHORT_TAG_RE.match(tag):
                return self._send(404, b"not found\n")
            dev = target_device()
            origin = request_origin(self.headers)
            try:
                plan = chain_plan(tag, parts.query, dev.get("os") or "")
            except ValueError:
                return self._send(404, b"not found\n")
            ev = _req_event(parts, 302, 0, self.command)
            if ev is None:
                ev = {}
            ev.update({"tag": tag, "stage": "open",
                       "verdict": "redirect", "critical": False,
                       "digest": plan["digest"],
                       "provenance": plan["provenance"],
                       "q": _qdict(parts.query)})
            loc = "%s/%s?%s" % (origin.rstrip("/"), PAGE, plan["query"])
            return self._moved(loc, event=ev)
        if parts.path == "/live/stream":
            # The same two views as a push.  Before the generic /live/ route,
            # because this one owns its response headers and never returns.
            return self._stream(parts.query)
        if parts.path.startswith(LIVE_PREFIX):
            # The live view's two reads (see w18live.py).  Same origin as the
            # page, same process, same beacons.log - no second server to start.
            return self._live(parts.path[len(LIVE_PREFIX):], parts.query)
        if _is_decoy(parts.path):
            # Hold /stall* open long enough for the trigger's FontFaceSet.then
            # getter to exist (default 500 ms; W18_STALL_MS=0 answers now).
            stall_ms = _stall_ms()
            if stall_ms > 0:
                time.sleep(stall_ms / 1000.0)
            return self._send(404, b"not found\n")
        fp = _locate(unquote(parts.path))
        if fp is None:
            return self._send(404, b"not found\n")
        inject = b""
        if _flag(parts.query, "nc", "1"):
            inject += NCJS
        if not _flag(parts.query, "nostatus"):
            if _flag(parts.query, "status", "1"):
                inject = INJECT
            if _flag(parts.query, "frames", "1"):
                inject += FRAMES
        self._file(fp, inject=inject)

    do_HEAD = do_GET

    def do_POST(self):
        """sendBeacon() POSTs: the beacon contract, text in the query.
           (r13: an in-flight Image GET dies with the process, a
           sendBeacon is handed to the network service and lands.)"""
        parts = urlsplit(self.path)
        if parts.path.startswith(BEACON):
            # The beacon contract is "the payload is the query string", but a
            # sendBeacon() can carry a body.  On an HTTP/1.1 keep-alive that
            # body must be consumed or the *next* request on this connection
            # starts mid-payload: drain it before the 204, never parse it.
            try:
                left = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                left = 0
            if 0 < left <= 65536:
                try:
                    self.rfile.read(left)
                except OSError:
                    self.close_connection = True
            elif left:
                self.close_connection = True     # too big: don't try
            return self._beacon()
        self._send(405, b"method not allowed\n")

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def ensure_data_tree():
    """Create the runtime tree this instance needs, from nothing.

    W18_DATA lets a second instance live in its own directory (the 17e beside
    the Air), and that directory may not exist yet.  Creating it here means the
    first start of an empty W18_DATA is self-contained: every subdirectory the
    pwn writes into exists, and the flat evidence files exist at zero bytes
    (a MISSING beacons.log and an empty one are different claims in later
    forensics: 'never started' vs 'not one beacon')."""
    for d in (DATA, os.path.join(DATA, "runs"), os.path.join(DATA, "state"),
              os.path.join(DATA, "logs"), os.path.join(DATA, "tls"),
              os.path.join(DATA, "tls", "boringfail")):
        os.makedirs(d, exist_ok=True)
    try:
        os.chmod(os.path.join(DATA, "tls", "boringfail"), 0o700)
    except OSError:
        pass
    for f in (LOG, EVENTS, CRASHES):
        try:
            os.close(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644))
        except OSError as exc:
            raise SystemExit("w18 data: cannot create %s: %s" % (f, exc))


def main():
    ensure_data_tree()
    try:
        ip = local_ipv4s()[0]
    except Exception:
        ip = "127.0.0.1"
    # Session tickets are ON here (OP_NO_TICKET is deliberately gone): a beacon
    # needs the cheapest possible resumption, and a resumed handshake is one
    # round trip instead of two.  This is a transport change to the evidence
    # path, so a sweep that runs across the cutover is not strictly comparable
    # with one before it (RESEARCH.md §3.4.3).
    ctx, plan = build_tls_context(ip, DATA, no_ticket=False)
    for warning in plan.warnings:
        sys.stderr.write("w18 tls: WARN %s\n" % warning)
    if plan.mode == "boringfail" and plan.info is not None:
        sys.stderr.write(
            "w18 tls: boringfail active host=%s leaf_sha256=%s "
            "chain_sha256=%s source=%s\n"
            % (plan.public_host, plan.info.leaf_sha256,
               plan.info.chain_sha256, plan.info.source))
    else:
        sys.stderr.write("w18 tls: mode=ca (%s)\n"
                         % ("boringfail disabled" if not boringfail_requested()
                            else "boringfail unavailable; fallback"))
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    sys.stderr.write("w18 test server: https://%s:%d root=%s data=%s\n"
                     % (PUBLIC_HOST or local_ipv4s()[0], PORT, ROOT, DATA))
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
