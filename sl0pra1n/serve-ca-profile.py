#!/usr/bin/env python3
"""Create and/or serve the w18 Air Test CA profile over plain HTTP.

WHY THIS EXISTS
A phone's Safari cannot open the HTTPS test server before the CA is trusted:
it shows "The certificate for this server is invalid" and, under Remote
Automation, fails with no click-through (the orange "Safari is running
automatic test" bar blocks the interstitial).  The bootstrap is therefore a
plain-HTTP sidecar that serves ONLY `ca.mobileconfig`, with the ONE Content-Type
that makes iOS show the "download a configuration profile" sheet.  Stock
`python3 -m http.server` sends `application/octet-stream` for `.mobileconfig`,
which just drops the file into Files and never shows the sheet (this is why the
install looked broken).  That Content-Type is the whole point of this script.

The CA is trusted per-device and ONCE: after profile install + full trust, any
leaf signed by `w18 Air Test CA` (e.g. `data/server.pem`) shows no certificate
warning at all, including under automation.  The CA private key is NOT served
here -- this is the public root profile only.

USAGE
    ./serve-ca-profile.py --create      # make data/ca.pem, ca.key (0600),
                                        # ca.mobileconfig, then exit
    ./serve-ca-profile.py               # port 8080, find data/ca.mobileconfig
    ./serve-ca-profile.py --port 8088
    W18_CA_PROFILE=/path/ca.mobileconfig ./serve-ca-profile.py --port 8080

  --create reuses an existing data/ca.pem + data/ca.key pair (so an already
  trusted root keeps working) and regenerates the profile from it.  Pass
  --force to replace the pair as well (the device must then trust the new
  root again).  --data/--cert/--key/--profile override the default paths
  (W18_DATA / W18_CA_PEM / W18_CA_KEY / W18_CA_PROFILE are honoured too).

ON THE PHONE (same hotspot as this host), then run:
  1. Safari -> http://<ip>:<port>/ca.mobileconfig
     -> "This website is trying to download a configuration profile" -> Allow.
  2. WITHIN 8 MINUTES (iOS deletes an uninstalled profile after ~8 min):
     Settings -> Profile Downloaded  (or General -> VPN & Device Management
     -> "w18 Air Test CA")  -> Install -> passcode -> Install -> Install.
  3. MANDATORY: Settings -> General -> About -> Certificate Trust Settings ->
     enable "full trust for root certificates" for "w18 Air Test CA" -> Continue.
     Steps 1-2 alone still fail with "certificate invalid".

  One-time prerequisites for the PWN (not this script):
    Settings -> Apps -> Safari -> Advanced -> Web Inspector -> ON
    Settings -> Apps -> Safari -> Advanced -> Remote Automation -> ON
    (iOS < 18: Settings -> Safari -> Advanced -> ... same toggles.)

  Full bootstrap as a checklist: RESEARCH.md §3.4.2

Kill this process (Ctrl+C) once the profile is downloaded.

FROM THE PWN
    ./pwn --serve-ca            # same listener on :8080, started beside the roll
    ./pwn --serve-ca 8088 --foreground ...
  The pwn imports `make_server()` from this file (`pwn_driver.load_module`,
  exactly as it loads native-call/target_gate.py) and runs it on a daemon
  thread, so one command can bootstrap the device and roll at the same time.
  This file stays stdlib-only and runs standalone.
"""
import argparse
import hashlib
import os
import plistlib
import shutil
import socket
import ssl
import subprocess
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROFILE_MIME = "application/x-apple-aspen-config"
ROOT = os.path.dirname(os.path.abspath(__file__))
CA_CN = "w18 Air Test CA"
PROFILE_ID = "local.w18.airtest"
ROOT_PAYLOAD_ID = "local.w18.airtest.ca"
CA_DAYS = 3650


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    finally:
        s.close()
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def _data_dir(data_dir=None):
    return os.path.abspath(data_dir or os.environ.get("W18_DATA")
                           or os.path.join(ROOT, "data"))


def default_paths(data_dir=None, cert=None, key=None, profile=None):
    """Resolve the CA pair + profile paths from args/env/defaults."""
    data = _data_dir(data_dir)
    cert = os.path.abspath(cert or os.environ.get("W18_CA_PEM")
                           or os.path.join(data, "ca.pem"))
    key = os.path.abspath(key or os.environ.get("W18_CA_KEY")
                          or os.path.join(data, "ca.key"))
    profile = os.path.abspath(profile or os.environ.get("W18_CA_PROFILE")
                              or os.path.join(data, "ca.mobileconfig"))
    return cert, key, profile


def find_profile():
    for p in (os.environ.get("W18_CA_PROFILE"),
              os.path.join(_data_dir(), "ca.mobileconfig"),
              os.path.join(ROOT, "data", "ca.mobileconfig")):
        if p and os.path.isfile(p):
            return os.path.abspath(p)
    return None


def _openssl():
    exe = shutil.which("openssl") or "/usr/bin/openssl"
    if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        raise SystemExit(
            "openssl not found: install openssl (brew install openssl / "
            "apt install openssl); it is required to create the local CA")
    return exe


def _write_atomic(path, data, mode):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp.%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _root_profile_xml(cert_pem):
    try:
        der = ssl.PEM_cert_to_DER_cert(cert_pem.decode("ascii"))
    except Exception as exc:
        raise SystemExit("cannot parse CA certificate as PEM: %s" % (exc,))
    if not der:
        raise SystemExit("CA certificate decoded to empty DER")
    doc = {
        "PayloadContent": [{
            "PayloadCertificateFileName": "ca.pem",
            "PayloadContent": der,
            "PayloadDescription": "%s root certificate" % CA_CN,
            "PayloadDisplayName": CA_CN,
            "PayloadIdentifier": ROOT_PAYLOAD_ID,
            "PayloadType": "com.apple.security.root",
            "PayloadUUID": str(uuid.uuid4()).upper(),
            "PayloadVersion": 1,
        }],
        "PayloadDescription": "%s root certificate for local HTTPS" % CA_CN,
        "PayloadDisplayName": CA_CN,
        "PayloadIdentifier": PROFILE_ID,
        "PayloadOrganization": "w18",
        "PayloadRemovalDisallowed": False,
        "PayloadType": "Configuration",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadVersion": 1,
    }
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=False), der


def create_ca(data_dir=None, cert=None, key=None, profile=None, force=False,
              cn=CA_CN, days=CA_DAYS):
    """Ensure a local root CA pair + iOS root profile exist; return paths.

    Reuses an existing cert/key pair unless ``force=True`` (so a device that
    already trusted the root does not silently lose that trust).  The private
    key is written 0600; the profile embeds the DER root as
    ``com.apple.security.root``.
    """
    cert, key, profile = default_paths(data_dir, cert, key, profile)
    have_cert, have_key = os.path.isfile(cert), os.path.isfile(key)
    created = False
    if force or not (have_cert and have_key):
        if not force and (have_cert or have_key):
            raise SystemExit(
                "incomplete CA pair: %s=%s %s=%s; pass --force to regenerate "
                "both (the device will need to trust the new root again)"
                % (cert, "present" if have_cert else "missing",
                   key, "present" if have_key else "missing"))
        openssl = _openssl()
        for p in (cert, key, profile):
            parent = os.path.dirname(p)
            if parent:
                os.makedirs(parent, exist_ok=True)
        tmp_cert = cert + ".tmp.%d" % os.getpid()
        tmp_key = key + ".tmp.%d" % os.getpid()
        try:
            r = subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256",
                 "-nodes", "-days", str(int(days)), "-subj", "/CN=%s" % cn,
                 "-keyout", tmp_key, "-out", tmp_cert,
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash"],
                capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise SystemExit("openssl failed to create CA: %s"
                                 % ((r.stderr or r.stdout).strip()[:300],))
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, key)
            os.chmod(tmp_cert, 0o644)
            os.replace(tmp_cert, cert)
            created = True
        finally:
            for tmp in (tmp_cert, tmp_key):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    else:
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass
    try:
        with open(cert, "rb") as fh:
            pem = fh.read()
    except OSError as exc:
        raise SystemExit("cannot read CA certificate %s: %s" % (cert, exc))
    xml, der = _root_profile_xml(pem)
    _write_atomic(profile, xml, 0o644)
    return {
        "cert": cert,
        "key": key,
        "profile": profile,
        "created": created,
        "der_sha256": hashlib.sha256(der).hexdigest(),
    }


def make_server(port=8080, profile=None, bind="0.0.0.0"):
    """(server, profile_path) bound but not yet serving; raises on a bad profile.

    The pwn imports this instead of the CLI so the profile sidecar can run on a
    daemon thread beside a roll.  Caller runs `server.serve_forever()`.
    """
    profile = profile or find_profile()
    if not profile:
        raise SystemExit(
            "no ca.mobileconfig found; run ./serve-ca-profile.py --create "
            "first, or set W18_CA_PROFILE / pass --profile <path>")
    data = open(profile, "rb").read()

    class Handler(BaseHTTPRequestHandler):
        # ONE path, and it ignores the request path entirely: this listener has
        # exactly one job.  GET sends the body, HEAD sends the headers only --
        # without an explicit do_HEAD, BaseHTTPRequestHandler answers 501, and a
        # 501 is what a browser's own pre-flight / a `curl -I` smoke test sees,
        # which looks like the profile is broken when the GET is fine.
        def _send(self, body):
            self.send_response(200)
            self.send_header("Content-Type", PROFILE_MIME)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if body:
                self.wfile.write(data)

        def do_GET(self):
            self._send(True)

        def do_HEAD(self):
            self._send(False)

        def log_message(self, fmt, *args):
            sys.stderr.write("[serve-ca-profile] %s\n" % (fmt % args))

    srv = ThreadingHTTPServer((bind, port), Handler)
    srv.daemon_threads = True
    return srv, os.path.abspath(profile)


def profile_url(port):
    return "http://%s:%d/ca.mobileconfig" % (local_ip(), port)


def main():
    ap = argparse.ArgumentParser(
        description="Create and/or serve the w18 Air Test CA profile over HTTP")
    ap.add_argument("--create", action="store_true",
                    help="create data/ca.pem, data/ca.key (0600) and "
                         "data/ca.mobileconfig if missing, then exit")
    ap.add_argument("--force", action="store_true",
                    help="with --create: replace an existing CA pair "
                         "(invalidates device trust in the old root)")
    ap.add_argument("--data", help="data directory (default $W18_DATA or "
                                   "<repo>/data)")
    ap.add_argument("--cert", help="CA cert PEM path (default data/ca.pem or $W18_CA_PEM)")
    ap.add_argument("--key", help="CA key PEM path (default data/ca.key or $W18_CA_KEY)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--profile", help="path to ca.mobileconfig (default data/ca.mobileconfig or $W18_CA_PROFILE)")
    ap.add_argument("--bind", default="0.0.0.0")
    a = ap.parse_args()

    if a.create:
        try:
            info = create_ca(a.data, a.cert, a.key, a.profile, force=a.force)
        except SystemExit as e:
            sys.exit(str(e))
        action = "created" if info["created"] else "reused existing"
        sys.stderr.write("%s CA: %s (key %s, mode 0600)\n"
                         % (action, info["cert"], info["key"]))
        sys.stderr.write("root profile: %s (com.apple.security.root, "
                         "der sha256 %s)\n"
                         % (info["profile"], info["der_sha256"][:16]))
        sys.stderr.write("next: ./serve-ca-profile.py --port %d  (then "
                         "install + full trust on the phone)\n" % a.port)
        return 0

    try:
        srv, profile = make_server(a.port, a.profile, a.bind)
    except SystemExit as e:
        sys.exit(str(e))
    except OSError as e:
        sys.exit("cannot read the profile: %s" % (e,))
    url = profile_url(a.port)
    sys.stderr.write("serving %s\n" % profile)
    sys.stderr.write("on the phone, open:  %s\n" % url)
    sys.stderr.write("1) Allow the profile download.  2) within 8 min: Settings -> profile -> Install.\n")
    sys.stderr.write("3) MANDATORY: Settings -> General -> About -> Certificate Trust Settings ->\n")
    sys.stderr.write("   enable full trust for 'w18 Air Test CA' -> Continue.\n")
    sys.stderr.write("Kill this process when done.\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
