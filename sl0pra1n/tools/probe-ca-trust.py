#!/usr/bin/env python3
"""Serve one HTTPS page with a `w18 Air Test CA` leaf and report whether the
phone actually completed the request.

WHY THIS EXISTS
`Settings -> General -> About -> Certificate Trust Settings` is the only place
that shows the root's trust state, and reading it needs a screenshot of the
device (Developer Mode + DDI).  This probe answers the same question without any
device UI at all, and answers it functionally:

    a phone that does NOT fully trust the root never sends an HTTP request to a
    server presenting a leaf signed by it -- Safari stops at the certificate
    interstitial.  So a logged `GET /` IS the proof of full trust.

That makes the probe two things at once:
  * the verifier `tools/trust-ca.sh` uses after the (screen-driven) install, and
  * a way to bootstrap/verify a device whose screen cannot be driven at all.

USAGE (on the Mac; the phone must reach this host's LAN IP)
    ./tools/probe-ca-trust.py --cert data/tls/legacy-8443.pem \
                              --key  data/tls/legacy-8443.key --port 8447
    # then, from another shell:
    pymobiledevice3 webinspector launch https://<host>:8447/ --udid <UDID>
    # a line `[probe] GET / from <phone-ip>` means: root is trusted.

The caller is expected to kill this process once it has the line it needs.

The served page is deliberately tiny and self-describing, so an operator who
opens it by hand sees the same verdict the log shows.
"""
import argparse
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html><meta charset=utf-8><title>W18-TRUST-OK</title>
<body style="font:24px -apple-system;padding:2em">
<h1>W18-TRUST-OK</h1>
<p>This page was served over TLS with a <b>w18 Air Test CA</b> leaf, and Safari
loaded it without a certificate warning. The root is fully trusted on this
device.</p></body>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # The one line the caller greps for.  Print it before answering so a
        # caller that kills us right after the request still sees it.
        sys.stdout.write("[probe] GET %s from %s\n" % (self.path, self.client_address[0]))
        sys.stdout.flush()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, fmt, *args):
        sys.stderr.write("[probe] %s\n" % (fmt % args))


def main():
    ap = argparse.ArgumentParser(description="TLS trust probe for the w18 Air Test CA")
    ap.add_argument("--cert", required=True, help="leaf certificate (PEM), signed by w18 Air Test CA")
    ap.add_argument("--key", required=True, help="leaf private key (PEM)")
    ap.add_argument("--port", type=int, default=8447)
    ap.add_argument("--bind", default="0.0.0.0")
    a = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    sys.stderr.write("[probe] listening on https://%s:%d/ (cert %s)\n" % (a.bind, a.port, a.cert))
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
