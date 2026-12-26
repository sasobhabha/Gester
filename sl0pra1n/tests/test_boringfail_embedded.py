#!/usr/bin/env python3
"""Offline tests for the embedded boringfail public wildcard chain.

No device, Air, live server, or external network is used.  Network entry points
are monkeypatched to fail loudly while the embedded chain, cache, and local CA
fallback paths are exercised in fresh temp data/cache directories.

Run: python3 tests/test_boringfail_embedded.py
"""
import contextlib
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import boringfail as B              # noqa: E402
import boringfail_embedded as E     # noqa: E402
import pwn_foreground as FG         # noqa: E402
import server as S                  # noqa: E402

N = [0]
TEST_IP = ".".join(("169", "254", "178", "70"))
LOCAL_IP = ".".join(("10", "9", "8", "7"))


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


@contextlib.contextmanager
def env_saved():
    old = dict(os.environ)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(old)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeSink(object):
    def __init__(self):
        self.lines = []

    def emit(self, kind, text, level=0):
        self.lines.append((kind, text))

    def poll(self, path):
        pass


@contextlib.contextmanager
def network_blocked():
    """Fail on any urllib/http_get/socket connection attempt."""
    calls = []
    old_http = B.http_get
    old_urlopen = urllib.request.urlopen
    old_connect = socket.create_connection

    def blocked(*args, **kwargs):
        calls.append(args[0] if args else "network")
        raise RuntimeError("network blocked by offline test")

    B.http_get = blocked
    urllib.request.urlopen = blocked
    socket.create_connection = blocked
    try:
        yield calls
    finally:
        B.http_get = old_http
        urllib.request.urlopen = old_urlopen
        socket.create_connection = old_connect


def test_provenance():
    prov = B.embedded_provenance()
    ok(prov["suffix"] == B.DEFAULT_SUFFIX == E.SUFFIX,
       "embedded: suffix matches default wildcard suffix")
    ok(prov["leaf_sha256"] == E.LEAF_SHA256 and
       prov["chain_sha256"] == E.CHAIN_SHA256 and
       prov["root_sha256"] == E.ROOT_SHA256 == B.DEFAULT_ROOT_SHA256 and
       prov["root_pem_sha256"] == E.ROOT_PEM_SHA256,
       "embedded: provenance hashes match module constants")
    chain_pem = B._embedded_chain_pem()
    root_pem = B._embedded_root_pem()
    ders = B.parse_pem_certs(chain_pem)
    ok(len(ders) == 3,
       "embedded: chain decodes to leaf + two intermediates")
    ok(hashlib.sha256(ders[0]).hexdigest() == prov["leaf_sha256"],
       "embedded: leaf SHA-256 matches provenance")
    ok(hashlib.sha256(chain_pem).hexdigest() == prov["chain_sha256"],
       "embedded: normalized chain PEM SHA-256 matches provenance")
    root_ders = B.parse_pem_certs(root_pem)
    ok(len(root_ders) == 1 and
       hashlib.sha256(root_ders[0]).hexdigest() == prov["root_sha256"],
       "embedded: root DER SHA-256 matches provenance")
    ok(hashlib.sha256(root_pem).hexdigest() == prov["root_pem_sha256"],
       "embedded: root PEM SHA-256 matches provenance")
    host = B.host_for_ipv4(TEST_IP)
    info = B._load_embedded_chain(
        B.DEFAULT_SUFFIX, host,
        expected_root_sha256=B.DEFAULT_ROOT_SHA256)
    ok(info.source == "embedded" and
       info.chain_sha256 == prov["chain_sha256"] and
       info.leaf_sha256 == prov["leaf_sha256"] and
       info.not_before == prov["notBefore"] and
       info.not_after == prov["notAfter"] and
       info.fetched_at == prov["fetched_at"],
       "embedded: validated chain metadata matches provenance")


def test_fresh_cache_and_hit_offline():
    host = B.host_for_ipv4(TEST_IP)
    with tempfile.TemporaryDirectory(prefix="bf-emb-") as td:
        cache = os.path.join(td, "fresh-cache")
        with network_blocked() as calls:
            ready, why = B.cached_ready(host, B.DEFAULT_SUFFIX, cache)
            ok(ready is True and why == "",
               "embedded: cached_ready on fresh empty cache uses embedded")
            info = B.load_or_fetch_genuine_chain(
                B.DEFAULT_SUFFIX, cache, host=host)
            ok(info.source == "embedded" and
               info.chain_sha256 == E.CHAIN_SHA256 and
               info.leaf_sha256 == E.LEAF_SHA256,
               "embedded: fresh cache dir uses embedded chain offline")
            ok(not calls,
               "embedded: first run made zero network calls")
            gpath = os.path.join(cache, "genuine-chain.pem")
            rpath = os.path.join(cache, "root-anchor.pem")
            mpath = os.path.join(cache, "meta.json")
            ok(open(gpath, "rb").read() == info.chain_pem,
               "embedded: genuine-chain.pem cached from embedded chain")
            ok(hashlib.sha256(open(rpath, "rb").read()).hexdigest() ==
               E.ROOT_PEM_SHA256,
               "embedded: root-anchor.pem cached from embedded root")
            meta = json.load(open(mpath, encoding="utf-8"))
            ok(meta["source"] == "embedded" and
               meta["chain_sha256"] == E.CHAIN_SHA256 and
               meta["leaf_sha256"] == E.LEAF_SHA256 and
               meta["root_sha256"] == E.ROOT_SHA256 and
               meta["notBefore"] == E.NOT_BEFORE and
               meta["notAfter"] == E.NOT_AFTER,
               "embedded: meta.json records embedded provenance")

            calls.clear()
            cached = B.load_or_fetch_genuine_chain(
                B.DEFAULT_SUFFIX, cache, host=host)
            ok(cached.source == "cache" and
               cached.chain_sha256 == E.CHAIN_SHA256 and not calls,
               "embedded: valid cache hit still wins without network")

            # Cache hit must work even if the embedded payload is unavailable.
            old_b64 = E.CHAIN_DER_B64
            E.CHAIN_DER_B64 = ()
            try:
                cached2 = B.load_or_fetch_genuine_chain(
                    B.DEFAULT_SUFFIX, cache, host=host)
                ok(cached2.source == "cache" and
                   cached2.chain_sha256 == E.CHAIN_SHA256 and not calls,
                   "embedded: cache hit works with embedded chain missing")
            finally:
                E.CHAIN_DER_B64 = old_b64


def test_prepare_and_server_fresh_data_offline():
    host = B.host_for_ipv4(TEST_IP)
    with tempfile.TemporaryDirectory(prefix="bf-emb-") as td:
        with network_blocked() as calls:
            data = os.path.join(td, "data")
            plan = B.prepare_mode(True, TEST_IP, data)
            ok(plan.mode == "boringfail" and plan.public_host == host and
               not plan.warnings,
               "embedded: prepare_mode activates boringfail on fresh data")
            ok(plan.info is not None and plan.info.source == "embedded" and
               plan.info.chain_sha256 == E.CHAIN_SHA256,
               "embedded: prepare_mode plan source is embedded")
            blocks = B.parse_pem_certs(open(plan.server_chain, "rb").read())
            ok(len(blocks) == 4 and blocks[1:] ==
               B.parse_pem_certs(B._embedded_chain_pem()),
               "embedded: server chain is malformed leaf + embedded chain")
            meta = json.load(open(
                os.path.join(data, "tls", "boringfail", "meta.json"),
                encoding="utf-8"))
            ok(meta["source"] == "embedded" and
               meta["chain_sha256"] == E.CHAIN_SHA256,
               "embedded: prepare_mode writes source=embedded meta")
            ok(not calls,
               "embedded: prepare_mode made zero network calls")

            saved_env = dict(os.environ)
            saved = {name: getattr(S, name) for name in
                     ("PUBLIC_HOST", "TLS_MODE", "CERT", "KEY",
                      "CERT_PINNED", "DATA", "LOG", "EVENTS", "CRASHES",
                      "PORT", "local_ipv4s")}
            try:
                with env_saved():
                    for k in ("W18_HTTP", "W18_BORINGFAIL_CHAIN",
                              "W18_BORINGFAIL_ROOT",
                              "W18_BORINGFAIL_ROOT_SHA256",
                              "W18_BORINGFAIL_SUFFIX",
                              "W18_BORINGFAIL_CACHE_DIR"):
                        os.environ.pop(k, None)
                    os.environ["W18_BORINGFAIL"] = "1"
                    data2 = os.path.join(td, "server-data")
                    S.CERT = os.path.join(td, "ca-server.pem")
                    S.KEY = os.path.join(td, "ca-server.key")
                    S.CERT_PINNED = False
                    ctx, splan = S.build_tls_context(
                        TEST_IP, data2)
                    ok(ctx is not None and splan.mode == "boringfail" and
                       splan.public_host == host and
                       splan.info is not None and
                       splan.info.source == "embedded" and
                       S.PUBLIC_HOST == host and
                       S.TLS_MODE == "boringfail",
                       "embedded: server fresh DATA dir starts boringfail "
                       "offline using embedded chain")
                    ok(not calls,
                       "embedded: server startup made zero network calls")
                    host3, why3 = S.boringfail_check_host(
                        TEST_IP, os.path.join(td, "empty-data"))
                    ok(host3 == host and why3 == "",
                       "embedded: --check fresh DATA uses embedded chain")

                    # End-to-end serve_in_thread on an ephemeral local port
                    # with a fresh data tree, still fully offline.
                    data3 = os.path.join(td, "serve-data")
                    os.makedirs(data3, exist_ok=True)
                    S.DATA = data3
                    S.LOG = os.path.join(data3, "beacons.log")
                    S.EVENTS = os.path.join(data3, "w18-events.jsonl")
                    S.CRASHES = os.path.join(data3, "crashes.tsv")
                    S.PORT = 0
                    S.local_ipv4s = lambda: [LOCAL_IP]
                    port = free_port()
                    cfg = types.SimpleNamespace(
                        ip=TEST_IP, port=port, port_explicit=True,
                        http=False, boringfail=True, data=data3,
                        logs=os.path.join(data3, "logs"),
                        server_out=os.path.join(data3, "logs",
                                                "server.out"),
                        log_path=None, prefix="c8", rolls=0, verbose=1,
                        public_host=None, tls_mode="ca")
                    sink = FakeSink()
                    handle = FG.serve_in_thread(cfg, sink, S)
                    try:
                        ok(handle.banner.startswith(
                            "w18 test server: https://%s:%d " % (host, port)),
                           "embedded: serve_in_thread fresh DATA binds "
                           "boringfail DNS host on ephemeral port")
                        ok(cfg.public_host == host and
                           cfg.tls_mode == "boringfail" and
                           any("source=embedded" in text
                               for _k, text in sink.lines),
                           "embedded: serve_in_thread logs source=embedded")
                        ok(not calls,
                           "embedded: serve_in_thread made zero network calls")
                    finally:
                        handle.stop()
            finally:
                os.environ.clear()
                os.environ.update(saved_env)
                for name, value in saved.items():
                    setattr(S, name, value)


def test_malformed_missing_expired_fallbacks_offline():
    host = B.host_for_ipv4(TEST_IP)
    with tempfile.TemporaryDirectory(prefix="bf-emb-") as td:
        with network_blocked() as calls:
            old_b64 = E.CHAIN_DER_B64
            try:
                E.CHAIN_DER_B64 = ("!!!not-base64!!!",)
                plan = B.prepare_mode(
                    True, TEST_IP, os.path.join(td, "malformed"))
                ok(plan.mode == "ca" and plan.public_host is None and
                   plan.warnings and
                   "falling back" in plan.warnings[-1].lower(),
                   "embedded: malformed embedded chain falls back to local CA")
                E.CHAIN_DER_B64 = ()
                plan2 = B.prepare_mode(
                    True, TEST_IP, os.path.join(td, "missing"))
                ok(plan2.mode == "ca" and plan2.public_host is None and
                   plan2.warnings and
                   "falling back" in plan2.warnings[-1].lower(),
                   "embedded: missing embedded chain falls back to local CA")
            finally:
                E.CHAIN_DER_B64 = old_b64
            ok(not calls,
               "embedded: malformed/missing fallback made zero network calls")

            # Malformed cache is ignored in favor of valid embedded chain.
            bad_cache = os.path.join(td, "bad-cache-data", "tls",
                                     "boringfail")
            os.makedirs(bad_cache, exist_ok=True)
            with open(os.path.join(bad_cache, "genuine-chain.pem"), "wb") as fh:
                fh.write(b"not a certificate\n")
            plan3 = B.prepare_mode(
                True, TEST_IP,
                os.path.join(td, "bad-cache-data"))
            ok(plan3.mode == "boringfail" and
               plan3.info is not None and
               plan3.info.source == "embedded",
               "embedded: malformed cache falls back to embedded chain")

            # Expired cache + expired embedded -> local CA, no network.
            expired_now = B._iso_to_epoch(E.NOT_AFTER) + 10
            data_exp = os.path.join(td, "expired-data")
            plan_seed = B.prepare_mode(
                True, TEST_IP, data_exp)
            ok(plan_seed.mode == "boringfail",
               "embedded: seeded cache for expiry test")
            plan_exp = B.prepare_mode(
                True, TEST_IP, data_exp, now=expired_now)
            ok(plan_exp.mode == "ca" and plan_exp.public_host is None and
               plan_exp.warnings and
               "falling back" in plan_exp.warnings[-1].lower(),
               "embedded: expired cache+embedded falls back to local CA")
            ready, why = B.cached_ready(
                host, B.DEFAULT_SUFFIX, os.path.join(
                    data_exp, "tls", "boringfail"), now=expired_now)
            ok(ready is False and "expired" in why.lower(),
               "embedded: cached_ready rejects expired embedded/cache")
            ok(not calls,
               "embedded: expired fallback made zero network calls")


def test_secret_scanner_allows_embedded_but_blocks_private_keys():
    scanner = os.path.join(ROOT, "tools", "check_secrets.py")
    if not os.path.exists(scanner):
        print("SKIP  secrets scanner (tools/check_secrets.py not shipped)")
        return
    proc = subprocess.run(
        [sys.executable, scanner, "--include", "boringfail_embedded.py"],
        capture_output=True, text=True, cwd=ROOT)
    ok(proc.returncode == 0 and "secrets: OK" in proc.stdout,
       "secrets: tracked embedded public chain passes scanner")
    text = open(os.path.join(ROOT, "boringfail_embedded.py"),
                encoding="utf-8").read()
    ok("-----BEGIN " + "CERTIFICATE-----" not in text and
       "PRIVATE KEY" not in text,
       "secrets: embedded module contains only base64 DER, no PEM markers")
    os.makedirs(os.path.join(ROOT, "tmp"), exist_ok=True)
    td = tempfile.mkdtemp(prefix="secret-scan-", dir=os.path.join(ROOT, "tmp"))
    try:
        rel = os.path.relpath(os.path.join(td, "synthetic.pem"), ROOT)
        with open(os.path.join(td, "synthetic.pem"), "w",
                  encoding="utf-8") as fh:
            fh.write("-----BEGIN " + "PRIVATE KEY-----\n")
            fh.write("-----BEGIN " + "CERTIFICATE-----\n")
        bad = subprocess.run(
            [sys.executable, scanner, "--include", rel],
            capture_output=True, text=True, cwd=ROOT)
        ok(bad.returncode != 0 and
           "private-key marker" in bad.stdout and
           "certificate block" in bad.stdout,
           "secrets: scanner still blocks private keys and literal cert blocks")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    test_provenance()
    test_fresh_cache_and_hit_offline()
    test_prepare_and_server_fresh_data_offline()
    test_malformed_missing_expired_fallbacks_offline()
    test_secret_scanner_allows_embedded_but_blocks_private_keys()
    print("OK %d checks" % N[0])


if __name__ == "__main__":
    main()
