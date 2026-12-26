#!/usr/bin/env python3
"""Offline tests for CVE-2026-114015 ("boringfail") TLS serving support.

No device, Air, live server, or external network is used.  Synthetic local
certificates are generated with the system openssl under a temp directory; the
only network-ish tests are isolated localhost TLS handshakes.

Run: python3 tests/test_boringfail.py
"""
import base64
import contextlib
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import boringfail as B          # noqa: E402
import pwn_backend_air as AIR   # noqa: E402
import pwn_cli as C             # noqa: E402
import pwn_foreground as FG     # noqa: E402
import server as S              # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def expect_raises(fn, what, contains=None):
    try:
        fn()
    except Exception as exc:
        msg = str(exc)
        ok(contains is None or contains.lower() in msg.lower(),
           "%s (%s)" % (what, msg[:100]))
        return
    ok(False, "%s (did not raise)" % what)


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


def run_openssl(*args):
    proc = subprocess.run([B._openssl_path()] + list(args),
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError("openssl %s failed: %s %s"
                           % (args[0], proc.stdout, proc.stderr))
    return proc.stdout


def gen_key(path):
    run_openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout",
                "-out", path)


def make_pki(td):
    p = lambda name: os.path.join(td, name)
    gen_key(p("root.key"))
    run_openssl("req", "-new", "-x509", "-key", p("root.key"),
                "-out", p("root.pem"), "-days", "365",
                "-subj", "/CN=BF Test Root",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    gen_key(p("int.key"))
    run_openssl("req", "-new", "-key", p("int.key"),
                "-out", p("int.csr"), "-subj", "/CN=BF Test Intermediate")
    with open(p("int.ext"), "w", encoding="utf-8") as fh:
        fh.write("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                 "keyUsage=critical,keyCertSign,cRLSign\n"
                 "authorityInfoAccess=caIssuers;URI:http://aia.test/root.der\n")
    run_openssl("x509", "-req", "-in", p("int.csr"), "-CA", p("root.pem"),
                "-CAkey", p("root.key"), "-set_serial", "0x1234",
                "-days", "365", "-sha256", "-extfile", p("int.ext"),
                "-out", p("int.pem"))

    def leaf(name, cn, san, days, aia=True):
        gen_key(p(name + ".key"))
        run_openssl("req", "-new", "-key", p(name + ".key"),
                    "-out", p(name + ".csr"), "-subj", "/CN=" + cn)
        ext = ("basicConstraints=critical,CA:FALSE\n"
               "keyUsage=critical,digitalSignature\n"
               "extendedKeyUsage=serverAuth\n"
               "subjectAltName=DNS:%s\n" % san)
        if aia:
            ext += "authorityInfoAccess=caIssuers;URI:http://aia.test/int.der\n"
        with open(p(name + ".ext"), "w", encoding="utf-8") as fh:
            fh.write(ext)
        run_openssl("x509", "-req", "-in", p(name + ".csr"),
                    "-CA", p("int.pem"), "-CAkey", p("int.key"),
                    "-set_serial", "0x%x" % (0x5000 + len(name)),
                    "-days", str(days), "-sha256", "-extfile", p(name + ".ext"),
                    "-out", p(name + ".pem"))

    leaf("leaf", "*.bf.test", "*.bf.test", 60)
    leaf("near", "*.bf.test", "*.bf.test", 5)
    leaf("wrong", "*.other.test", "*.other.test", 60)

    # Second intermediate/leaf pair for signature-failure testing.
    gen_key(p("int2.key"))
    run_openssl("req", "-new", "-key", p("int2.key"),
                "-out", p("int2.csr"), "-subj", "/CN=BF Test Other Int")
    with open(p("int2.ext"), "w", encoding="utf-8") as fh:
        fh.write("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                 "keyUsage=critical,keyCertSign,cRLSign\n")
    run_openssl("x509", "-req", "-in", p("int2.csr"), "-CA", p("root.pem"),
                "-CAkey", p("root.key"), "-set_serial", "0x2222",
                "-days", "365", "-sha256", "-extfile", p("int2.ext"),
                "-out", p("int2.pem"))
    gen_key(p("leaf2.key"))
    run_openssl("req", "-new", "-key", p("leaf2.key"),
                "-out", p("leaf2.csr"), "-subj", "/CN=*.bf.test")
    with open(p("leaf2.ext"), "w", encoding="utf-8") as fh:
        fh.write("basicConstraints=critical,CA:FALSE\n"
                 "keyUsage=critical,digitalSignature\n"
                 "extendedKeyUsage=serverAuth\n"
                 "subjectAltName=DNS:*.bf.test\n")
    run_openssl("x509", "-req", "-in", p("leaf2.csr"),
                "-CA", p("int2.pem"), "-CAkey", p("int2.key"),
                "-set_serial", "0x9999", "-days", "60", "-sha256",
                "-extfile", p("leaf2.ext"), "-out", p("leaf2.pem"))

    def pem_bytes(path):
        with open(path, "r", encoding="ascii") as fh:
            return fh.read().encode("ascii")

    def der_of(path):
        return ssl.PEM_cert_to_DER_cert(pem_bytes(path).decode("ascii"))

    out = {
        "dir": td,
        "root_pem": pem_bytes(p("root.pem")),
        "root_der": der_of(p("root.pem")),
        "int_pem": pem_bytes(p("int.pem")),
        "int_der": der_of(p("int.pem")),
        "leaf_pem": pem_bytes(p("leaf.pem")),
        "leaf_der": der_of(p("leaf.pem")),
        "leaf_key": p("leaf.key"),
        "near_der": der_of(p("near.pem")),
        "wrong_der": der_of(p("wrong.pem")),
        "leaf2_der": der_of(p("leaf2.pem")),
    }
    out["root_fp"] = hashlib.sha256(out["root_der"]).hexdigest()
    out["chain_pem"] = out["leaf_pem"] + out["int_pem"]
    out["near_chain"] = (B.der_to_pem(out["near_der"]).encode("ascii")
                         + out["int_pem"])
    out["wrong_chain"] = (B.der_to_pem(out["wrong_der"]).encode("ascii")
                          + out["int_pem"])
    out["badsig_chain"] = (B.der_to_pem(out["leaf2_der"]).encode("ascii")
                           + out["int_pem"])
    return out


# ------------------------------------------------------------ host mapping
def test_host_mapping():
    ok(B.host_for_ipv4("169.254.178.70") ==
       "web--169-254-178-70.wnemaa4u.07151129.xyz",
       "host: Air link-local IPv4 maps to dashed wildcard hostname")
    ok(B.host_for_ipv4("192.0.2.5", "Example.TEST.") ==
       "web--192-0-2-5.example.test",
       "host: generic IPv4 + normalized custom suffix")
    ok(B.host_for_ipv4("1.2.3.4", "suffix.test") ==
       "web--1-2-3-4.suffix.test", "host: generic IPv4 mapping")
    for bad in ("not-an-ip", "169.254.1.256", "2001:db8::1", "",
                "01.2.3.4", "1.2.3.4.5"):
        expect_raises(lambda b=bad: B.host_for_ipv4(b), "host: rejects %r" % bad)
    for bad in ("", "localhost", "-bad.test", "bad_.test", "*.test",
                "a..b", "a" * 64 + ".test"):
        expect_raises(lambda b=bad: B.normalize_suffix(b),
                      "suffix: rejects %r" % bad[:24])
    host = B.host_for_ipv4("169.254.178.70")
    ok(B.wildcard_matches("*.wnemaa4u.07151129.xyz", host),
       "wildcard: single-label match")
    ok(not B.wildcard_matches("*.wnemaa4u.07151129.xyz",
                              "a.b.wnemaa4u.07151129.0337.xyz"),
       "wildcard: multi-label rejected")
    ok(not B.wildcard_matches("*.other.test", host),
       "wildcard: wrong suffix rejected")
    ok(not B.wildcard_matches(host, host),
       "wildcard: exact hostname is not a wildcard")
    ok(B.parse_switch(None, default=True) is True and
       B.parse_switch("0", default=True) is False and
       B.parse_switch("off", default=True) is False and
       B.parse_switch("1", default=False) is True,
       "switch: absent/0/off/1 parsing")


# --------------------------------------------------------- DER corruption
def test_der_corruption(pki):
    der = pki["leaf_der"]
    malformed = B.corrupt_validity_times(der)
    ok(len(malformed) == len(der),
       "malformed: DER length preserved")
    ok(B.extract_spki_der(malformed) == B.extract_spki_der(der),
       "malformed: SPKI bytes preserved")
    ok(malformed != der, "malformed: bytes changed")

    kids, idx = B._tbs_children(der)
    validity = kids[idx + 3]
    times = B._children(der, validity[2], validity[2] + validity[3])
    diff = [i for i, (a, b) in enumerate(zip(der, malformed)) if a != b]
    allowed = set()
    for _start, _tag, cstart, tlen in times[:2]:
        allowed.update(range(cstart, cstart + tlen))
        ok(malformed[cstart:cstart + tlen] == b"X" * tlen,
           "malformed: validity time contents overwritten with X")
    ok(set(diff) <= allowed and diff,
       "malformed: only validity time bytes differ")

    pem = B.der_to_pem(malformed)
    ok(B.parse_pem_certs(pem.encode("ascii")) == [malformed],
       "malformed: PEM round-trip preserves corrupted DER")
    doc = B._decode_cert(pem.encode("ascii"))
    ok(doc.get("notBefore") == "Bad time value" and
       doc.get("notAfter") == "Bad time value",
       "malformed: normal parser sees Bad time value")
    ok(B._decode_cert(pki["leaf_pem"]).get("notBefore") != "Bad time value",
       "malformed: original leaf parses normally")

    td = pki["dir"]
    mpath = os.path.join(td, "malformed.pem")
    with open(mpath, "wb") as fh:
        fh.write(pem.encode("ascii"))
    upath = os.path.join(td, "untrusted.pem")
    with open(upath, "wb") as fh:
        fh.write(pki["int_pem"])
    rpath = os.path.join(td, "root.pem")
    with open(rpath, "wb") as fh:
        fh.write(pki["root_pem"])
    proc = subprocess.run([B._openssl_path(), "verify", "-CAfile", rpath,
                           "-untrusted", upath, mpath],
                          capture_output=True, text=True, timeout=20)
    ok(proc.returncode != 0,
       "malformed: openssl verify rejects corrupted leaf")

    key = B.ensure_attacker_key(os.path.join(td, "attacker.key"))
    ok((os.stat(key).st_mode & 0o777) == 0o600,
       "malformed: attacker key is 0600")
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    leaf = B.build_malformed_leaf(host, key, workdir=td)
    ders = B.parse_pem_certs(leaf)
    ok(len(ders) == 1, "malformed: generated leaf is one PEM block")
    doc = B._decode_cert(leaf)
    ok(doc.get("notBefore") == "Bad time value" and
       ("DNS", host) in tuple(doc.get("subjectAltName", ())),
       "malformed: generated leaf names exact host and has bad validity")
    ok(len(B.extract_spki_der(ders[0])) > 32,
       "malformed: generated leaf SPKI extraction works")


# ---------------------------------------------------------- chain checks
def test_chain_validation(pki):
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    kw = dict(root_pem=pki["root_pem"],
              expected_root_sha256=pki["root_fp"])
    info = B.validate_chain(pki["chain_pem"], host, "bf.test", **kw)
    ok(info.leaf_sha256 == hashlib.sha256(pki["leaf_der"]).hexdigest(),
       "chain: leaf sha256 recorded")
    ok(info.chain_sha256 == hashlib.sha256(info.chain_pem).hexdigest(),
       "chain: chain sha256 recorded")
    ok(info.not_before.endswith("Z") and info.not_after.endswith("Z") and
       info.not_after_ts > info.not_before_ts,
       "chain: validity window recorded")
    ders = B.parse_pem_certs(info.chain_pem)
    ok(ders == [pki["leaf_der"], pki["int_der"]],
       "chain: normalized PEM order leaf then intermediate")

    expect_raises(lambda: B.validate_chain(
        pki["wrong_chain"], host, "bf.test", **kw),
        "chain: wrong SAN rejected", "SAN")
    expect_raises(lambda: B.validate_chain(
        pki["chain_pem"], B.host_for_ipv4("1.2.3.4", "other.test"),
        "other.test", **kw),
        "chain: wrong hostname rejected", "SAN")
    expect_raises(lambda: B.validate_chain(
        pki["chain_pem"], host, "bf.test", now=info.not_after_ts + 10, **kw),
        "chain: expired rejected", "expired")
    expect_raises(lambda: B.validate_chain(
        pki["chain_pem"], host, "bf.test",
        now=info.not_before_ts - 1000, **kw),
        "chain: not-yet-valid rejected", "not valid yet")
    expect_raises(lambda: B.validate_chain(
        pki["near_chain"], host, "bf.test", **kw),
        "chain: near-expiry rejected by renewal margin", "renewal margin")
    near = B.validate_chain(pki["near_chain"], host, "bf.test",
                            renewal_margin=0, **kw)
    ok(near.not_after_ts > near.not_before_ts,
       "chain: near-expiry unexpired accepted with margin=0")
    expect_raises(lambda: B.validate_chain(
        pki["badsig_chain"], host, "bf.test", **kw),
        "chain: bad signature rejected", "verification")
    expect_raises(lambda: B.validate_chain(
        pki["chain_pem"], host, "bf.test", root_pem=pki["root_pem"],
        expected_root_sha256="00" * 32),
        "chain: wrong pinned root rejected", "SHA-256")
    expect_raises(lambda: B.validate_chain(
        pki["chain_pem"], host, "bf.test", revoked=True, **kw),
        "chain: revoked metadata rejected", "revoked")

    def item(der, **over):
        doc = {
            "id": "1", "dns_names": ["*.bf.test"],
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2030-01-01T00:00:00Z",
            "ca": False, "server_auth": True, "revoked": False,
            "cert": {"data": base64.b64encode(der).decode("ascii")},
        }
        doc.update(over)
        return doc

    now = time.time()
    got, _ = B.select_ct_candidate([item(pki["leaf_der"])], "bf.test",
                                   host=host, now=now)
    ok(got == pki["leaf_der"], "CT: selects valid wildcard issuance")
    expect_raises(lambda: B.select_ct_candidate(
        [item(pki["leaf_der"], revoked=True)], "bf.test", host=host, now=now),
        "CT: only revoked candidate rejected")
    got, _ = B.select_ct_candidate(
        [item(pki["leaf_der"], id="1", revoked=True),
         item(pki["leaf_der"], id="2")],
        "bf.test", host=host, now=now)
    ok(got == pki["leaf_der"], "CT: revoked candidate skipped for valid one")
    expect_raises(lambda: B.select_ct_candidate(
        [item(pki["leaf_der"], not_after="2026-01-02T00:00:00Z")],
        "bf.test", host=host, now=now),
        "CT: expired metadata rejected")
    expect_raises(lambda: B.select_ct_candidate(
        [item(pki["leaf_der"], dns_names=["*.other.test"])],
        "bf.test", host=host, now=now),
        "CT: wrong SAN metadata rejected")


# --------------------------------------------------------- cache / fetch
def test_cache_and_fetch(pki):
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    kw = dict(root_pem=pki["root_pem"],
              expected_root_sha256=pki["root_fp"])

    def ct_item(der, **over):
        doc = {
            "id": "77", "dns_names": ["*.bf.test"],
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2030-01-01T00:00:00Z",
            "ca": False, "server_auth": True, "revoked": False,
            "cert": {"data": base64.b64encode(der).decode("ascii")},
        }
        doc.update(over)
        return doc

    ct_json = json.dumps([ct_item(pki["leaf_der"])]).encode()
    calls = []

    def fake_http(url, timeout=B.DEFAULT_TIMEOUT_S, limit=2_000_000):
        calls.append(url)
        if url.startswith(B.CTSPOTTER_URL):
            return ct_json
        if url == "http://aia.test/int.der":
            return pki["int_pem"]
        if url == "http://aia.test/root.der":
            return pki["root_der"]
        raise RuntimeError("unexpected URL %s" % url)

    old_http = B.http_get
    B.http_get = fake_http
    try:
        td = pki["dir"]
        cache = os.path.join(td, "cache")
        info = B.load_or_fetch_genuine_chain(
            "bf.test", cache, host=host, timeout=2, fetch=True,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])
        ok(info.source == "certspotter", "fetch: CertSpotter source recorded")
        ok(B.parse_pem_certs(info.chain_pem) ==
           [pki["leaf_der"], pki["int_der"]],
           "fetch: CT leaf + AIA intermediate assembled")
        ok(any("aia.test/int.der" in u for u in calls) and
           not any("aia.test/root.der" in u for u in calls),
           "fetch: followed AIA leaf -> intermediate and stopped at root")
        gpath = os.path.join(cache, "genuine-chain.pem")
        ok(os.path.isfile(gpath) and
           open(gpath, "rb").read() == info.chain_pem,
           "cache: genuine-chain.pem written")
        ok((os.stat(gpath).st_mode & 0o777) == 0o644,
           "cache: genuine chain is 0644")
        ok((os.stat(cache).st_mode & 0o777) == 0o700,
           "cache: directory is 0700")
        meta = json.load(open(os.path.join(cache, "meta.json"),
                              encoding="utf-8"))
        for key in ("suffix", "host", "leaf_sha256", "chain_sha256",
                    "notBefore", "notAfter", "source", "fetched_at"):
            ok(key in meta, "cache: meta.json has %s" % key)
        ok(meta["leaf_sha256"] == info.leaf_sha256 and
           meta["chain_sha256"] == info.chain_sha256 and
           meta["suffix"] == "bf.test",
           "cache: meta hashes/suffix match")
        ok(meta.get("root_sha256") == pki["root_fp"],
           "cache: meta records pinned root sha256")
        rpath = os.path.join(cache, "root-anchor.pem")
        ok(os.path.isfile(rpath) and
           hashlib.sha256(ssl.PEM_cert_to_DER_cert(
               open(rpath, encoding="ascii").read())).hexdigest() ==
           pki["root_fp"],
           "cache: public root anchor cached for offline validation")

        # Air's OS trust store lacks ISRG Root X2: with the cached root
        # anchor and network down, a prewarmed cache still validates/reuses.
        old_os = B.OS_TRUST_FILES
        old_http_off = B.http_get
        B.OS_TRUST_FILES = ()
        B.http_get = lambda *a, **k: (_ for _ in ()).throw(
            RuntimeError("offline"))
        try:
            offline = B.load_or_fetch_genuine_chain(
                "bf.test", cache, host=host, timeout=1,
                expected_root_sha256=pki["root_fp"])
            ok(offline.source == "cache" and not offline.warnings and
               offline.leaf_sha256 == info.leaf_sha256,
               "cache: offline reuse without root_file/OS anchor/network")
            ok(B.cached_ready(
                host, "bf.test", cache,
                expected_root_sha256=pki["root_fp"])[0] is True,
               "cache: offline cached_ready uses cached root anchor")
            # A cache without root-anchor.pem must not hit the network in
            # --check / fetch=False mode.
            cache2 = os.path.join(td, "cache-no-root")
            os.makedirs(cache2)
            with open(os.path.join(cache2, "genuine-chain.pem"), "wb") as fh:
                fh.write(info.chain_pem)
            ok(B.cached_ready(
                host, "bf.test", cache2,
                expected_root_sha256=pki["root_fp"])[0] is False,
               "cache: cached_ready without root anchor/OS/network false")
            expect_raises(lambda: B.load_or_fetch_genuine_chain(
                "bf.test", cache2, host=host, fetch=False, timeout=1,
                expected_root_sha256=pki["root_fp"]),
                "cache: fetch=False without root anchor does not fetch",
                "root anchor")
        finally:
            B.OS_TRUST_FILES = old_os
            B.http_get = old_http_off

        # Cache hit must not fetch at all.
        calls.clear()
        cached = B.load_or_fetch_genuine_chain(
            "bf.test", cache, host=host, timeout=2,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])
        ok(cached.source == "cache" and not calls,
           "cache: valid cache reused without network")
        ok(B.cached_ready(
            host, "bf.test", cache,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])[0] is True,
           "cache: cached_ready true for valid cache")

        # Fetch failure with near-expiry cache reuses unexpired cache + warning.
        old_http2 = B.http_get
        def failing_http(url, timeout=B.DEFAULT_TIMEOUT_S, limit=2_000_000):
            raise RuntimeError("network down")
        B.http_get = failing_http
        near_now = info.not_after_ts - 5 * 86400
        stale = B.load_or_fetch_genuine_chain(
            "bf.test", cache, host=host, timeout=1, now=near_now,
            fetch=True, root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])
        ok(stale.source == "cache-stale" and stale.warnings and
           "refresh failed" in stale.warnings[0],
           "cache: fetch failure reuses unexpired cache with warning")
        expect_raises(lambda: B.load_or_fetch_genuine_chain(
            "bf.test", cache, host=host, timeout=1, fetch=True,
            now=info.not_after_ts + 10,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"]),
            "cache: expired cache + fetch failure raises", "refresh failed")
        B.http_get = old_http2
    finally:
        B.http_get = old_http

    # Offline chain file override (no network).
    td = pki["dir"]
    chain_path = os.path.join(td, "override-chain.pem")
    with open(chain_path, "wb") as fh:
        fh.write(pki["chain_pem"])
    old_http = B.http_get
    B.http_get = lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("network must not be used"))
    try:
        info = B.load_or_fetch_genuine_chain(
            "bf.test", os.path.join(td, "cache-file"), host=host,
            chain_file=chain_path, fetch=False,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])
        ok(info.source.startswith("file:") and
           B.parse_pem_certs(info.chain_pem) ==
           [pki["leaf_der"], pki["int_der"]],
           "override: chain file used without network")
        ok(B.cached_ready(
            host, "bf.test", os.path.join(td, "cache-file"),
            chain_file=chain_path,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"])[0] is True,
           "override: cached_ready validates configured chain")
        bad_path = os.path.join(td, "bad-chain.pem")
        with open(bad_path, "wb") as fh:
            fh.write(pki["near_chain"])
        expect_raises(lambda: B.load_or_fetch_genuine_chain(
            "bf.test", os.path.join(td, "cache-bad"), host=host,
            chain_file=bad_path, fetch=False,
            root_file=os.path.join(td, "root.pem"),
            expected_root_sha256=pki["root_fp"]),
            "override: near-expiry chain file rejected")
    finally:
        B.http_get = old_http


# --------------------------------------------------------------- plan / TLS
def test_prepare_mode(pki):
    td = pki["dir"]
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    chain_path = os.path.join(td, "plan-chain.pem")
    with open(chain_path, "wb") as fh:
        fh.write(pki["chain_pem"])
    root_path = os.path.join(td, "root.pem")
    data = os.path.join(td, "data")
    plan = B.prepare_mode(
        True, "169.254.178.70", data, suffix="bf.test",
        chain_file=chain_path, root_file=root_path,
        expected_root_sha256=pki["root_fp"])
    ok(plan.mode == "boringfail" and plan.public_host == host and
       not plan.warnings, "plan: active boringfail host resolved")
    cache = os.path.join(data, "tls", "boringfail")
    blocks = B.parse_pem_certs(open(plan.server_chain, "rb").read())
    ok(len(blocks) == 3, "plan: server chain has malformed + 2 genuine certs")
    malformed_doc = B._decode_cert(B.der_to_pem(blocks[0]).encode("ascii"))
    ok(malformed_doc.get("notBefore") == "Bad time value" and
       ("DNS", host) in tuple(malformed_doc.get("subjectAltName", ())),
       "plan: first chain block is malformed leaf for exact host")
    ok(blocks[1] == pki["leaf_der"] and blocks[2] == pki["int_der"],
       "plan: genuine leaf + intermediate follow malformed leaf")
    ok((os.stat(plan.key_file).st_mode & 0o777) == 0o600,
       "plan: attacker key 0600")
    ok((os.stat(cache).st_mode & 0o777) == 0o700,
       "plan: cache dir 0700")
    key_before = open(plan.key_file, "rb").read()

    # IP change: same genuine chain/key, new host-specific server chain.
    plan2 = B.prepare_mode(
        True, "192.0.2.3", data, suffix="bf.test",
        chain_file=chain_path, root_file=root_path,
        expected_root_sha256=pki["root_fp"])
    ok(plan2.mode == "boringfail" and
       plan2.public_host == "web--192-0-2-3.bf.test" and
       plan2.server_chain != plan.server_chain,
       "plan: IP change regenerates host-specific server chain")
    ok(open(plan2.key_file, "rb").read() == key_before,
       "plan: attacker key reused across IP change")
    meta = json.load(open(os.path.join(cache, "meta.json"),
                          encoding="utf-8"))
    ok(meta["host"] == plan2.public_host,
       "plan: meta host updates for new IP")

    ca = B.prepare_mode(False, "169.254.178.70", data)
    ok(ca.mode == "ca" and ca.public_host is None and not ca.warnings,
       "plan: explicitly disabled -> CA with no warnings")
    bad_ip = B.prepare_mode(True, "not-an-ip", data, suffix="bf.test",
                            chain_file=chain_path, root_file=root_path,
                            expected_root_sha256=pki["root_fp"])
    ok(bad_ip.mode == "ca" and bad_ip.public_host is None and
       bad_ip.warnings, "plan: invalid IP falls back to CA with warning")
    bad_chain = B.prepare_mode(
        True, "169.254.178.70", os.path.join(td, "data-bad"),
        suffix="bf.test", chain_file=os.path.join(td, "missing.pem"),
        root_file=root_path, expected_root_sha256=pki["root_fp"])
    ok(bad_chain.mode == "ca" and bad_chain.warnings and
       "falling back" in bad_chain.warnings[-1].lower(),
       "plan: chain load failure falls back to CA with loud warning")


def test_tls_handshake(pki):
    td = pki["dir"]
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    cache = os.path.join(td, "tls-cache")
    key = B.ensure_attacker_key(os.path.join(cache, "attacker.key"))
    sc = B.build_server_chain(host, pki["chain_pem"], key, cache)
    ctx = B.make_tls_context(host, cache, server_chain=sc, key_file=key,
                             no_ticket=True)
    ok(ctx.minimum_version >= ssl.TLSVersion.TLSv1_2,
       "tls: context minimum version is TLS 1.2+")

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        unverified = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5,
                                           context=unverified)
        conn.request("GET", "/one")
        r1 = conn.getresponse()
        ok(r1.status == 200 and r1.read() == b"ok",
           "tls: Python unverified HTTPS handshake + request")
        conn.request("GET", "/two")
        r2 = conn.getresponse()
        ok(r2.status == 200 and r2.read() == b"ok",
           "tls: HTTP/1.1 keep-alive second request")
        conn.close()

        proc = subprocess.run(
            [B._openssl_path(), "s_client", "-connect", "127.0.0.1:%d" % port,
             "-servername", host, "-showcerts"],
            input=b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                  % host.encode("ascii"),
            capture_output=True, timeout=15)
        blocks = B.parse_pem_certs(proc.stdout)
        server_blocks = B.parse_pem_certs(open(sc, "rb").read())
        ok(len(blocks) == 3 and blocks == server_blocks and
           blocks[0] == server_blocks[0] and
           blocks[1] == pki["leaf_der"] and blocks[2] == pki["int_der"],
           "tls: openssl s_client sees malformed leaf then genuine chain")
        ok(proc.stdout.find(b"TLSv1.2") >= 0 or
           proc.stdout.find(b"TLSv1.3") >= 0,
           "tls: negotiated TLS 1.2+")

        root_path = os.path.join(td, "root.pem")
        verify = subprocess.run(
            [B._openssl_path(), "s_client", "-connect",
             "127.0.0.1:%d" % port, "-servername", host,
             "-verify_return_error", "-CAfile", root_path],
            input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=15)
        ok(verify.returncode != 0 or b"verify error" in verify.stderr.lower(),
           "tls: normal certificate verification rejects malformed leaf")

        strict = ssl.create_default_context(cafile=root_path)
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        failed = False
        try:
            strict.wrap_socket(sock, server_hostname=host)
        except ssl.SSLError:
            failed = True
        finally:
            try:
                sock.close()
            except OSError:
                pass
        ok(failed, "tls: strict Python client rejects malformed leaf")
    finally:
        srv.shutdown()
        srv.server_close()


# -------------------------------------------------------- config / URLs
class FakeSink(object):
    def __init__(self):
        self.lines = []

    def emit(self, kind, text, level=0):
        self.lines.append((kind, text))

    def poll(self, path):
        pass


def test_config_and_urls(pki):
    parser = FG.build_parser()
    with env_saved():
        data = os.path.join(pki["dir"], "cfgdata")
        for k in ("W18_BORINGFAIL", "W18_BORINGFAIL_SUFFIX",
                  "W18_BORINGFAIL_CHAIN", "W18_BORINGFAIL_CACHE_DIR",
                  "W18_HTTP", "W18_SERVE_CA", "W18_CERT", "W18_KEY"):
            os.environ.pop(k, None)
        os.environ["W18_PMD"] = os.path.join(pki["dir"], "no-pmd")

        def cfg(argv):
            return FG.Config(parser.parse_args(
                ["--udid", "UDID-TEST", "--data", data] + argv))

        c = cfg([])
        ok(c.boringfail is True and
           os.environ.get("W18_BORINGFAIL") == "1",
           "cfg: boringfail is ON by default and canonicalized")
        ok(c.boringfail_suffix == B.DEFAULT_SUFFIX and
           c.boringfail_cache_dir == os.path.join(data, "tls", "boringfail"),
           "cfg: default suffix/cache dir resolved")
        ok(c.public_host is None and c.tls_mode == "ca",
           "cfg: public_host starts unset")
        ok(S.boringfail_requested() is True,
           "server: boringfail_requested default true")

        c = cfg(["--no-boringfail"])
        ok(c.boringfail is False and
           os.environ.get("W18_BORINGFAIL") == "0",
           "cfg: --no-boringfail disables and canonicalizes")
        os.environ["W18_BORINGFAIL"] = "0"
        ok(cfg([]).boringfail is False, "cfg: W18_BORINGFAIL=0 disables")
        os.environ["W18_BORINGFAIL"] = "1"
        ok(cfg([]).boringfail is True, "cfg: W18_BORINGFAIL=1 enables")
        ok(cfg(["--no-boringfail"]).boringfail is False,
           "cfg: explicit --no-boringfail wins over env")
        os.environ["W18_BORINGFAIL"] = "0"
        ok(cfg(["--boringfail"]).boringfail is True,
           "cfg: explicit --boringfail wins over env")
        ok(cfg(["--no-boringfail"]).tls_mode == "ca",
           "cfg: disabled mode starts on CA")

        os.environ["W18_BORINGFAIL_SUFFIX"] = "env.test"
        ok(cfg([]).boringfail_suffix == "env.test",
           "cfg: W18_BORINGFAIL_SUFFIX honored")
        ok(cfg(["--boringfail-suffix", "cli.test"]).boringfail_suffix ==
           "cli.test", "cfg: --boringfail-suffix overrides env")
        os.environ["W18_BORINGFAIL_CHAIN"] = "/x/env-chain.pem"
        ok(cfg([]).boringfail_chain == "/x/env-chain.pem",
           "cfg: W18_BORINGFAIL_CHAIN honored")
        ok(cfg(["--boringfail-chain", "/x/cli-chain.pem"]).boringfail_chain
           == "/x/cli-chain.pem", "cfg: --boringfail-chain overrides env")
        os.environ["W18_BORINGFAIL_CACHE_DIR"] = "/x/env-cache"
        ok(cfg([]).boringfail_cache_dir == "/x/env-cache",
           "cfg: W18_BORINGFAIL_CACHE_DIR honored")
        ok(cfg(["--boringfail-cache-dir", "/x/cli-cache"])
           .boringfail_cache_dir == "/x/cli-cache",
           "cfg: --boringfail-cache-dir overrides env")

        # --http + boringfail conflict, cleanly reported.
        os.environ.pop("W18_BORINGFAIL", None)
        c = cfg(["--http"])
        ok(c.error and "--no-boringfail" in c.error and
           c.boringfail is True,
           "cfg: --http + default boringfail rejected with guidance")
        os.environ["W18_BORINGFAIL"] = "1"
        c = cfg(["--http"])
        ok(c.error and c.boringfail is True,
           "cfg: --http + W18_BORINGFAIL=1 rejected")
        c = cfg(["--http", "--no-boringfail"])
        ok(c.error is None and c.http is True and c.boringfail is False,
           "cfg: --http allowed with --no-boringfail")
        os.environ["W18_HTTP"] = "1"
        os.environ["W18_BORINGFAIL"] = "0"
        ok(cfg([]).http is True and cfg([]).boringfail is False,
           "cfg: W18_HTTP=1 allowed when W18_BORINGFAIL=0")
        os.environ.pop("W18_HTTP", None)
        os.environ.pop("W18_BORINGFAIL", None)

        # server request_origin fallback uses PUBLIC_HOST when active.
        old_ph = S.PUBLIC_HOST
        old_lip = S.local_ipv4s
        old_http = os.environ.pop("W18_HTTP", None)
        try:
            S.local_ipv4s = lambda: ["192.0.2.7"]
            S.PUBLIC_HOST = None
            ok(S.request_origin({}, port=8443) == "https://192.0.2.7:8443",
               "origin: no Host + no PUBLIC_HOST -> raw IP")
            S.PUBLIC_HOST = "web--169-254-178-70.wnemaa4u.07151129.xyz"
            ok(S.request_origin({}, port=8443) ==
               "https://web--169-254-178-70.wnemaa4u.07151129.xyz:8443",
               "origin: no Host + PUBLIC_HOST -> DNS origin")
            ok(S.request_origin({"Host": "example.test:8443"}, port=8443) ==
               "https://example.test:8443",
               "origin: Host header always wins")
            os.environ["W18_HTTP"] = "1"
            ok(S.request_origin({}, port=8443).startswith("http://"),
               "origin: W18_HTTP scheme preserved")
        finally:
            S.PUBLIC_HOST = old_ph
            S.local_ipv4s = old_lip
            os.environ.pop("W18_HTTP", None)
            if old_http is not None:
                os.environ["W18_HTTP"] = old_http

        # bk_base uses cfg.public_host when active.
        sink = FakeSink()
        cfg_bf = types.SimpleNamespace(
            ip="169.254.178.70", public_host=
            "web--169-254-178-70.wnemaa4u.07151129.xyz",
            port=8443, http=False)
        ok(AIR.AirBackend(cfg_bf, sink).bk_base() ==
           "https://web--169-254-178-70.wnemaa4u.07151129.xyz:8443",
           "bk_base: boringfail DNS host used")
        cfg_ca = types.SimpleNamespace(ip="192.0.2.4", public_host=None,
                                       port=8443, http=False)
        ok(AIR.AirBackend(cfg_ca, sink).bk_base() ==
           "https://192.0.2.4:8443",
           "bk_base: raw-IP CA fallback unchanged")
        cfg_http = types.SimpleNamespace(ip="192.0.2.4", public_host=None,
                                         port=8443, http=True)
        ok(AIR.AirBackend(cfg_http, sink).bk_base() ==
           "http://192.0.2.4:8443",
           "bk_base: plain HTTP scheme unchanged")

        # guide_url / guide emission use public_host.
        gcfg = types.SimpleNamespace(
            ip="192.0.2.4", port=8443, http=False,
            public_host="web--169-254-178-70.wnemaa4u.07151129.xyz")
        ok(FG.guide_url(gcfg) ==
           "https://web--169-254-178-70.wnemaa4u.07151129.xyz:8443/g",
           "guide_url: DNS host when boringfail active")
        old_which = FG.shutil.which
        FG.shutil.which = lambda name: None
        try:
            FG.emit_manual_guide(gcfg, sink)
        finally:
            FG.shutil.which = old_which
        ok(any("MANUAL guide: https://web--169-254-178-70.wnemaa4u."
               "07151129.xyz:8443/g" in text for _k, text in sink.lines),
           "guide: banner emits DNS guide URL")

        # --serve-ca still works but notes no CA install is needed.
        import pwn_driver as DRV
        old_load = DRV.load_module
        DRV.load_module = lambda *a, **k: (_ for _ in ()).throw(
            SystemExit("no profile"))
        try:
            ca_sink = FakeSink()
            ca_cfg = types.SimpleNamespace(serve_ca=8080,
                                           tls_mode="boringfail")
            ok(FG.serve_ca_in_thread(ca_cfg, ca_sink) is None and any(
                "no CA profile install is needed" in text
                for _k, text in ca_sink.lines),
               "serve-ca: active boringfail notes CA install is unnecessary")
        finally:
            DRV.load_module = old_load

        # CLI forwarding for ./pwn serve.
        class FakeFG(object):
            def __init__(self):
                self.argv = None

            def main(self, argv):
                self.argv = list(argv)
                return 0

        fg = FakeFG()
        rc = C.main(["serve", "--no-boringfail", "--http",
                     "--boringfail-suffix", "cli.test",
                     "--boringfail-chain", "/x/c.pem",
                     "--boringfail-cache-dir", "/x/cache"], fg=fg)
        ok(rc == 0 and "--no-boringfail" in fg.argv and
           "--http" in fg.argv and
           fg.argv[fg.argv.index("--boringfail-suffix") + 1] == "cli.test" and
           fg.argv[fg.argv.index("--boringfail-chain") + 1] == "/x/c.pem" and
           fg.argv[fg.argv.index("--boringfail-cache-dir") + 1] == "/x/cache",
           "cli: ./pwn serve forwards boringfail flags")
        fg2 = FakeFG()
        C.main(["serve", "--boringfail"], fg=fg2)
        ok("--boringfail" in fg2.argv,
           "cli: ./pwn serve forwards explicit --boringfail")


# ------------------------------------------------ server context integration
def test_server_context(pki):
    td = pki["dir"]
    chain_path = os.path.join(td, "srv-chain.pem")
    with open(chain_path, "wb") as fh:
        fh.write(pki["chain_pem"])
    root_path = os.path.join(td, "root.pem")
    host = B.host_for_ipv4("169.254.178.70", "bf.test")
    saved_attrs = {}
    names = ("CERT", "KEY", "CERT_PINNED", "PUBLIC_HOST", "TLS_MODE")
    for name in names:
        saved_attrs[name] = getattr(S, name)
    old_env = dict(os.environ)
    try:
        with env_saved():
            for k in ("W18_HTTP", "W18_BORINGFAIL_CHAIN",
                      "W18_BORINGFAIL_ROOT", "W18_BORINGFAIL_ROOT_SHA256",
                      "W18_BORINGFAIL_SUFFIX", "W18_BORINGFAIL_CACHE_DIR"):
                os.environ.pop(k, None)
            os.environ.update({
                "W18_BORINGFAIL": "1",
                "W18_BORINGFAIL_SUFFIX": "bf.test",
                "W18_BORINGFAIL_CHAIN": chain_path,
                "W18_BORINGFAIL_ROOT": root_path,
                "W18_BORINGFAIL_ROOT_SHA256": pki["root_fp"],
                "W18_BORINGFAIL_CACHE_DIR":
                    os.path.join(td, "srv-cache"),
            })
            ctx, plan = S.build_tls_context("169.254.178.70",
                                            os.path.join(td, "srv-data"))
            ok(plan.mode == "boringfail" and plan.public_host == host and
               S.PUBLIC_HOST == host and S.TLS_MODE == "boringfail",
               "server: build_tls_context activates boringfail by default")
            ok(ctx.minimum_version >= ssl.TLSVersion.TLSv1_2 and
               not plan.warnings,
               "server: boringfail context loads TLS 1.2+ without warnings")
            ok(os.path.isfile(os.path.join(td, "srv-cache", "attacker.key"))
               and (os.stat(os.path.join(td, "srv-cache", "attacker.key"))
                    .st_mode & 0o777) == 0o600,
               "server: cache key created 0600 under data cache dir")
            ok(S.boringfail_check_host(
                "169.254.178.70", os.path.join(td, "srv-data"))[0] == host,
               "server: --check preview finds valid cached/configured host")

            # Pinned CA pair warning while boringfail active.
            S.CERT = os.path.join(td, "leaf.pem")
            S.KEY = pki["leaf_key"]
            S.CERT_PINNED = True
            ctx, plan = S.build_tls_context("169.254.178.70",
                                            os.path.join(td, "srv-data"))
            ok(plan.mode == "boringfail" and any(
                "pinned W18_CERT/W18_KEY ignored" in w
                for w in plan.warnings),
               "server: warns pinned CA pair ignored while boringfail active")

            # Disable -> existing CA path, byte-identical raw-IP behavior.
            os.environ["W18_BORINGFAIL"] = "0"
            os.environ["W18_BORINGFAIL_CHAIN"] = os.path.join(td, "missing")
            ctx, plan = S.build_tls_context("169.254.178.70",
                                            os.path.join(td, "srv-data"))
            ok(plan.mode == "ca" and plan.public_host is None and
               not plan.warnings and S.PUBLIC_HOST is None and
               S.TLS_MODE == "ca",
               "server: W18_BORINGFAIL=0 uses CA path cleanly")

            # Fallback on bad chain with loud warning.
            os.environ["W18_BORINGFAIL"] = "1"
            ctx, plan = S.build_tls_context("169.254.178.70",
                                            os.path.join(td, "srv-data"))
            ok(plan.mode == "ca" and plan.public_host is None and
               plan.warnings and "falling back" in
               plan.warnings[-1].lower() and S.PUBLIC_HOST is None,
               "server: setup failure falls back to CA with loud warning")

            # Context-load failure also falls back cleanly.
            old_make = B.make_tls_context
            def boom(*a, **k):
                raise RuntimeError("simulated load_cert_chain failure")
            B.make_tls_context = boom
            try:
                os.environ["W18_BORINGFAIL_CHAIN"] = chain_path
                ctx, plan = S.build_tls_context(
                    "169.254.178.70", os.path.join(td, "srv-data"))
                ok(plan.mode == "ca" and any(
                    "TLS context failed" in w for w in plan.warnings),
                   "server: TLS context load failure falls back to CA")
            finally:
                B.make_tls_context = old_make
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        for name, value in saved_attrs.items():
            setattr(S, name, value)


def test_serve_in_thread_banner(pki):
    td = pki["dir"]
    chain_path = os.path.join(td, "sit-chain.pem")
    with open(chain_path, "wb") as fh:
        fh.write(pki["chain_pem"])
    root_path = os.path.join(td, "root.pem")
    saved = {}
    names = ("DATA", "LOG", "EVENTS", "CRASHES", "CERT", "KEY", "CERT_PINNED",
             "PUBLIC_HOST", "TLS_MODE", "local_ipv4s", "PORT")
    for name in names:
        saved[name] = getattr(S, name)
    old_env = dict(os.environ)
    try:
        with env_saved():
            for k in ("W18_HTTP", "W18_BORINGFAIL_CHAIN",
                      "W18_BORINGFAIL_ROOT", "W18_BORINGFAIL_ROOT_SHA256",
                      "W18_BORINGFAIL_SUFFIX", "W18_BORINGFAIL_CACHE_DIR"):
                os.environ.pop(k, None)
            data = os.path.join(td, "sit-data")
            os.makedirs(data, exist_ok=True)
            S.DATA = data
            S.LOG = os.path.join(data, "beacons.log")
            S.EVENTS = os.path.join(data, "w18-events.jsonl")
            S.CRASHES = os.path.join(data, "crashes.tsv")
            S.PORT = 0
            S.local_ipv4s = lambda: ["192.0.2.7"]
            os.environ.update({
                "W18_BORINGFAIL": "1",
                "W18_BORINGFAIL_SUFFIX": "bf.test",
                "W18_BORINGFAIL_CHAIN": chain_path,
                "W18_BORINGFAIL_ROOT": root_path,
                "W18_BORINGFAIL_ROOT_SHA256": pki["root_fp"],
                "W18_BORINGFAIL_CACHE_DIR": os.path.join(data, "tls",
                                                          "boringfail"),
            })
            port = free_port()

            def mkcfg(bf=True, http=False):
                return types.SimpleNamespace(
                    ip="169.254.178.70", port=port, port_explicit=True,
                    http=http, boringfail=bf, data=data, logs=os.path.join(
                        data, "logs"),
                    server_out=os.path.join(data, "logs", "server.out"),
                    log_path=None, prefix="c8", rolls=0, verbose=1,
                    public_host=None, tls_mode="ca")

            sink = FakeSink()
            cfg = mkcfg()
            handle = FG.serve_in_thread(cfg, sink, S)
            try:
                ok(handle.banner.startswith(
                    "w18 test server: https://web--169-254-178-70.bf.test:"
                    "%d " % port),
                   "banner: boringfail DNS host in w18 test server line")
                ok(cfg.public_host == "web--169-254-178-70.bf.test" and
                   cfg.tls_mode == "boringfail",
                   "banner: cfg public_host/tls_mode set")
                ok(any("boringfail TLS active" in t and
                       "leaf_sha256=" in t and "chain_sha256=" in t
                       for _k, t in sink.lines),
                   "banner: active mode logs host + fingerprints")
            finally:
                handle.stop()

            # Fallback banner uses raw IP and clears public_host.
            os.environ["W18_BORINGFAIL_CHAIN"] = os.path.join(td, "missing")
            S.CERT = os.path.join(td, "leaf.pem")
            S.KEY = pki["leaf_key"]
            S.CERT_PINNED = True
            port2 = free_port()
            cfg2 = mkcfg()
            cfg2.port = port2
            sink2 = FakeSink()
            handle2 = FG.serve_in_thread(cfg2, sink2, S)
            try:
                ok(handle2.banner.startswith(
                    "w18 test server: https://192.0.2.7:%d " % port2),
                   "banner: fallback uses raw IP")
                ok(cfg2.public_host is None and cfg2.tls_mode == "ca",
                   "banner: fallback clears public_host")
                ok(any("falling back" in t for _k, t in sink2.lines),
                   "banner: fallback warning emitted through sink")
                ok(any("TLS mode=ca (boringfail unavailable; fallback)" in t
                       for _k, t in sink2.lines),
                   "banner: fallback logs explicit CA mode line")
            finally:
                handle2.stop()

            # Plain HTTP path never builds TLS / clears public host.
            port3 = free_port()
            cfg3 = mkcfg(bf=False, http=True)
            cfg3.port = port3
            sink3 = FakeSink()
            handle3 = FG.serve_in_thread(cfg3, sink3, S)
            try:
                ok(handle3.banner.startswith(
                    "w18 test server: http://192.0.2.7:%d " % port3),
                   "banner: plain HTTP mode has no TLS")
                ok(cfg3.public_host is None and cfg3.tls_mode == "http" and
                   S.PUBLIC_HOST is None,
                   "banner: plain HTTP clears public host")
                c = http.client.HTTPConnection("127.0.0.1", port3, timeout=5)
                c.request("GET", "/params/levers")
                r = c.getresponse()
                body = r.read()
                c.close()
                ok(r.status == 200 and body.decode() == S.LEVERS + "\n",
                   "http: listener answers plain HTTP")
            finally:
                handle3.stop()
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        for name, value in saved.items():
            setattr(S, name, value)


def main():
    with tempfile.TemporaryDirectory(prefix="bf-test-") as td:
        pki = make_pki(td)
        test_host_mapping()
        test_der_corruption(pki)
        test_chain_validation(pki)
        test_cache_and_fetch(pki)
        test_prepare_mode(pki)
        test_tls_handshake(pki)
        test_config_and_urls(pki)
        test_server_context(pki)
        test_serve_in_thread_banner(pki)
    print("OK %d checks" % N[0])


if __name__ == "__main__":
    main()
