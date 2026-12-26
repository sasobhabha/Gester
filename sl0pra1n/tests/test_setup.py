#!/usr/bin/env python3
"""Offline tests for setup/dependency behavior -- no device, no network.

Covers the shared pymobiledevice3 resolver, server/target_gate/offsets
honouring W18_PMD/--pmd, the CA/profile bootstrap, and `./pwn --check`
structured failures (with a fake pmd/module for the success path).

Run: python3 tests/test_setup.py
"""
import asyncio
import contextlib
import http.client
import importlib.util
import os
import plistlib
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "native-call"))

import offsets          # noqa: E402
import pwn_foreground as FG  # noqa: E402
import pwn_pmd          # noqa: E402
import pwn_reroll as RR # noqa: E402
import server as S      # noqa: E402
import target_gate as TG  # noqa: E402

N = [0]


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


def write_exec(path, body):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, 0o755)
    return path


class FakeSink(object):
    def __init__(self):
        self.lines = []

    def emit(self, kind, text, level=0):
        self.lines.append((kind, text))

    def poll(self, path):
        pass


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def load_serve_ca():
    path = os.path.join(ROOT, "serve-ca-profile.py")
    spec = importlib.util.spec_from_file_location("w18_serve_ca_setup", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pmd_resolver(tmp):
    good = write_exec(os.path.join(tmp, "pmd-good"),
                      "#!/bin/sh\nif [ \"$1\" = version ]; then echo 11.75.0; fi\n")
    bad = os.path.join(tmp, "pmd-missing")
    with env_saved():
        os.environ.pop("W18_PMD", None)
        argv, src = pwn_pmd.resolve(explicit=good, env={})
        ok(argv == [good] and src == "explicit",
           "pmd: explicit valid executable wins")
        try:
            pwn_pmd.resolve(explicit=bad, env={})
            ok(False, "pmd: invalid explicit path must fail loudly")
        except pwn_pmd.PmdError as exc:
            ok("not an executable" in str(exc)
               and "pip install -r requirements.txt" in str(exc),
               "pmd: invalid explicit path fails with install hint")
        os.environ["W18_PMD"] = good
        argv, src = pwn_pmd.resolve(env=os.environ)
        ok(argv == [good] and src == "explicit",
           "pmd: W18_PMD valid executable is honoured")
        os.environ["W18_PMD"] = bad
        try:
            pwn_pmd.resolve(env=os.environ)
            ok(False, "pmd: invalid W18_PMD must fail loudly")
        except pwn_pmd.PmdError:
            ok(True, "pmd: invalid W18_PMD fails loudly")

        old_which = pwn_pmd.shutil.which
        try:
            pwn_pmd.shutil.which = lambda name: good
            argv, src = pwn_pmd.resolve(env={})
            ok(argv == [good] and src == "path",
               "pmd: PATH fallback resolves pymobiledevice3")
            pwn_pmd.shutil.which = lambda name: None
            argv, src = pwn_pmd.resolve(env={}, python="/opt/py")
            ok(argv == ["/opt/py", "-B", "-m", "pymobiledevice3"]
               and src == "module",
               "pmd: module fallback uses the same Python with -B")
        finally:
            pwn_pmd.shutil.which = old_which

    cok, cver, _ = pwn_pmd.check_cli([good])
    ok(cok and cver == "11.75.0", "pmd: CLI version check parses 11.75.0")
    modroot = os.path.join(tmp, "fakemod")
    pkg = os.path.join(modroot, "pymobiledevice3")
    os.makedirs(pkg, exist_ok=True)
    open(os.path.join(pkg, "__init__.py"), "w").close()
    dist = os.path.join(modroot, "pymobiledevice3-11.75.0.dist-info")
    os.makedirs(dist, exist_ok=True)
    with open(os.path.join(dist, "METADATA"), "w", encoding="utf-8") as fh:
        fh.write("Metadata-Version: 2.1\nName: pymobiledevice3\n"
                 "Version: 11.75.0\n")
    env = dict(os.environ)
    env["PYTHONPATH"] = modroot
    mok, mver, _ = pwn_pmd.check_module(python=sys.executable, env=env)
    ok(mok and mver == "11.75.0", "pmd: module import/version check sees 11.75.0")


def test_consumers_honour_pmd(tmp):
    good = write_exec(os.path.join(tmp, "pmd-all"),
                      "#!/bin/sh\n"
                      "if [ \"$1\" = version ]; then echo 11.75.0; exit 0; fi\n"
                      "if [ \"$1\" = lockdown ] && [ \"$2\" = info ]; then\n"
                      "  printf '%s\\n' '{\"ProductType\":\"iPhone18,4\","
                      "\"BuildVersion\":\"24A437\"}'\n"
                      "  exit 0\n"
                      "fi\n"
                      "if [ \"$1\" = usbmux ] && [ \"$2\" = list ]; then\n"
                      "  printf '%s\\n' '[{\"UniqueDeviceID\":\"UDID-TEST\","
                      "\"DeviceName\":\"iPhoneAir\",\"ProductType\":\"iPhone18,4\","
                      "\"ProductVersion\":\"27.0\",\"BuildVersion\":\"24A437\"}]'\n"
                      "  exit 0\n"
                      "fi\n"
                      "exit 1\n")
    bad = os.path.join(tmp, "pmd-nope")
    with env_saved():
        os.environ["W18_PMD"] = good
        ok(S._pmd_argv() == [good], "server: _pmd_argv honours W18_PMD")
        ok(TG._pmd_argv() == [good], "target_gate: _pmd_argv honours W18_PMD")
        ok(offsets._detect_physical(timeout=5) == ("iPhone18,4", "24A437"),
           "offsets: _detect_physical honours W18_PMD")
        os.environ["W18_PMD"] = bad
        try:
            S._pmd_argv()
            ok(False, "server: invalid W18_PMD must fail loudly")
        except pwn_pmd.PmdError as exc:
            ok("not an executable" in str(exc),
               "server: invalid W18_PMD raises PmdError with hint")
        try:
            TG._pmd_argv()
            ok(False, "target_gate: invalid W18_PMD must fail loudly")
        except SystemExit as exc:
            ok("not an executable" in str(exc),
               "target_gate: invalid --pmd/W18_PMD exits with hint")
        try:
            offsets._detect_physical(timeout=5)
            ok(False, "offsets: invalid W18_PMD must fail loudly")
        except offsets.DetectError as exc:
            ok("not an executable" in str(exc),
               "offsets: invalid W18_PMD raises DetectError with hint")

        old_which = pwn_pmd.shutil.which
        try:
            pwn_pmd.shutil.which = lambda name: good
            os.environ.pop("W18_PMD", None)
            ok(TG._pmd_argv() == [good],
               "target_gate: _pmd_argv falls back to PATH")
        finally:
            pwn_pmd.shutil.which = old_which

    with env_saved():
        calls = []

        async def fake_exec(argv, timeout=60):
            calls.append(list(argv))
            return 0, "", ""
        old_exec = RR._exec
        try:
            RR._exec = fake_exec
            cfg = types.SimpleNamespace(udid="UDID-TEST",
                                        pmd_argv=["/opt/pmd"])
            sink = FakeSink()
            res = asyncio.run(RR.unlock_best_effort(cfg, sink, want=True))
        finally:
            RR._exec = old_exec
        ok(res == "swiped" and calls and calls[0] == [
            "/opt/pmd", "developer", "core-device", "hid", "drag",
            "0.5", "0.92", "0.5", "0.35", "--steps", "10",
            "--duration", "0.3", "--udid", "UDID-TEST"],
           "reroll: --unlock uses pymobiledevice3 core-device hid drag")
        ok(any("swipe-up" in t for _k, t in sink.lines),
           "reroll: unlock logs the HID swipe result")


def test_ca_bootstrap(tmp):
    if not shutil.which("openssl"):
        print("SKIP  CA bootstrap (openssl not installed)")
        return
    mod = load_serve_ca()
    data = os.path.join(tmp, "cadata")
    with env_saved():
        for k in ("W18_CA_PEM", "W18_CA_KEY", "W18_CA_PROFILE", "W18_DATA"):
            os.environ.pop(k, None)
        info = mod.create_ca(data_dir=data)
        cert, key, profile = info["cert"], info["key"], info["profile"]
        ok(info["created"] and os.path.isfile(cert)
           and os.path.isfile(key) and os.path.isfile(profile),
           "ca: --create writes ca.pem, ca.key and ca.mobileconfig")
        ok(stat.S_IMODE(os.stat(key).st_mode) == 0o600,
           "ca: private key is mode 0600")
        pem = open(cert, "rb").read()
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        doc = plistlib.loads(open(profile, "rb").read())
        root = doc["PayloadContent"][0]
        ok(doc["PayloadType"] == "Configuration"
           and doc["PayloadIdentifier"] == "local.w18.airtest"
           and root["PayloadType"] == "com.apple.security.root"
           and root["PayloadContent"] == der,
           "ca: profile embeds DER root as com.apple.security.root")
        info2 = mod.create_ca(data_dir=data)
        ok(info2["created"] is False and open(cert, "rb").read() == pem,
           "ca: rerun reuses existing pair (device trust preserved)")
        info3 = mod.create_ca(data_dir=data, force=True)
        ok(info3["created"] is True and open(cert, "rb").read() != pem
           and stat.S_IMODE(os.stat(key).st_mode) == 0o600,
           "ca: --force regenerates the pair with key 0600")
        doc3 = plistlib.loads(open(profile, "rb").read())
        der3 = ssl.PEM_cert_to_DER_cert(
            open(cert, "rb").read().decode("ascii"))
        ok(doc3["PayloadContent"][0]["PayloadContent"] == der3,
           "ca: profile follows regenerated root")
        srv, p = mod.make_server(port=0, profile=profile, bind="127.0.0.1")
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("HEAD", "/ca.mobileconfig")
            r = c.getresponse()
            r.read()
            ok(r.status == 200 and
               r.getheader("Content-Type") == "application/x-apple-aspen-config",
               "ca: profile listener serves the Apple config MIME type")
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()
        # CLI --create exits after creating files.
        data2 = os.path.join(tmp, "cacli")
        env = dict(os.environ)
        for k in ("W18_CA_PEM", "W18_CA_KEY", "W18_CA_PROFILE", "W18_DATA"):
            env.pop(k, None)
        p = subprocess.run([sys.executable, "-B",
                            os.path.join(ROOT, "serve-ca-profile.py"),
                            "--create", "--data", data2],
                           capture_output=True, text=True, env=env, timeout=60)
        ok(p.returncode == 0
           and os.path.isfile(os.path.join(data2, "ca.pem"))
           and os.path.isfile(os.path.join(data2, "ca.key"))
           and os.path.isfile(os.path.join(data2, "ca.mobileconfig")),
           "ca: serve-ca-profile.py --create CLI bootstraps data/")


def test_check_success_and_failure(tmp):
    if not shutil.which("openssl"):
        print("SKIP  ./pwn --check success path (openssl not installed)")
        return
    pmd = write_exec(os.path.join(tmp, "fake-pmd"),
                     "#!/bin/sh\n"
                     "if [ \"$1\" = version ]; then echo 11.75.0; exit 0; fi\n"
                     "if [ \"$1\" = usbmux ] && [ \"$2\" = list ]; then\n"
                     "  printf '%s\\n' '[{\"UniqueDeviceID\":\"UDID-TEST\","
                     "\"DeviceName\":\"iPhoneAir\",\"ProductType\":\"iPhone18,4\","
                     "\"ProductVersion\":\"27.0\",\"BuildVersion\":\"24A437\"}]'\n"
                     "  exit 0\n"
                     "fi\n"
                     "exit 1\n")
    modroot = os.path.join(tmp, "mod")
    pkg = os.path.join(modroot, "pymobiledevice3")
    os.makedirs(pkg, exist_ok=True)
    open(os.path.join(pkg, "__init__.py"), "w").close()
    dist = os.path.join(modroot, "pymobiledevice3-11.75.0.dist-info")
    os.makedirs(dist, exist_ok=True)
    with open(os.path.join(dist, "METADATA"), "w", encoding="utf-8") as fh:
        fh.write("Metadata-Version: 2.1\nName: pymobiledevice3\n"
                 "Version: 11.75.0\n")
    data = os.path.join(tmp, "checkdata")
    port = free_port()
    old_s = (S.DATA, S.PORT, S.local_ipv4s, S.ROOT)
    old_env = dict(os.environ)
    try:
        with env_saved():
            os.environ["PYTHONPATH"] = modroot
            os.environ.pop("W18_PMD", None)
            parser = FG.build_parser()
            cfg = FG.Config(parser.parse_args(
                ["--udid", "UDID-TEST", "--data", data, "--port", str(port),
                 "--no-boringfail", "--pmd", pmd]))
            S.DATA, S.PORT, S.ROOT = data, port, ROOT
            S.local_ipv4s = lambda: ["192.0.2.9"]
            sink = FakeSink()
            rc = FG.check(cfg, sink)
            blob = "\n".join(t for _k, t in sink.lines)
            ok(rc == 0 and "check: " in blob and "0 failed" in blob,
               "check: fake pmd/module/openssl/non-loopback passes")
            ok("pymobiledevice3 CLI 11.75.0" in blob
               and "pymobiledevice3 module 11.75.0" in blob
               and "automation on" in blob and "openssl" in blob,
               "check: verifies CLI + module version + automation + openssl")
            cfg_no = FG.Config(parser.parse_args(
                ["--udid", "UDID-TEST", "--data", data, "--port", str(port),
                 "--no-boringfail", "--pmd", pmd, "--no-automation"]))
            sink_no = FakeSink()
            rc_no = FG.check(cfg_no, sink_no)
            blob_no = "\n".join(t for _k, t in sink_no.lines)
            ok(rc_no == 0 and "HID open via pymobiledevice3 CoreDevice HID"
               in blob_no,
               "check: --no-automation uses pymobiledevice3 HID")
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        S.DATA, S.PORT, S.local_ipv4s, S.ROOT = old_s

    data2 = os.path.join(tmp, "checkfail")
    port2 = free_port()
    old_s = (S.DATA, S.PORT, S.local_ipv4s, S.ROOT)
    try:
        with env_saved():
            os.environ["W18_PMD"] = os.path.join(tmp, "missing-pmd")
            os.environ.pop("W18_BORINGFAIL", None)
            parser = FG.build_parser()
            cfg = FG.Config(parser.parse_args(
                ["--udid", "UDID-TEST", "--data", data2, "--port", str(port2),
                 "--no-boringfail"]))
            ok(cfg.pmd_error and "pip install -r requirements.txt" in cfg.pmd_error,
               "check: invalid W18_PMD is retained as a loud config error")
            S.DATA, S.PORT, S.ROOT = data2, port2, ROOT
            S.local_ipv4s = lambda: ["127.0.0.1"]
            sink = FakeSink()
            rc = FG.check(cfg, sink)
            blob = "\n".join(t for _k, t in sink.lines)
            ok(rc == 2 and "check: " in blob and "failed" in blob,
               "check: failures return structured rc=2")
            ok("not an executable" in blob and "loopback" in blob,
               "check: reports invalid pmd and loopback IPv4")
            ok("support table did not resolve" in blob,
               "check: SystemExit from inventory is caught and reported")
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        S.DATA, S.PORT, S.local_ipv4s, S.ROOT = old_s


def main():
    with tempfile.TemporaryDirectory(prefix="w18-setup-") as tmp:
        test_pmd_resolver(tmp)
        test_consumers_honour_pmd(tmp)
        test_ca_bootstrap(tmp)
        test_check_success_and_failure(tmp)
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
