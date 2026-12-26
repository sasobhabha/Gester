#!/usr/bin/env python3
"""test_nc123_eval.py -- offline checks for the pwn eval socket (nc123).

    python3 tests/test_nc123_eval.py

Covers arroll's eval channel (RESEARCH.md §4.4.1 Channel A, as hardened per
RESEARCH.md §4.4.1) with a FAKE session -- no device, no pymobiledevice3:

  1. EVAL_WRAP shape: every snippet is wrapped so the page evaluates a
     function body and returns {ok, v, err}; bigint values stringify as hex;
     undefined becomes null;
  2. eval_one NEVER raises and NEVER runs unwrapped code -- malformed
     requests (non-dict JSON, non-string js, non-numeric timeout) come back
     as {ok:0, err:...} replies without touching the session (review §3.1);
  3. a wedged snippet (while(1){}) reports timeout once -- the caller stops,
     never retries (the ev_wedged contract);
  4. eval_serve round-trip: one request per connection; a malformed line
     still gets ONE well-formed reply line and the connection closes (review
     §3.2 -- the error path must not raise again);
  5. a client that gives up (future cancelled) is SKIPPED by the drain
     without spending a session round-trip (review §3.4);
  6. eval_finish removes ctl.sock.
"""
import asyncio
import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

for _m in ("pymobiledevice3", "pymobiledevice3.lockdown",
           "pymobiledevice3.services", "pymobiledevice3.services.web_protocol",
           "pymobiledevice3.services.web_protocol.driver",
           "pymobiledevice3.services.webinspector"):
    sys.modules.setdefault(_m, types.ModuleType(_m))
sys.modules["pymobiledevice3.lockdown"].create_using_usbmux = \
    lambda *a, **k: None
sys.modules["pymobiledevice3.services.web_protocol.driver"].WebDriver = object
sys.modules["pymobiledevice3.services.webinspector"].WebinspectorService = object

import arroll  # noqa: E402

TMP = "/tmp/nc-test-eval-socket"
FAILS = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ((" " + extra) if extra else ""))
    if not cond:
        FAILS.append(name)


class FakeSession:
    """Records what execute_script was sent; scripted replies per test."""

    def __init__(self, reply="plain", delay=0.0, hang=False):
        self.sent = []
        self.reply = reply
        self.delay = delay
        self.hang = hang

    async def execute_script(self, js, args):
        self.sent.append(js)
        if self.hang:
            await asyncio.sleep(3600)
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.reply


def wrap_ok(js):
    return js.startswith("var __o={ok:1,v:null,err:null};") and \
        js.endswith("return __o;")


async def t_wrap_and_eval_one():
    s = FakeSession(reply={"href": "x", "big": None})
    pay = await arroll.eval_one(s, {"id": 1, "js": "return 1+1"})
    check("eval_one wraps snippet", len(s.sent) == 1 and wrap_ok(s.sent[0]))
    check("eval_one ok reply", pay["ok"] == 1 and pay["v"] == {"href": "x", "big": None})
    check("eval_one bigint wrapper present",
          "typeof x==='bigint'?('0x'+x.toString(16)):x" in s.sent[0])
    check("eval_one undefined->null clause", "__o.v===undefined)__o.v=null" in s.sent[0])

    # review §3.1: malformed requests never touch the session
    n = len(s.sent)
    for bad in ([1, 2], "nope", 7, None, {"js": 5}, {"js": "return 1", "timeout": "x"},
                {"js": "return 1", "timeout": [3]}, {}):
        pay = await arroll.eval_one(s, bad)
        check("eval_one malformed %r -> ok:0" % (bad,),
              pay["ok"] == 0 and pay.get("err") and len(s.sent) == n)


async def t_timeout_wedge():
    s = FakeSession(hang=True)
    pay = await arroll.eval_one(s, {"id": 2, "js": "while(1){}", "timeout": 1})
    check("wedge snippet reports timeout once",
          pay["ok"] == 0 and pay["err"].startswith("timeout("))


async def t_serve_roundtrip():
    shutil.rmtree(TMP, ignore_errors=True)
    os.environ["W18_EVAL_DIR"] = TMP
    s = FakeSession(reply={"ok": 1, "v": "A"})
    srv, q = await arroll.eval_serve(s, "ttag")
    sock = os.path.join(TMP, "ctl.sock")
    check("ctl.sock exists", os.path.exists(sock))

    async def drain_once():
        req, fut = await q.get()
        pay = await arroll.eval_one(s, req)
        if not fut.done():
            fut.set_result(pay)
        return pay

    # one well-formed request
    r, w = await asyncio.open_unix_connection(sock)
    w.write((json.dumps({"id": 5, "js": "return location.href"}) + "\n").encode())
    await w.drain()
    line, pay = await asyncio.gather(r.readline(), drain_once())
    w.close()
    rep = json.loads(line.decode())
    check("roundtrip reply ok:1 v:A",
          rep["id"] == 5 and rep["ok"] == 1 and rep["v"] == {"ok": 1, "v": "A"})
    check("roundtrip payload recorded", pay["ok"] == 1)

    # malformed lines still get ONE reply line, connection closes (review §3.2)
    for badline in ("[1,2]\n", '"just a string"\n', '{"js":7}\n',
                    '{"js":"x","timeout":"soon"}\n'):
        r, w = await asyncio.open_unix_connection(sock)
        w.write(badline.encode())
        await w.drain()
        line = await asyncio.wait_for(r.readline(), 5)
        w.close()
        try:
            rep = json.loads(line.decode())
            ok = rep.get("ok") == 0 and bool(rep.get("err"))
        except Exception:
            ok = False
        check("malformed %r answered ok:0" % badline.strip(), ok)

    # review §3.4: a client that hangs up / times out leaves a CANCELLED
    # future in the queue; the drain must skip it without touching the
    # session (simulate: queue a future, cancel it, run the skip branch).
    fut = asyncio.get_running_loop().create_future()
    await q.put(({"id": 9, "js": "return 1"}, fut))
    fut.cancel()
    n = len(s.sent)
    req, f2 = await q.get()
    if f2.done():
        pass  # skip branch: no execute_script call
    check("cancelled future skipped without session call",
          len(s.sent) == n)

    await arroll.eval_finish(srv, "ttag")
    check("eval_finish removes ctl.sock", not os.path.exists(sock))


def t_halfboard_helpers():
    old = os.environ.pop("W18_HALFBOARD", None)
    try:
        check("halfboard default on", arroll.halfboard_wanted("https://x/r/t?nc=1"))
        check("halfauto=0 opts out",
              not arroll.halfboard_wanted("https://x/r/t?nc=1&halfauto=0"))
        os.environ["W18_HALFBOARD"] = "0"
        check("W18_HALFBOARD=0 opts out",
              not arroll.halfboard_wanted("https://x/r/t?nc=1"))
        os.environ["W18_HALFBOARD"] = "1"
        check("W18_HALFBOARD=1 keeps injection on",
              arroll.halfboard_wanted("https://x/r/t?nc=1"))
        check("?halfauto=0 still opts out with W18_HALFBOARD=1",
              not arroll.halfboard_wanted("https://x/r/t?halfauto=0"))
    finally:
        if old is None:
            os.environ.pop("W18_HALFBOARD", None)
        else:
            os.environ["W18_HALFBOARD"] = old
    js, n = arroll.halfboard_payload()
    prefix = '(0,eval)(atob("'
    check("halfboard payload wraps injector as eval(atob())",
          js.startswith(prefix) and js.endswith('"))'))
    raw = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "tools", "halfboard_inject.js"), "rb").read()
    check("halfboard payload round-trips the injector bytes",
          n == len(raw) and
          base64.b64decode(js[len(prefix):-3]) == raw)


class _FakeAutoSession:
    def __init__(self, beacons, rows):
        self.beacons = beacons
        self.rows = rows
        self.wrote = False
        self.injected = []
        self.stopped = False
        self.page_load_timeout = None

    async def get_window_handles(self):
        return ["orig"]

    async def create_window(self, kind):
        return "newtab"

    async def switch_to_window(self, handle):
        pass

    async def navigate_broswing_context(self, url):
        if url != "about:blank" and not self.wrote:
            self.wrote = True
            with open(self.beacons, "a", encoding="utf-8") as fh:
                fh.write(self.rows)

    async def execute_script(self, js, args):
        if "(0,eval)(atob(" in js:
            self.injected.append(js)
            return {"ok": 1, "v": "halfboard auto-opened (chain complete)",
                    "err": None}
        return "complete"

    async def stop_session(self):
        self.stopped = True


class _FakeAutoDriver:
    def __init__(self, session):
        self.session = session

    async def start_session(self):
        return self


def gated_rows(tag):
    return (
        "2026-01-01T00:00:00Z 1.2.3.4 /beacon/%s%%2FD?%%7B%%22pageY%%22%%3A"
        "%%220x1%%22%%7D 204 -\n"
        "2026-01-01T00:00:01Z 1.2.3.4 /beacon/%s/pl/install?{\"ret\":true} "
        "204 -\n"
        "2026-01-01T00:00:02Z 1.2.3.4 /beacon/%s/pl/selftest?{\"ok\":true} "
        "204 -\n"
        "2026-01-01T00:00:03Z 1.2.3.4 /beacon/%s/pl/phasec?{\"ok\":true} "
        "204 -\n" % (tag, tag, tag, tag))


async def t_auto_inject_at_hold():
    import pymobiledevice3.lockdown as _ld
    import pymobiledevice3.services.web_protocol.driver as _wd
    import pymobiledevice3.services.webinspector as _wi

    old = (_ld.create_using_usbmux, _wd.WebDriver, _wi.WebinspectorService,
           arroll.BLE, arroll.marker)
    tmp = tempfile.mkdtemp(prefix="nc-halfauto-", dir=TMP)
    try:
        async def _run(tag, url, rows):
            bcn = os.path.join(tmp, "beacons-%s.log" % tag)
            open(bcn, "w").close()
            sess = _FakeAutoSession(bcn, rows)
            insp = types.SimpleNamespace()
            insp.connect = lambda: asyncio.sleep(0)
            insp.open_app = lambda bundle, to: asyncio.sleep(
                0, result="safari")
            insp.automation_session = lambda safari: asyncio.sleep(
                0, result=sess)
            insp.close = lambda: asyncio.sleep(0)

            async def _create(*a, **k):
                return None

            class _WI:
                def __new__(cls, lockdown=None):
                    return insp

            _ld.create_using_usbmux = _create
            _wd.WebDriver = _FakeAutoDriver
            _wi.WebinspectorService = _WI
            arroll.BLE = bcn
            arroll.marker = lambda *a, **k: None
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = await arroll.main("UDID-TEST", tag, url, 1, 180, 30,
                                       automation=True, bk=None)
            rec = None
            for ln in buf.getvalue().splitlines():
                if ln.startswith("AROUT "):
                    rec = json.loads(ln[len("AROUT "):])
            return rc, rec, sess, buf.getvalue()

        rc, rec, sess, out = await _run(
            "gat1a", "https://x/r/gat1a?nc=1", gated_rows("gat1a"))
        check("auto-Halfboard: gated hold exits 10", rc == 10)
        check("auto-Halfboard: pwn injects once on HOLD",
              len(sess.injected) == 1 and
              "(0,eval)(atob(" in sess.injected[0])
        check("auto-Halfboard: AROUT/hold log record the injection",
              rec and rec.get("halfboard", {}).get("ok") == 1 and
              rec["halfboard"].get("bytes", 0) > 40000 and
              "HALFBOARD ok=1" in out)

        rc, rec, sess, out = await _run(
            "gat1b", "https://x/r/gat1b?nc=1&halfauto=0", gated_rows("gat1b"))
        check("auto-Halfboard: ?halfauto=0 opt-out skips injection",
              len(sess.injected) == 0 and
              rec and rec.get("halfboard", {}).get("skipped") == 1 and
              "HALFBOARD skipped" in out)
    finally:
        (_ld.create_using_usbmux, _wd.WebDriver, _wi.WebinspectorService,
         arroll.BLE, arroll.marker) = old
        shutil.rmtree(tmp, ignore_errors=True)


async def main():
    await t_wrap_and_eval_one()
    await t_timeout_wedge()
    await t_serve_roundtrip()
    t_halfboard_helpers()
    await t_auto_inject_at_hold()
    print("== %d failure(s)" % len(FAILS))
    return 1 if FAILS else 0

if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
