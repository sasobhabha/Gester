#!/usr/bin/env python3
"""Offline/static tests for the manual-guided conductor (RESEARCH.md §3.2.2).

No device, no VM, no pwn chain, no network beyond isolated localhost servers
under ./tmp.  Covers:
  * server.PROBE_LEVERS == pwn_preflight probe levers (one source)
  * guide.html classifier states via Node (bad draw, good draw, landed,
    landed-fail, died/no rows, nofake, defuse, budget/done)
  * fresh tag generation / no reload reuse helpers
  * isolated server routes /g, /guide.html, /params probe_levers,
    /params/levers, /r/<tag>?m=probe|full, legacy /r/<tag>?extra=1
  * ./pwn serve CLI forwarding (--rolls 0, no device action)
  * guide inline JS syntax via check-page-js.py when present (development-only)

Run: python3 tests/test_manual_guided.py
"""
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pwn_cli as C          # noqa: E402
import pwn_preflight as P    # noqa: E402
import server as S           # noqa: E402

N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


def test_probe_levers():
    ok(S.PROBE_LEVERS == S.LEVERS + "&" + S.PROBE_TAIL,
       "levers: PROBE_LEVERS = canonical LEVERS + probe tail")
    ok(P.DEFAULT_BASE_EXTRA == "",
       "levers: pwn_preflight has no separate base extra")
    ok(P.PROBE_TAIL == S.PROBE_TAIL,
       "levers: pwn_preflight.PROBE_TAIL is server.PROBE_TAIL")
    ok(P.probe_extra() == S.PROBE_TAIL,
       "levers: probe_extra() is just the probe tail")
    ok(P.probe_extra("a=1") == "a=1&" + S.PROBE_TAIL,
       "levers: explicit base extra + tail")
    ok("probe=1&skippool=1" in S.PROBE_LEVERS,
       "levers: PROBE_LEVERS carries probe=1&skippool=1")
    ok(S.LEVERS != S.PROBE_LEVERS,
       "levers: probe and full levers are distinct")
    ok("cv=1" in S.LEVERS, "levers: full LEVERS keeps cv=1")
    for flag in ("iso=1", "dbnore=1", "inb=1", "nc=1", "pdet=1",
                 "blank=0", "vfall=1", "show=1",
                 "stages2=uc1,uc2,pe", "alive=1", "cap=1", "poolq=100"):
        ok(flag in S.LEVERS, "levers: canonical LEVERS carries %s" % flag)


def test_guide_static():
    html = open(os.path.join(ROOT, "guide.html"), encoding="utf-8").read()
    phrases = [
        "ONE TAB ONLY", "Auto-Lock = Never", "location.assign",
        "probe=1&amp;skippool=1", "probe=1&skippool=1",
        "I rebooted -- test again",
        "Hold Side + Volume Up", "Slide \"slide to power off\". Wait 30 s.",
        "Hold Side until the Apple logo", "Unlock. If Wi-Fi dropped",
        "Tap Safari. This guide may be restored",
        "https://&lt;mac-ip&gt;:8443/g",
        "The page died (no result, no new beacons).",
        "Force-quit Safari -- do NOT reboot:",
        "Swipe up from the bottom and hold.",
        "Flick the Safari card up.",
        "This does not change the draw: a fresh Safari keeps the same boot.",
        "GOOD DRAW", "Keep this boot", "Do not reboot for any reason.",
        "Run the full chain",
        "The chain runs now. 5-10 minutes. The page goes blank in the middle by design.",
        "LANDED.", "Go back to that tab and read the panel; do not reload it.",
        "It landed but the install failed.", "force-quit and retry; no reboot",
        "No beacons: wrong URL/host, Wi-Fi, or the page never loaded. Check the URL first.",
        "tools/trust-ca.sh", "c43aim", "nc/*", "nc/done",
        "WebDriver", "HID", "no automation session",
        "ALL-CLEAR", "second confirmation", "localStorage",
    ]
    for p in phrases:
        ok(p in html, "guide static: %r present" % p)
    ok("location.reload" not in html, "guide static: never calls location.reload")
    ok("localStorage['c43aim']" in html,
       "guide static: reads localStorage c43aim")
    ok("GUIDE.classify" not in html or "classifyRows" in html,
       "guide static: classifier present")
    checker = os.path.join(ROOT, "check-page-js.py")
    if os.path.exists(checker):
        p = subprocess.run([sys.executable, checker,
                            os.path.join(ROOT, "guide.html")],
                           capture_output=True, text=True)
        ok(p.returncode == 0 and "ok " in p.stdout,
           "guide syntax: check-page-js.py guide.html (%s)" % p.stdout.strip())
    else:
        print("SKIP  guide syntax check (check-page-js.py not shipped)")


NODE_HARNESS = r'''
const fs = require('fs');
const vm = require('vm');
const html = fs.readFileSync(process.argv[2], 'utf8');
const blocks = [];
const re = /<script([^>]*)>([\s\S]*?)<\/script>/g;
let m;
while ((m = re.exec(html))) {
  if (!/src=/.test(m[1]) && m[2].trim()) blocks.push(m[2]);
}
if (!blocks.length) { console.error('no inline script'); process.exit(2); }
const ctx = {console: console};
ctx.window = ctx;
ctx.globalThis = ctx;
vm.createContext(ctx);
for (const b of blocks) vm.runInContext(b, ctx);
const G = ctx.GUIDE;
if (!G || typeof G.classify !== 'function') { console.error('no GUIDE.classify'); process.exit(2); }
function check(cond, what) {
  if (!cond) { console.error('FAIL ' + what); process.exit(1); }
  console.log('PASS ' + what);
}
function row(event, obj, opts) {
  opts = opts || {};
  return {
    event: event,
    time: opts.time || '2026-12-21T00:00:00Z',
    json: opts.noJson ? null : (obj || {}),
    flat: opts.flat || Object.keys(obj || {}).map(k => k + '=' + obj[k]).join(' '),
    body: opts.body || JSON.stringify(obj || {}),
  };
}
// newest-first rows, like /live/log?n=200
check(G.classify([], {mode: 'probe', tag: 'ma'}).state === 'NO-ROWS',
  'classify: no rows -> NO-ROWS');
let r = G.classify([row('probeD', {D: '0x0'})], {mode: 'probe', tag: 'ma'});
check(r.state === 'BAD-DRAW' && r.bad && r.d === '0x0' && !r.good,
  'classify: probeD 0x0 -> BAD-DRAW');
r = G.classify([row('probeD', {D: '0x111db44f0'})], {mode: 'probe', tag: 'ma'});
check(r.state === 'GOOD-DRAW' && r.good && r.d === '0x111db44f0' && !r.bad,
  'classify: probeD nonzero -> GOOD-DRAW');
r = G.classify([row('probeD', null, {noJson: true, flat: 'D=0x0', body: 'D=0x0'})],
  {mode: 'probe', tag: 'ma'});
check(r.state === 'BAD-DRAW', 'classify: flat-only probeD fallback works');
r = G.classify([
  row('pl/phasec', {ok: true}),
  row('pl/selftest', {ok: true}),
  row('pl/install', {ret: true}),
  row('D', {D: '0x111db44f0', pageY: '0x111db44f0'}),
  row('budget', {pops: 1}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'LANDED' && r.landed && r.good && r.failed.length === 0,
  'classify: D + install/selftest/phasec true -> LANDED');
r = G.classify([
  row('pl/phasec', {ok: true}),
  row('pl/selftest', {ok: true}),
  row('pl/install', {ret: false}),
  row('D', {D: '0x111'}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'LANDED-FAILED' && r.landed && !r.good &&
  r.failed.join(',').indexOf('pl/install') >= 0,
  'classify: install ret:false -> LANDED-FAILED');
r = G.classify([
  row('D', {D: '0x111'}),
  row('pl/install', {ret: true}),
  row('pl/selftest', {ok: true}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'LANDED-FAILED' &&
  r.failed.join(',').indexOf('pl/phasec') >= 0,
  'classify: missing phasec -> LANDED-FAILED');
r = G.classify([
  row('D', {D: '0x111'}),
  row('pl/install', {ret: true}),
  row('pl/selftest', {ok: false}),
  row('pl/phasec', {ok: true}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'LANDED-FAILED' &&
  r.failed.join(',').indexOf('pl/selftest') >= 0,
  'classify: selftest ok:false -> LANDED-FAILED');
r = G.classify([row('setup', {ok: true})], {mode: 'probe', tag: 'ma'});
check(r.state === 'DIED', 'classify: probe rows without probeD -> DIED');
r = G.classify([row('setup', {ok: true})], {mode: 'full', tag: 'ma'});
check(r.state === 'DIED', 'classify: full rows without D -> DIED');
r = G.classify([row('done', {err: 'fonts'})], {mode: 'full', tag: 'ma'});
check(r.state === 'DIED' && r.done && r.doneErr === 'fonts',
  'classify: done err:fonts -> DIED with doneErr');
r = G.classify([
  row('done', {err: 'no-fake'}),
  row('nofake', {at: 1}),
], {mode: 'probe', tag: 'ma'});
check(r.state === 'NOFAKE' && r.nofake, 'classify: nofake -> NOFAKE');
r = G.classify([
  row('defuse', {ds: '0x10f234680', rt: 'c', cleared: 12, rbf: 0,
                 r28after: '0x0', mapafter: '0x0', census: null}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'DEFUSE' && r.defuse && r.defuse.allClear,
  'classify: defuse all-clear -> DEFUSE/allClear');
r = G.classify([
  row('defuse', {ds: '0x10', rt: 'f', cleared: 2, rbf: 1,
                 r28after: '0x1', mapafter: '0x0'}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'DEFUSE' && r.defuse && !r.defuse.allClear,
  'classify: bad defuse -> DEFUSE/not allClear');
r = G.classify([
  row('defuse', {ph: 'restored', d: {ds: '0x10', rt: 'c', cleared: 4, rbf: 0,
                                      r28after: '0x0', mapafter: '0x0'}}),
  row('D', {D: '0x111'}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'LANDED-FAILED' && r.defuse && r.defuse.allClear,
  'classify: nested defuse + D keeps defuse info');
r = G.classify([
  row('budget', {pops: 1}),
  row('done', {ok: true}),
], {mode: 'full', tag: 'ma'});
check(r.state === 'DIED' && r.budget && r.done,
  'classify: budget/done without D -> DIED');
r = G.classify([row('nc/sum', {euid: 501})], {mode: 'probe', tag: 'ma'});
check(r.hasNc, 'classify: nc/* rows flagged honestly');

// fresh tag generation: same-ms counter differs, never equals last tag
let t1 = G.nextTagValue('', 0, 1700000000000);
let t2 = G.nextTagValue(t1.tag, t1.ctr, 1700000000000);
check(/^m[0-9a-z]+\.[0-9a-z]+$/.test(t1.tag), 'tag: shape m<epoch36>.<counter>');
check(t1.tag !== t2.tag && t2.ctr === t1.ctr + 1,
  'tag: same millisecond still gives a fresh tag');
let t3 = G.nextTagValue('mfixed.1', 0, 1700000000000);
check(t3.tag !== 'mfixed.1', 'tag: never reuses the last tag');
check(G.newTag(1700000000000, 1) === t1.tag, 'tag: pure newTag matches');

// URL builder: params source (probe_levers / levers) and /r fallback
const PP = {page: 'w18-gcquiet4-gck-quiet2-pq.html', os: '27.0',
  levers: 'pre=1&cv=1', probe_levers: 'iso=1&probe=1&skippool=1'};
let u = G.buildChainUrl(PP, 'mabc.1', 'probe');
check(u.indexOf('u=mabc.1&os=27.0&iso=1&probe=1&skippool=1') >= 0,
  'url: probe uses probe_levers from /params');
u = G.buildChainUrl(PP, 'mabc.2', 'full');
check(u.indexOf('u=mabc.2&os=27.0&pre=1&cv=1') >= 0,
  'url: full uses levers from /params');
u = G.buildChainUrl({page: PP.page, os: '', levers: 'x=1'}, 'mabc.3', 'probe');
check(u === '/r/mabc.3?m=probe', 'url: incomplete params falls back to /r?m=probe');
u = G.buildChainUrl({page: PP.page, os: '27.0', levers: 'x=1'}, 'mabc.4', 'full');
check(u.indexOf('/r/') !== 0 && u.indexOf('u=mabc.4') >= 0,
  'url: full with levers works without probe_levers');
'''

NODE_HARNESS_2 = r'''
// Probe without probe_levers falls back to /r?m=probe (old server compatibility)
const u2 = G.buildChainUrl({page: 'p.html', os: '27.0', levers: 'x=1'}, 'mt.1', 'probe');
check(u2 === '/r/mt.1?m=probe', 'url: probe without probe_levers falls back to /r');
'''


def test_guide_classifier_node(tmp):
    harness = os.path.join(tmp, "guide-harness.js")
    with open(harness, "w", encoding="utf-8") as fh:
        fh.write(NODE_HARNESS + "\n" + NODE_HARNESS_2)
    p = subprocess.run(["node", harness, os.path.join(ROOT, "guide.html")],
                       capture_output=True, text=True)
    ok(p.returncode == 0, "guide classifier: node harness exits 0\n%s%s"
       % (p.stdout[-800:], p.stderr[-800:]))
    for line in p.stdout.splitlines():
        if line.startswith("PASS "):
            N[0] += 1
    ok(p.stdout.count("PASS ") >= 20,
       "guide classifier: all synthetic states exercised (%d checks)"
       % p.stdout.count("PASS "))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def fetch(port, path):
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ctx)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, hdrs, body


def wait_tls(port, proc, timeout=20.0):
    ctx = ssl._create_unverified_context()
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            c = http.client.HTTPSConnection("127.0.0.1", port, timeout=2,
                                            context=ctx)
            c.request("GET", "/params/levers")
            c.getresponse().read()
            c.close()
            return True
        except Exception:
            time.sleep(0.15)
    return False


def test_server_routes(tmp):
    data = os.path.join(tmp, "server-data")
    os.makedirs(data, exist_ok=True)
    pmd = os.path.join(tmp, "fake-pmd")
    with open(pmd, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n"
                 "if [ \"$1\" = usbmux ] && [ \"$2\" = list ]; then\n"
                 "  printf '%s\\n' '[{\"UniqueDeviceID\":\"UDID-TEST\","
                 "\"ProductType\":\"iPhone18,4\",\"ProductVersion\":\"27.0\","
                 "\"BuildVersion\":\"24A437\"}]'\n"
                 "  exit 0\n"
                 "fi\n"
                 "exit 1\n")
    os.chmod(pmd, 0o755)
    port = free_port()
    env = dict(os.environ)
    env.update({
        "W18_ROOT": ROOT, "W18_DATA": data, "W18_PORT": str(port),
        "W18_PMD": pmd, "W18_UDID": "UDID-TEST",
        "W18_CA_PEM": os.path.join(tmp, "no-ca.pem"),
        "W18_CA_KEY": os.path.join(tmp, "no-ca.key"),
        # This route test exercises the existing CA/raw-IP serving path.
        "W18_BORINGFAIL": "0",
    })
    env.pop("W18_CERT", None)
    env.pop("W18_KEY", None)
    logf = open(os.path.join(tmp, "server.log"), "w")
    proc = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "server.py")],
                            cwd=ROOT, env=env, stdout=logf, stderr=logf)
    try:
        if not wait_tls(port, proc):
            logf.flush()
            raise RuntimeError("server did not start: " +
                               open(os.path.join(tmp, "server.log")).read()[-1200:])
        st, h, body = fetch(port, "/g")
        ok(st == 302 and h.get("location") == "/guide.html",
           "route /g -> 302 /guide.html")
        st, h, body = fetch(port, "/guide.html")
        ok(st == 200 and "text/html" in h.get("content-type", "") and
           b"w18 manual guide" in body and b"I rebooted -- test again" in body,
           "route /guide.html -> 200 guide HTML")
        st, h, body = fetch(port, "/params?json=1")
        j = json.loads(body.decode())
        ok(st == 200 and j.get("probe_levers") == S.PROBE_LEVERS and
           j.get("levers") == S.LEVERS and j.get("page") == S.PAGE and
           j.get("os") == "27.0",
           "route /params?json=1 has probe_levers/levers/page/os=27.0")
        st, h, body = fetch(port, "/params/levers")
        ok(st == 200 and body.decode() == S.LEVERS + "\n",
           "route /params/levers == server.LEVERS + newline")
        st, h, body = fetch(port, "/status?json=1")
        j = json.loads(body.decode())
        ok(j.get("params", {}).get("probe_levers") == S.PROBE_LEVERS,
           "route /status params carries probe_levers")
        st, h, body = fetch(port, "/r/ra?m=probe")
        loc = h.get("location", "")
        ok(st == 302 and re.search(r"/%s\?u=ra&os=27\.0&%s$"
                                   % (re.escape(S.PAGE), re.escape(S.PROBE_LEVERS)),
                                   loc),
           "route /r/ra?m=probe -> 302 canonical PROBE_LEVERS URL")
        st, h, body = fetch(port, "/r/ra?m=full")
        loc = h.get("location", "")
        ok(st == 302 and re.search(r"/%s\?u=ra&os=27\.0&%s$"
                                   % (re.escape(S.PAGE), re.escape(S.LEVERS)),
                                   loc),
           "route /r/ra?m=full -> 302 canonical LEVERS URL")
        st, h, body = fetch(port, "/r/ra?m=probe&foo=bar")
        loc = h.get("location", "")
        ok(st == 302 and loc.endswith("&%s&foo=bar" % S.PROBE_LEVERS),
           "route /r/ra?m=probe&foo=bar appends extra query after levers")
        st, h, body = fetch(port, "/r/ra?m=bogus")
        ok(st == 404, "route /r/ra?m=bogus -> 404")
        st, h, body = fetch(port, "/r/ra?extra=1")
        loc = h.get("location", "")
        ok(st == 302 and loc.endswith("&%s&extra=1" % S.LEVERS),
           "route /r/ra?extra=1 keeps legacy compatibility")
        st, h, body = fetch(port, "/r/")
        ok(st == 404, "route /r/ -> 404")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        logf.close()


def test_serve_cli():
    class FakeFG(object):
        def __init__(self):
            self.argv = None

        def main(self, argv):
            self.argv = list(argv)
            return 0

    fg = FakeFG()
    rc = C.main(["serve", "--guide", "--port", "9443", "--data", "/tmp/x",
                 "--serve-for", "2"], fg=fg)
    ok(rc == 0 and fg.argv[0:2] == ["--rolls", "0"] and
       "--port" in fg.argv and fg.argv[fg.argv.index("--port") + 1] == "9443" and
       "--serve-for" in fg.argv,
       "serve CLI: forwards --rolls 0, port/data/serve-for to foreground")
    ok("serve" in C.SUBCOMMANDS and callable(C.HANDLERS.get("serve")),
       "serve CLI: registered subcommand/handler")
    import pwn_foreground as FG
    cfg = types.SimpleNamespace(ip="192.0.2.4", port=8443, http=False)
    ok(FG.guide_url(cfg) == "https://192.0.2.4:8443/g",
       "serve URL: https://<ip>:<port>/g")
    cfg.public_host = "web--169-254-178-70.wnemaa4u.07151129.xyz"
    ok(FG.guide_url(cfg) ==
       "https://web--169-254-178-70.wnemaa4u.07151129.xyz:8443/g",
       "serve URL: boringfail public_host wins over raw IP")
    cfg.public_host = None
    cfg.http = True
    ok(FG.guide_url(cfg) == "http://192.0.2.4:8443/g",
       "serve URL: http scheme reflected for diagnostic mode")
    cfg.http = False

    class FakeSink(object):
        def __init__(self):
            self.lines = []

        def emit(self, kind, text, level=0):
            self.lines.append((kind, text))

    orig_which = FG.shutil.which
    FG.shutil.which = lambda name: None
    try:
        sink = FakeSink()
        FG.emit_manual_guide(cfg, sink)
    finally:
        FG.shutil.which = orig_which
    ok(any("MANUAL guide: https://192.0.2.4:8443/g" in t
           for _k, t in sink.lines),
       "serve banner: emits MANUAL guide: https://<ip>:<port>/g")


def test_server_disconnect():
    class FakeWFile(object):
        def write(self, _body):
            raise BrokenPipeError(32, "broken pipe")

    class H(S.Handler):
        def __init__(self):
            self.wfile = FakeWFile()
            self.command = "GET"
            self.close_connection = True
            self.client_address = ("127.0.0.1", 12345)
            self.path = "/x"
            self.last_disconnect = None
            self.codes = []
            self.records = 0

        def send_response(self, code, message=None):
            self.codes.append(code)

        def send_header(self, _k, _v):
            pass

        def end_headers(self):
            pass

        def _record(self, *_a, **_k):
            self.records += 1

    h = H()
    h._send(200, b"hello")
    ok(h.codes == [200] and h.records == 0 and h.close_connection is True and
       "BrokenPipeError" in (h.last_disconnect or ""),
       "server: broken pipe in _send is a non-fatal disconnect, not a 500")
    h2 = H()

    def boom():
        raise BrokenPipeError(32, "gone")
    h2._route = boom
    h2.do_GET()
    ok(h2.codes == [] and "BrokenPipeError" in (h2.last_disconnect or ""),
       "server: client disconnect in do_GET does not emit a 500")


def main():
    base = os.path.join(ROOT, "tmp", "manual-guided-%d" % os.getpid())
    os.makedirs(base, exist_ok=True)
    try:
        test_probe_levers()
        test_guide_static()
        test_guide_classifier_node(base)
        test_server_routes(base)
        test_server_disconnect()
        test_serve_cli()
    finally:
        if "--keep" not in sys.argv:
            shutil.rmtree(base, ignore_errors=True)
    print("ALL PASS (%d checks)" % N[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
