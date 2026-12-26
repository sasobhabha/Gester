#!/usr/bin/env python3
"""pwn.py -- drive the native-call module on Lemon (hub :8091 + wsrepl).

This is the *wiring* half of the native-call module: it imports
`native-call/{offsets,prims,emit,marker}.py`, resolves the Lemon table once,
builds every row from `prims.NativeCall` plans, and drives the proven
w18-gcquiet6 + wshub(:8091) + wsrepl contract.

Batches
  RT  st_hosts mk_temp wr_5a op_ro rd_5a   file-io round-trip
  MK  mk_marker st_marker                  known-name marker + birthtime stat
  V3  st_before op stat_again              read-first-then-write marker
                                           (three rows, one document)
  SA* site-A rows (native-call/sitea.py)   a separate task's document

Own files only: ncmod.{log,jsonl,out,state.json,done}; own queue tag is the
hub's `--for-tag lc2` (a stale tab cannot consume the queue).
"""
import datetime, json, os, re, subprocess, sys, time, urllib.parse

H = os.environ.get("NC_HOME", os.path.expanduser("~"))
MODDIR = os.environ.get("NC_MODDIR", "nc-mod")
sys.path.insert(0, os.path.join(H, MODDIR, "native-call"))

import offsets, prims, emit, marker    # noqa: E402
try:                                   # site A's rows live in a sibling file
    import sitea                       # that is committed with that task
except ImportError:                    # (the SA* batches then refuse cleanly)
    sitea = None

# Device / pwn selection.  Defaults are the proven Lemon pwn; a second VM
# (Guava) or a second pwn runs the same code with NC_DEVICE/NC_HUB/NC_BASE/
# NC_TAG/paths overridden, so its lock, logs, queue tag and HTTP origin are its
# own and the other writer's files are never touched.
DEV    = os.environ.get("NC_DEVICE", "Lemon")           # vphone machine name
CLI    = os.environ.get("VPHONE_CLI") or "/Applications/vphone-launchpad.app/Contents/MacOS/vphone-launchpad-cli"
BEACON = os.environ.get("NC_BEACON", H + "/p4-beacon.log")
WSLOG  = os.environ.get("NC_WSLOG",  H + "/w18-ws.log")
HUMAN  = os.environ.get("NC_LOG",    H + "/ncmod.log")
LEDGER = os.environ.get("NC_LEDGER", H + "/ncmod.jsonl")
DONE   = os.environ.get("NC_DONE",   H + "/ncmod.done")
STATE  = os.environ.get("NC_STATE",  H + "/ncmod.state.json")
STAGE  = os.environ.get("NC_STAGE",  H + "/ncmod.%s.stages.json")
ROWDIR = os.environ.get("NC_ROWDIR", H + "/nc-mod/rows")
HUB    = os.environ.get("NC_HUB", "ws://127.0.0.1:8091/")
# NC_PARAMS overrides the page query string (landing experiments only: the row
# set and the delivery contract are the same either way).  The default is the
# campaign's `?ws=1&cv=1&pre=1&os=27.0.1`; NC_BASE still overrides the whole URL.
PARAMS = os.environ.get("NC_PARAMS", "ws=1&cv=1&pre=1&os=27.0.1")
BASE   = os.environ.get("NC_BASE",
    "http://127.0.0.1:8090/shunt/w18-gcquiet6.html?" + PARAMS)
TAG    = os.environ.get("NC_TAG", "lc2")
CMDRUNG = os.environ.get("NC_CMDRUNG", H + "/nc-rung")

MAX_ROLLS  = int(os.environ.get("NC_MAX_CYCLES", "8"))
ROLLS_EACH = int(os.environ.get("NC_ROLLS_EACH", "2"))
D_POLL_S   = int(os.environ.get("NC_DPOLL", "600"))
# NC_STALL: stop waiting on a page that has clearly lost the draw (a WebContent
# PAC kill, or silence after /then) instead of sitting out NC_DPOLL.  0 keeps
# the old "wait the whole window" behaviour.
STALL_S    = int(os.environ.get("NC_STALL", "0"))
RES_POLL_S = int(os.environ.get("NC_RPOLL", "180"))
NONCE      = os.environ.get("NC_NONCE") or ("%06x" % (int(time.time()) & 0xFFFFFF))

ZERO = ("0x0", "0x0000000000000000", "0", None)
BATCHES = ("RT", "MK", "V3", "G", "VG", "RC4", "CA", "CB", "CC", "CE", "CF", "DD",
           "FD1", "FD3", "FD4", "FD5", "FD6", "FD7", "FD8", "FD10", "FD11",
           "FD12", "FD13",
           "TG1", "TG2", "TG3", "TG4", "TG5", "TG6", "TG7", "TG8", "TG9",
           "TG10", "TG11", "SA1", "SA4", "SA5", "SA6", "SA7", "SA8", "SA9",
           "SA10", "SA11")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log(msg):
    line = "[%s] %s" % (now(), msg)
    print(line, flush=True)
    try:
        with open(HUMAN, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass


def led(rec):
    rec = dict(rec); rec["ts"] = now()
    try:
        with open(LEDGER, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:
        pass
    log(json.dumps(rec)[:600])


def state(**kw):
    d = {"ts": now(), "pid": os.getpid()}; d.update(kw)
    try:
        with open(STATE, "w") as f:
            json.dump(d, f, indent=1)
    except Exception:
        pass


def run_cli(args, timeout=240):
    try:
        r = subprocess.run([CLI] + args, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode
    except Exception as e:
        return "", "exc:%r" % e, -1


def rpc(method, params="{}", timeout=120):
    out, err, rc = run_cli(["guest", "rpc", DEV, method, params], timeout=timeout)
    try:
        return json.loads(out)
    except Exception:
        return None


def procs():
    r = rpc("processes.list", "{}", 90)
    try:
        return (r or {}).get("result", {}).get("processes") or []
    except Exception:
        return []


def wc_pids(ps):
    return {p.get("pid"): str(p.get("executable")) for p in ps
            if "WebContent" in str(p.get("executable") or "")}


def safari_pids(ps):
    return {p.get("pid") for p in ps
            if "mobilesafari" in str(p.get("executable") or "").lower()}


def ensure_unlocked():
    """Unlock the guest before opening the page.

    A vPhone left at the lock screen still runs `apps.launch`, but the app stays
    behind the lock UI: the page's `document.visibilityState` is "hidden" and
    WebKit throttles/suspends its DOM timers.  Measured on Guava: a hidden page
    completes the pool (its awaits are driven by stream I/O) and then never runs
    the `setTimeout(scan,700)` after `/aftrigger`, so no row ever executes.
    `guest unlock` is idempotent and needs no passcode on this VM.
    """
    out, err, rc = run_cli(["guest", "unlock", DEV], 120)
    try:
        res = json.loads(out).get("result") or {}
    except Exception:
        res = {}
    log("UNLOCK %s rc=%s locked=%s (was %s)"
        % (DEV, rc, res.get("locked"), res.get("was_locked")))
    return res


def fresh_safari():
    before = procs()
    wc0, sf0 = wc_pids(before), safari_pids(before)
    rpc("apps.terminate", json.dumps({"bundle_id": "com.apple.mobilesafari"}), 90)
    t0 = time.time()
    wc1, sf1 = wc0, sf0
    while time.time() - t0 < 40:
        ps = procs()
        wc1, sf1 = wc_pids(ps), safari_pids(ps)
        if not wc1 and not sf1:
            break
        time.sleep(2)
    if wc1:
        for bid in ("com.apple.WebKit.WebContent", "com.apple.WebKit.WebContent.EnhancedSecurity"):
            rpc("apps.terminate", json.dumps({"bundle_id": bid}), 60)
        time.sleep(2)
        wc1, sf1 = wc_pids(procs()), safari_pids(procs())
    launched = rpc("apps.launch", json.dumps({"bundle_id": "com.apple.mobilesafari"}), 90)
    try:
        pid = (launched or {}).get("result", {}).get("pid")
    except Exception:
        pid = None
    t0 = time.time()
    while time.time() - t0 < 40:
        ps = procs()
        if safari_pids(ps) or wc_pids(ps):
            break
        time.sleep(2)
    after = procs()
    wc2, sf2 = wc_pids(after), safari_pids(after)
    fresh = bool(wc2) and not (set(wc2) & set(wc0)) and not (set(wc2) & set(wc1))
    rec = {"ev": "fresh", "wc_pre": sorted(wc0), "wc_mid": sorted(wc1),
           "wc_post": sorted(wc2), "saf_post": sorted(sf2),
           "launch_pid": pid, "fresh": fresh}
    log("FRESH %s" % json.dumps(rec)[:400])
    led(rec)
    return rec


def ws_op(messages, timeout=8):
    from websockets.sync.client import connect
    notes = []
    try:
        ws = connect(HUB, open_timeout=10)
    except Exception as e:
        log("WS connect failed: %r" % e)
        return False, notes
    try:
        for msg in messages:
            ws.send(json.dumps(msg))
            try:
                notes.append(ws.recv(timeout=timeout))
            except Exception:
                notes.append("<no-note>")
    except Exception as e:
        log("WS op error: %r" % e)
        try: ws.close()
        except Exception: pass
        return False, notes
    try: ws.close()
    except Exception: pass
    return True, notes


def seal(cmds, label):
    ok, notes = ws_op([{"type": "operator"}, {"type": "queue_clear"},
                       {"type": "queue_add", "cmds": cmds}, {"type": "seal"}], 8)
    log("SEAL %s n=%d ok=%s last=%r" % (label, len(cmds), ok, notes[-1:] ))
    led({"ev": "sealed", "label": label, "n": len(cmds), "ok": ok})
    return ok


def file_size(p):
    try: return os.path.getsize(p)
    except Exception: return 0


def read_new(path, offset):
    size = file_size(path)
    if size <= offset:
        return "", offset
    try:
        with open(path, "rb") as f:
            f.seek(offset); data = f.read(size - offset)
        return data.decode("utf-8", "replace"), size
    except Exception:
        return "", offset


def parse_line(line):
    m = re.match(r"^/beacon/([^?\s]+)\?(.*)$", line.strip())
    if not m:
        return None, None
    key = urllib.parse.unquote(m.group(1))
    raw = urllib.parse.unquote(m.group(2))
    try:
        payload = json.loads(raw)
    except Exception:
        payload = raw
    return key, payload


def snapshot(tag, offset):
    data, _ = read_new(BEACON, offset)
    stages, seq = {}, []
    for ln in data.splitlines():
        if tag not in ln:
            continue
        k, p = parse_line(ln)
        if k is None:
            continue
        if k == tag or k.startswith(tag + "/"):
            suffix = k[len(tag):]
            stages.setdefault(suffix, p)
            seq.append((suffix, p))
    return stages, seq


def beacon_age():
    """Seconds since the page last hit /beacon (the harness' own liveness)."""
    try:
        return max(0.0, time.time() - os.path.getmtime(BEACON))
    except Exception:
        return 0.0


def poll_d(tag, offset, timeout_s, crash_base=None, stall_s=0):
    """Wait for /D; if the draw has provably died, say why and stop waiting.

    A dead scroll is not worth the rest of the window: the campaign's losing
    shape is a WebContent PAC kill (`createOrFindSharedShadowTreeResolver`) or
    a page that stops beaconing after `/then`.  Both are detectable here, so a
    cold roll returns `why` in ('pac:<ips>', 'stall', 'nofake', 'timeout') and
    the caller re-rolls instead of sitting out NC_DPOLL.  `stall_s=0` keeps the
    old wait-the-whole-window behaviour.
    """
    t0 = time.time()
    base = set(crash_base or ())
    seen_crash = set()
    next_crash_poll = 0.0
    wc0 = None                      # the renderer that serves THIS page
    next_wc_poll = 0.0
    while time.time() - t0 < timeout_s:
        time.sleep(8)
        stages, seq = snapshot(tag, offset)
        p = stages.get("/D")
        if isinstance(p, dict) and p.get("D") is not None:
            return p.get("D"), p.get("pageY"), stages, seq, "d"
        if not stall_s:
            continue
        # the renderer that served the page: learned 16 s in (after the load),
        # then watched -- a pid change mid-roll means the page died silently
        # (jetsam/no .ips), which the beacon alone cannot tell from a slow pool.
        if time.time() - t0 >= 16 and time.time() >= next_wc_poll:
            next_wc_poll = time.time() + 24
            now_wc = {p.get("pid") for p in procs()
                      if "WebContent" in str(p.get("executable") or "")}
            if wc0 is None:
                wc0 = now_wc
                log("WC-BASE %s" % sorted(now_wc))
            elif now_wc and not (now_wc & wc0):
                return None, None, stages, seq, "wc_gone"
        # a pool that stops beaconing is a wedged renderer, not a slow one: the
        # pool beacons every ~36 s, so minutes of silence cannot be progress.
        if ("/pool" in stages and "/pooldone" not in stages
                and time.time() - t0 > 90
                and beacon_age() > max(240, 3 * stall_s)):
            return None, None, stages, seq, "pool_stall"
        if not ("/then" in stages or "/aftrigger" in stages):
            continue
        if "/nofake" in stages or "/done" in stages:
            return None, None, stages, seq, "nofake"
        age = beacon_age()
        if age < stall_s:
            continue
        if crash_base is not None and time.time() >= next_crash_poll:
            next_crash_poll = time.time() + 30
            new = {c.get("name") for c in crashes()} - base
            seen_crash |= {n for n in new if "WebContent" in str(n)}
            if seen_crash:
                return None, None, stages, seq, "pac:" + sorted(seen_crash)[-1]
        return None, None, stages, seq, "stall"
    stages, seq = snapshot(tag, offset)
    return None, None, stages, seq, "timeout"


def crashes():
    r = rpc("logs.crashes", "{}", 60)
    try:
        return ((r or {}).get("result", {}) or {}).get("crashes") or []
    except Exception:
        return []


def results_from_log(tag, ws_offset):
    data, _ = read_new(WSLOG, ws_offset)
    out = []
    for ln in data.splitlines():
        if "| results " in ln and ('"tag":"%s"' % tag) in ln:
            out.append(ln)
    return out


def parse_results_line(line):
    parts = line.split(" | ", 3)
    if len(parts) < 4:
        return None, None
    try:
        outer = json.loads(parts[3])
    except Exception:
        return None, None
    inner = None
    if isinstance(outer, dict) and outer.get("json"):
        try:
            inner = json.loads(outer["json"])
        except Exception:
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
        except Exception:
            vv = v
        rows.append({"i": r.get("i"), "ok": r.get("ok"), "ems": r.get("ems"),
                     "v": vv, "e": r.get("e")})
    return rows


def split_v(v):
    return v.get("v") if isinstance(v, dict) and "v" in v else v


def row_text(v):
    """verdict string -> [fields]; unwraps a truncated {"v":"..."} wrapper."""
    if not isinstance(v, str):
        return None
    s = v
    if s.startswith('{"v":"'):
        s = s[6:]
        if s.endswith('"}'):
            s = s[:-2]
    return s.split(":")


def host_files(path):
    if path == "/tmp":
        path = "/private/var/tmp"      # files.list on the symlink answers ENOTDIR
    r = rpc("files.list", json.dumps({"path": path}), 90)
    res = (r or {}).get("result") or {}
    if isinstance(res, dict):
        for k in ("entries", "listing", "items"):
            if isinstance(res.get(k), list):
                return res[k]
    if isinstance(res, list):
        return res
    return []


def guest_pull(remote, local):
    out, err, rc = run_cli(["guest", "pull", DEV, remote, local], 180)
    try:
        return json.loads(out)
    except Exception:
        return {"raw": out[-200:], "err": err[-200:], "rc": rc}


def histogram(path):
    try:
        data = open(path, "rb").read()
    except Exception:
        return None
    h = {}
    for b in data:
        h[b] = h.get(b, 0) + 1
    return len(data), sorted(h.items())[:6]


def build_cmds(batch, table):
    mod = marker if batch in ("RT", "MK", "V3", "G", "VG") else sitea
    rows, batches = mod.build(table, NONCE, run=TAG)
    tags = dict(batches)[batch]
    cmds = []
    for f in ("cmd0", "cmd1", "cmd2"):
        with open(os.path.join(CMDRUNG, f + ".txt")) as fh:
            cmds.append(fh.read().strip())
    cmds.append(emit.HARNESS)
    for t in tags:
        cmds.append(rows[t])
    return cmds, rows, tags


def analyze(batch, tags, inner, bverdicts=None):
    rows = rows_from_inner(inner)
    out = {}
    cmd = {}
    for rw in rows:
        i = rw.get("i")
        if not isinstance(i, int):
            continue
        if i < 3:
            cmd[["C0", "C1", "C2"][i]] = split_v(rw.get("v"))
        else:
            j = i - 4
            if 0 <= j < len(tags):
                cmd[tags[j]] = split_v(rw.get("v"))
    if bverdicts:
        for t in tags:
            v = bverdicts.get(t)
            if isinstance(v, str) and ":" in v:
                cmd[t] = v          # the beacon carries the untruncated verdict
    out["cmd"] = cmd
    out["rows"] = rows
    out["source"] = "beacon" if bverdicts and any(t in bverdicts for t in tags) else "ws"

    if batch == "RT":
        path = None
        mt = row_text(cmd.get("mk_temp"))
        if mt and len(mt) > 2:
            path = mt[2]
        out["mkstemp_path"] = path
        if path:
            listing = host_files(os.path.dirname(path))
            ent = [e for e in listing if e.get("name") == os.path.basename(path)]
            out["host_list"] = ent[:1]
            local = "/tmp/ncmod-pull.bin"
            pr = guest_pull(path, local)
            out["pull"] = pr
            out["pull_stat"] = histogram(local)
        rd = row_text(cmd.get("rd_5a"))
        out["read_byte"] = rd[2] if rd and len(rd) > 2 else None
        out["read_changed"] = rd[3] if rd and len(rd) > 3 else None

    if batch == "MK":
        name = None
        mk = row_text(cmd.get("mk_marker"))
        if mk and len(mk) > 2:
            name = mk[2]
        out["marker"] = name
        if name:
            listing = host_files(os.path.dirname(name))
            ent = [e for e in listing if e.get("name") == os.path.basename(name)]
            out["host_list"] = ent[:1]
        st = row_text(cmd.get("st_marker"))
        if st:
            keys = ["tag", "gate", "mode", "nlink", "ino", "size",
                    "birth", "bns", "mtime", "ctime", "xe"]
            d = dict(zip(keys, st))
            out["stat"] = d
            for k in ("birth", "mtime", "ctime"):
                v = d.get(k)
                try:
                    sec = int(v, 16)
                    d[k + "_epoch"] = sec
                    d[k + "_iso"] = datetime.datetime.fromtimestamp(
                        sec, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    pass
            d["birth_age_s"] = (int(time.time()) - d["birth_epoch"]
                                if "birth_epoch" in d else None)

    if batch in ("V3", "VG"):
        out["v3"] = {t: marker.parse_verdict(cmd.get(t)) for t in tags}
        out["summary"] = marker.summary(cmd)
        listing = host_files(os.path.dirname(marker.V3_PATH))
        base = os.path.basename(marker.V3_PATH)
        out["host_list"] = [e for e in listing if e.get("name") == base][:1]

    if batch in ("G", "VG"):
        out["g"] = {}
        for t in tags:
            if t in marker.GATE_TAG.values():
                out["g"][t] = marker.parse_gate(cmd.get(t)) or row_text(cmd.get(t))
    return out


def attempt(batch, label, table, roll):
    cmds, rows, tags = build_cmds(batch, table)
    for i, c in enumerate(cmds):
        open(os.path.join(ROWDIR, "%s_%02d.txt" % (label, i)), "w").write(c)
    if any(len(c) > 2048 for c in cmds):
        log("ROW TOO LONG: %s" % [len(c) for c in cmds])
        return {"outcome": "too_long"}
    rec = {"ev": "attempt", "label": label, "batch": batch}
    if batch in ("MK", "V3", "VG"):
        name = marker.marker_path(NONCE) if batch == "MK" else marker.V3_PATH
        listing = host_files(os.path.dirname(name))
        pre = [e for e in listing if e.get("name") == os.path.basename(name)]
        log("PRE-ABSENT %s -> %s" % (name, "ABSENT" if not pre else pre[:1]))
        led({"ev": "pre_absent", "path": name, "present": pre[:1]})
    rec["unlock"] = ensure_unlocked()      # a hidden page never draws
    fr = fresh_safari()
    rec["fresh"] = fr
    crash_base = {c.get("name") for c in crashes()}   # before this page runs
    if not seal(cmds, label):
        rec["outcome"] = "seal_failed"; led(rec); return rec
    offset = file_size(BEACON)
    ws_offset = file_size(WSLOG)
    url = "%s&u=%s&z=%d" % (BASE, TAG, int(time.time()))
    r = rpc("apps.open_url", json.dumps({"url": url}), 90)
    log("OPEN %s ok=%r" % (label, bool(r and r.get("ok"))))
    led({"ev": "open", "label": label, "ok": bool(r and r.get("ok")), "url": url})
    state(phase="open", label=label, batch=batch)

    dval, pagey, stages, seq, why = poll_d(TAG, offset, D_POLL_S,
                                           crash_base=crash_base,
                                           stall_s=STALL_S)
    names = [s for s, _ in seq]
    log("/D %s: D=%s pageY=%s why=%s last=%s"
        % (label, dval, pagey, why, names[-8:]))
    led({"ev": "d", "label": label, "D": dval, "pageY": pagey, "why": why,
         "stages": names[-12:]})
    out = {"label": label, "batch": batch, "D": dval, "pageY": pagey,
           "why": why, "stages": names[-24:]}
    cv = stages.get("/cv")
    if isinstance(cv, dict):                 # the page's own vision check
        out["visibility"] = cv.get("ct")
        log("VISIBILITY %s ct=%s" % (label, cv.get("ct")))
    if dval is None:
        out["outcome"] = "no_d"
        led({"ev": "result", "label": label, "outcome": "no_d", "why": why})
        return out
    if dval in ZERO:
        out["outcome"] = "pagey0"; led({"ev": "result", "label": label, "outcome": "pagey0"}); return out

    crashes_before = {c.get("name") for c in crashes()}
    t0 = time.time()
    inner = None
    while time.time() - t0 < RES_POLL_S:
        time.sleep(5)
        st2, seq2 = snapshot(TAG, offset)
        names = [s for s, _ in seq2]
        inner = st2.get("/ws/result")
        if isinstance(inner, dict):
            break
        rl = results_from_log(TAG, ws_offset)
        if rl:
            outer, inner2 = parse_results_line(rl[-1])
            if isinstance(inner2, dict) and inner2.get("n"):
                inner = inner2
                break
        try:
            tail, _ = read_new(WSLOG, ws_offset)
            if "socket gone" in tail or "conn error" in tail:
                log("SOCKET DIED %s (no results yet)" % label)
                break
        except Exception:
            pass
    if not isinstance(inner, dict):
        rl = results_from_log(TAG, ws_offset)
        if rl:
            outer, inner2 = parse_results_line(rl[-1])
            if isinstance(inner2, dict):
                inner = inner2
    bverdicts = {}
    try:
        st2, _ = snapshot(TAG, offset)
        for t in tags:
            v = st2.get("/" + t)
            if isinstance(v, str):
                bverdicts[t] = v
    except Exception:
        pass
    res = analyze(batch, tags, inner, bverdicts)
    out.update(res)
    out["results_n"] = (inner or {}).get("n") if isinstance(inner, dict) else None
    out["win_ms"] = (inner or {}).get("win_ms") if isinstance(inner, dict) else None
    out["socket_dead"] = not isinstance(inner, dict)
    out["crashes_new"] = sorted({c.get("name") for c in crashes()} - crashes_before)
    c0 = res["cmd"].get("C0")
    out["c0_ok"] = isinstance(c0, dict) and (c0.get("ok") == 1 or c0.get("g") == 1)
    out["outcome"] = "landed"
    led({"ev": "result", "label": label, "outcome": "landed",
         "results_n": out["results_n"], "win_ms": out["win_ms"],
         "crashes_new": out["crashes_new"]})
    led({"ev": "rows", "label": label, "batch": batch, "cmd": res["cmd"]})
    if batch == "RT":
        led({"ev": "host_rt", "label": label, "path": res.get("mkstemp_path"),
             "listing": res.get("host_list"), "pull": res.get("pull"),
             "hist": res.get("pull_stat"), "read_byte": res.get("read_byte"),
             "read_changed": res.get("read_changed")})
    if batch == "MK":
        led({"ev": "host_mk", "label": label, "marker": res.get("marker"),
             "listing": res.get("host_list"), "stat": res.get("stat")})
    if batch in ("V3", "VG"):
        log("V3 SUMMARY %s\n%s" % (label, "\n".join(res.get("summary") or [])))
        led({"ev": "host_v3", "label": label, "path": marker.V3_PATH,
             "listing": res.get("host_list"), "v3": res.get("v3"),
             "summary": res.get("summary")})
    if batch in ("G", "VG"):
        for t, val in (res.get("g") or {}).items():
            log("GATE %s %s" % (t, val))
        led({"ev": "gates", "label": label, "g": res.get("g")})
    return out


def main():
    t0 = time.time()
    if "VPHONE_CLI" not in os.environ and os.path.exists(CLI):
        os.environ["VPHONE_CLI"] = CLI
    os.environ.setdefault("VPHONE_VM", DEV.lower())
    model = os.environ.get("NC_MODEL")
    build = os.environ.get("NC_BUILD")
    table = None
    if model:
        table = offsets.resolve(model, build)
        log("resolve(env): %s / %s -> %s" % (model, build, table.key))
    else:
        try:
            model, build = offsets.detect(source="vm")
            log("detect(vm): %s / %s" % (model, build))
            table = offsets.resolve(model, build)
        except Exception as e:
            log("detect(vm) unavailable (%s); resolved iPhone99,11/24A446 directly" % e)
    if table is None:
        table = offsets.resolve("iPhone99,11", "24A446")
    sc = offsets.self_check(table)
    log("TABLE %s" % table.summary())
    log("SELF-CHECK %s" % sc.text())
    di = (rpc("device.info", "{}", 60) or {}).get("result") or {}
    boot = di.get("boot_session_uuid")
    log("DEVICE %s boot=%s device.info(model=%s ios=%s)"
        % (DEV, boot, di.get("model"), di.get("ios_version")))
    log("NONCE %s marker %s" % (NONCE, marker.marker_path(NONCE)))
    led({"ev": "table", "key": table.key, "summary": table.summary(),
         "selfcheck": sc.text(), "nonce": NONCE, "marker": marker.marker_path(NONCE),
         "boot": boot, "ios": di.get("ios_version"), "device": DEV,
         "reported_model": di.get("model")})

    deadline = t0 + float(os.environ.get("NC_DEADLINE_MIN", "70")) * 60
    want = os.environ.get("NC_BATCH", "ALL")
    plan = [b for b in BATCHES if want in ("ALL", b)] * ROLLS_EACH
    idx = 0
    results = []
    for batch in plan:
        if time.time() > deadline:
            break
        idx += 1
        label = "ncm%s%d" % (NONCE[:2], idx)
        log("=== ROLL %s batch %s" % (label, batch))
        out = attempt(batch, label, table, idx)
        results.append(out)
        if out.get("outcome") != "landed":
            log("ROLL %s %s (why=%s)" % (label, out.get("outcome"),
                                         out.get("why")))
            # a lost draw is a re-roll, not a wait: the fresh WebContent of the
            # next attempt is the retry, so only a short pause here.
            time.sleep(4)
    ok = [r for r in results if r.get("outcome") == "landed"]
    with open(DONE, "w") as f:
        json.dump({"ev": "done", "rolls": len(results), "landed": len(ok),
                   "nonce": NONCE, "results": results}, f, indent=1)
    log("DONE rolls=%d landed=%d" % (len(results), len(ok)))


if __name__ == "__main__":
    main()
