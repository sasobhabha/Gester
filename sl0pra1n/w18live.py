#!/usr/bin/env python3
# He turned to me as if to say, "Hurry boy, it's waiting there for you."
"""The live status view at `/` - one run's beacon stream, rendered in-process.

`GET /` is the whole pwn's front door, so it shows the two things worth seeing
without a terminal: the clean w18 status page - device, log-gap boot session, the
two-key verdict (boot_mode + recovery), the /D fields, the CHAIN LADDER as a
tick per rung that reported (a1..a6, anchor, e2/e5/e7, D) with a dim dash for
the rest, the three READY gates, and
THE FULL BEACON STREAM newest-first, auto-refreshed every 2 s.

This module is a **port of the earlier standalone read-only status server**
with the HTTP layer removed: the parsing and the derived fields
(`verdict_fields`, `d_fields`, `device_fields`, `run_counts`,
`session_fields`, `_rows_view`) are kept verbatim - they are the round trip
that a campaign has already been validated against - while the server that
served them is gone.  `server.py` calls `summary()` and `rows()` from its own
routes, so the page is same-origin (no https -> http iframe a browser would
block) and it reads **the log this server writes** (`server.py`'s LOG), not a
stale copy left in another checkout.  Nothing here writes anything anywhere:
it is read-only, exactly like the process it came from.

Deliberately dropped with the :8092 server: the standalone `AccessTimes`
(p4-serve.py access-log timestamps - this pwn stamps every line itself), the
argparse/--port CLI and the HTTP handler.
"""

import calendar
import json
import os
import re
import threading
import time
from urllib.parse import unquote_plus
BEACON = "/beacon/"
IDLE = 60                 # seconds of silence after which a run counts as over
TERM = ("budget", "done", "write", "xerr", "chase", "nofake", "abort",
        "final_nofake", "final2")
GATE = re.compile(r"^(?:a[0-9]+[a-z0-9]*|anchor|e[257][a-z0-9]*|D|budget)$")
SESSION_GAP = 1800.0      # seconds of log silence that bound a boot session
MAX_ARRAY = 4             # long arrays keep this many values, then "..."

L1_GOOD = "\u2705 GOOD"
L1_BUCKET = "\u274c BAD (bucket)"
L1_NOCLASS = "\u274c BAD (no-class)"
L1_UNKNOWN = "\u26a0 UNKNOWN"
L2_LANDED = "\u2705 LANDED"
L2_MISSED = "\u274c MISSED"
L2_UNKNOWN = "\u26a0 UNKNOWN"
V_READY = "\u2705 READY"
V_NOT = "\u274c NOT READY"

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


# ---- payload decoding (server.py semantics, read-only) --------------------

def _json(value):
    """One JSON value, compact, single line; long arrays keep the head + "...\"."""
    if isinstance(value, list):
        head = [_json(v) for v in value[:MAX_ARRAY]]
        if len(value) > MAX_ARRAY:
            head.append("\u2026")
        return "[" + ",".join(head) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _json(v)
                              for k, v in value.items()) + "}"
    return json.dumps(value, ensure_ascii=False)


def _salvage(body):
    """The fields that matter from a payload the phone cut at 3,400 chars."""
    out = {}
    for k in ("landed", "hit", "spray", "D", "pageY", "ok", "len", "e0"):
        m = re.search(r'"%s"\s*:\s*(?:"([^"]*)"|([^,}\]]+))' % k, body)
        if not m:
            continue
        out[k] = m.group(1) if m.group(1) is not None else m.group(2).strip()
    return out


def _payload_dict(body):
    """The beacon payload as a dict: top-level JSON, a salvaged cut, or k=v."""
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


def decode_beacon(path):
    """'/beacon/a1b2c%2Fpool?...' -> (tag, event, raw, flat, json).

    raw is the payload exactly as the phone sent it (URL-decoded once) - the
    evidence.  flat is server.py's flattened log form: top-level JSON keys as
    k=v, nested objects and arrays as compact JSON with long arrays truncated
    (MAX_ARRAY); the verdict's regexes run on flat, exactly like server.py.
    json is the parsed top-level dict for display (None when the payload is
    not JSON - a phone-cut batch3 stays raw and unparsed)."""
    p = path.partition("?")[0]
    seg = unquote_plus(p[len(BEACON):]) if p.startswith(BEACON) else unquote_plus(p)
    tag, _, event = seg.partition("/")
    raw = unquote_plus(path.partition("?")[2])
    if raw[:1] in ("{", "["):
        try:
            value = json.loads(raw)
        except ValueError:
            return tag, event, raw, raw or "-", None
        flat = " ".join("%s=%s" % (k, _json(v)) for k, v in value.items()) \
            if isinstance(value, dict) else _json(value)
        return tag, event, raw, flat or "-", \
            value if isinstance(value, dict) else {"value": value}
    return tag, event, raw, " ".join(p for p in raw.split("&") if p) or "-", \
        _payload_dict(raw)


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
    """The numeric 'landed' of one batch payload, on a 0..N scale."""
    m = re.search(r"""landed"?\s*[:=]\s*([0-9]+)(?![0-9a-z])""", text)
    if m:
        return int(m.group(1))
    return 1 if re.search(r"""landed"?\s*[:=]\s*(?:true)(?![0-9a-z])""", text) else 0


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
    """One entry of a batch/done `stages` array: did `name` take the chunk?."""
    for part in (text or "").split("},{"):
        if '"stage":"%s"' % name in part:
            return _probe_hit(part)
    return None


# ---- the beacon log (incremental, read-only) ------------------------------

def _epoch_iso(stamp):
    try:
        return float(calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return 0.0


def parse_line(line):
    """One raw log line -> a record dict, or None (not a beacon line).

    Both formats are accepted, line by line:
      dated: 2026-12-11T08:59:20Z 203.0.113.3 /beacon/<tag>%2F<ev>?<payload>
      bare:                                     /beacon/<tag>%2F<ev>?<payload>
    A torn or foreign line is skipped, never guessed into a beacon."""
    line = line.strip()
    if not line:
        return None
    idx = line.find(BEACON)
    if idx < 0:
        return None
    path = line[idx:]
    ts, ip = "", ""
    head = line[:idx].split()
    if head:
        if ISO_RE.match(head[0]):
            ts = head[0]
            if len(head) > 1 and IP_RE.match(head[1]):
                ip = head[1]
        elif IP_RE.match(head[0]):
            ip = head[0]
    tag, event, raw, flat, js = decode_beacon(path)
    if not tag:
        return None
    return {"ts": ts, "epoch": _epoch_iso(ts) if ts else 0.0, "ip": ip,
            "path": path, "tag": tag, "event": event, "raw": raw,
            "flat": flat, "json": js}


class BeaconLog:
    """The parsed log, grown incrementally from the last read position."""

    def __init__(self, path):
        self.path = path
        self.recs = []
        self.pos = 0            # byte offset consumed so far
        self.remain = ""        # a not-yet-complete trailing line
        self.size = -1
        self.mtime = None
        self.error = ""

    def refresh(self):
        try:
            st = os.stat(self.path)
        except OSError as x:
            self.error = str(x)
            return
        self.error = ""
        if st.st_size == self.size and st.st_mtime_ns == self.mtime:
            return
        truncated = self.size < 0 or st.st_size < self.pos
        if truncated:
            self.recs, self.pos, self.remain = [], 0, ""
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self.pos)
                chunk = fh.read()
        except OSError as x:
            self.error = str(x)
            return
        text = self.remain + chunk.decode("utf-8", "replace")
        lines = text.split("\n")
        self.remain = lines.pop()          # the tail is complete or not yet
        for ln in lines:
            rec = parse_line(ln)
            if rec:
                rec["n"] = len(self.recs)   # the absolute log index
                self.recs.append(rec)
        self.pos = st.st_size - len(self.remain.encode("utf-8", "replace"))
        self.size, self.mtime = st.st_size, st.st_mtime_ns

    def newest_tag(self):
        return self.recs[-1]["tag"] if self.recs else ""

    def of_tag(self, tag, exact=False):
        """The tag's records, oldest first; the family (<tag>b<N>) unless exact."""
        fam = re.compile(r"^%sb\d+$" % re.escape(tag)) if tag and not exact else None
        out = []
        for rec in self.recs:
            if rec["tag"] == tag or (fam and fam.match(rec["tag"])):
                out.append(rec)
        return out


# ---- the verdict (server.py's _verdict_fields, beacons-only) ---------------

def _boot_class(boot):
    if boot == "good":
        return "good"
    if boot == "bucket":
        return "bad(bucket)"
    if boot == "no-class":
        return "bad(no-class)"
    return "unknown"


def _recovery(boot, doc, ready, reason):
    """`recovery`: the lever, one row per case (server.py's corrected brief)."""
    if boot == "good":
        if doc == L2_MISSED:
            return "reload"
        if doc == L2_LANDED and ready:
            return "none"
        return "langcheck"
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


def _unknown_reason(records, has_d, has_batch, batch3_bad, separate_stage):
    """Name the cause of an UNKNOWN boot from the log, never by guessing.

    The page-file check (page-no-stage) is out of reach for a read-only log
    reader, so an unknown stays with the three log-visible causes."""
    if not records:
        return "no-data"
    if not has_d or not has_batch:
        return "run-early-exit"
    if batch3_bad and separate_stage:
        return "payload-truncated"
    return "no-data"


PLOG_STAGE = re.compile(r"STAGE ([^ \"}]+)")


def _plog_stage(js):
    """The installer's own stage name out of one plog payload ('3/carriers')."""
    if not isinstance(js, dict):
        return ""
    m = PLOG_STAGE.search(str(js.get("m") or ""))
    return m.group(1) if m else ""


def verdict_fields(log, tag, exact=False):
    """layer1/layer2/verdict for one tag, derived from its beacons only.

    Stage probes may be pushed under the run tag or under its per-batch tag
    (<tag>b<N>), so both are read; batch/done payloads carrying `stages` are
    the fallback when the separate stage beacons are absent."""
    uc1 = pe = D = install = selftest = phasec = None
    run_at = ""
    records = 0
    has_d = has_batch = batch3_bad = separate_stage = False
    # the install path: whether the page reached it at all, and the last thing
    # on it that reported.  A run that died before /pl never asked, which is a
    # different fact from "asked and never answered" - the front door needs it.
    pl_last = ""
    pl_seen = []
    fam = re.compile(r"^%sb\d+$" % re.escape(tag)) if tag and not exact else None
    for rec in log.recs:
        t, event, flat = rec["tag"], rec["event"], rec["flat"]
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
            try:
                json.loads(rec["raw"])
            except ValueError:
                batch3_bad = True
        if event != "preflight" and not event.startswith("drv/"):
            run_at = rec["ts"] or run_at
        if same:
            if event == "D":
                D = _field(flat, "D")
            elif event == "pl/install":
                install = _bool_in(flat, "ret")
            elif event == "pl/selftest":
                selftest = _bool_in(flat, "ok")
            elif event == "pl/phasec":
                phasec = _bool_in(flat, "ok")
        if same and event.startswith("pl/"):
            pl_seen.append(event)
            pl_last = event
        elif same and event == "plog":
            stg = _plog_stage(rec["json"])
            if stg:
                pl_seen.append("plog " + stg)
                pl_last = "plog " + stg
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
    if uc1 is None or pe is None:
        unknown_reason = _unknown_reason(records, has_d, has_batch,
                                         batch3_bad, separate_stage)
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
    # `called`: the page got as far as the install block (a pl/* beacon, or the
    # installer's own plog).  `returned`: __w18install came back - a throw is
    # not a return, because the page beacons pl/install_err instead.
    called = bool(pl_seen)
    return {"boot": layer1, "boot_mode": _boot_class(boot),
            "recovery": _recovery(boot, layer2, ready, unknown_reason),
            "doc": layer2,
            "run_verdict": V_READY if ready else V_NOT,
            "run_at": run_at, "unknown_reason": unknown_reason,
            "probe": {"uc1": uc1, "pe": pe, "D": D, "install": install,
                      "selftest": selftest, "phasec": phasec},
            "installer": {"called": called,
                          "returned": install is not None,
                          "last_stage": pl_last,
                          "events": pl_seen[-4:]},
            "missing": missing}


# ---- the run view around the verdict ---------------------------------------

def d_fields(log, tag, exact=False):
    """The newest /D beacon's payload fields (D, pageY, A)."""
    for rec in reversed(log.of_tag(tag, exact)):
        if rec["tag"] == tag and rec["event"] == "D":
            return {"D": _field(rec["flat"], "D"),
                    "pageY": _field(rec["flat"], "pageY"),
                    "A": _field(rec["flat"], "A"), "at": rec["ts"]}
    return None


def device_fields(log, tag, exact=False):
    """The device line from the newest `build` (fallback `preflight`) beacon."""
    build = pre = None
    for rec in log.of_tag(tag, exact):
        if rec["event"] == "build":
            build = rec
        elif rec["event"] == "preflight":
            pre = rec
    rec = build or pre
    if not rec:
        return None
    js = rec["json"]
    if not isinstance(js, dict):
        return None
    out = {"at": rec["ts"], "event": rec["event"]}
    for k in ("source", "key", "verTok", "osTok", "ua", "carrier", "resolver",
              "carrierSize", "ver", "prof"):
        if k in js:
            out[k] = js[k]
    return out


def run_counts(log, tag, exact=False):
    """The batch/reclaim counts of the tag's own beacons (server.py rules)."""
    batches = landed = 0
    spray = False
    stopped = ""
    beacons = 0
    gates = []
    for rec in log.of_tag(tag, exact):
        if rec["tag"] != tag:
            continue
        beacons += 1
        stopped = rec["event"]
        if rec["event"].startswith("batch"):
            batches += 1
            landed = max(landed, _landed(rec["flat"]))
            if _flag_in(rec["flat"], "spray"):
                spray = True
        if GATE.match(rec["event"]) and rec["event"] not in gates:
            gates.append(rec["event"])
    return {"beacons": beacons, "batches": batches, "landed": landed,
            "spray": spray, "stopped_at": stopped, "gates": gates}


# The chain's gate ladder, in the order the page walks it: the six /a gates,
# the anchor, the e2/e5/e7 reclaim stages, then /D.  A gate covers its own
# sub-stages (e2c/e2w0/e2r, e5a/e5b), so `e2` is reached if any of those are.
# `budget` is the page's refusal marker -- shown, but it is *not* progress.
GATE_LADDER = ("a1", "a2", "a3", "a4", "a5", "a6", "anchor",
               "e2", "e5", "e7", "D")
# The READY gate: layer 3 needs all three true.  None means "never arrived",
# which is not the same as false -- the page never got to ask.
READY_GATES = (("pl/install", "install"), ("pl/selftest", "selftest"),
               ("pl/phasec", "phasec"))


def gate_ladder(counts, verdict):
    """Which rungs of the chain were reached, and which READY gates arrived.

    Evidence only: a rung is `reached:false` when its beacon never appeared,
    which says nothing about whether it would have succeeded.  The READY trio
    carries `expected` for the same reason one step further: a missing gate is
    a FAILURE when the installer was reached (asked and never answered) and a
    neutral unknown when it was not (the run died before /pl)."""
    reached = counts.get("gates") or []
    probe = (verdict or {}).get("probe") or {}
    inst = (verdict or {}).get("installer") or {}

    def hit(name):
        return any(g == name or g.startswith(name) for g in reached)

    # e7 is the rung that carries the install block, so reaching it means the
    # installer was asked for even when not one pl/* beacon made it out.
    expected = bool(inst.get("called")) or hit("e7")
    ready = []
    for label, key in READY_GATES:
        state = probe.get(key)
        if state is True:
            note = "reported true"
        elif state is False:
            note = "reported false"
        elif expected:
            note = "never reported: the installer was called and did not return"
        else:
            note = "never asked: the run died before /pl"
        ready.append({"name": label, "state": state, "expected": expected,
                      "note": note})
    return {"ladder": [{"name": n, "reached": hit(n)} for n in GATE_LADDER],
            "budget": hit("budget"),
            "reached": list(reached),
            "ready": ready,
            "installer": {"called": expected,
                          "returned": bool(inst.get("returned")),
                          "last_stage": inst.get("last_stage") or "",
                          "events": list(inst.get("events") or [])}}


def headline(verdict, counts, gates, live=None):
    """One line: what this run came to, in words, for the top of the page.

    The header used to say this in badges only, so a failure the run never
    reported (the installer called and never returning) read as a neutral
    dash.  `level` is what the client colours: ok / warn / bad.

    `live` (True when the newest beacon is recent and not terminal) stops the
    "stopped at /X" lie: `stopped_at` is just the LAST stage a run got to, so
    a roll 17 s into a healthy pool decode is "running at /pool", not a
    failure."""
    verdict = verdict or {}
    inst = (gates or {}).get("installer") or {}
    stopped = (counts or {}).get("stopped_at") or ""
    last = inst.get("last_stage") or ""
    open_gates = [r["name"] for r in ((gates or {}).get("ready") or [])
                  if r.get("state") is not True]
    if verdict.get("doc") == L2_LANDED:
        if not open_gates:
            return {"text": "LANDED \u00b7 chain complete \u00b7 primitives READY",
                    "level": "ok"}
        if live:
            return {"text": "LANDED \u00b7 running" +
                            (" (last: %s)" % last if last else ""),
                    "level": "warn"}
        if inst.get("called"):
            return {"text": "LANDED \u00b7 chain complete \u00b7 installer did not "
                            "return" + (" (last: %s)" % last if last else ""),
                    "level": "bad"}
        return {"text": "LANDED \u00b7 chain complete \u00b7 installer never asked",
                "level": "warn"}
    if not stopped:
        return {"text": "NOT READY \u00b7 no beacons for this tag", "level": "warn"}
    if stopped.startswith("drv/") or stopped in ("preflight", "abort", "xerr"):
        return {"text": "NOT READY \u00b7 run ended before landing (last: %s)"
                        % stopped, "level": "bad"}
    if live:
        return {"text": "NOT READY \u00b7 running at /%s"
                        % stopped.lstrip("/"), "level": "warn"}
    return {"text": "NOT READY \u00b7 chain stopped at /%s"
                    % stopped.lstrip("/"), "level": "bad"}


def session_fields(recs_with_time):
    """The log-gap boot-session index of the newest timestamped record.

    A boot session is bounded by >= SESSION_GAP of log silence (a reboot or a
    parked gap); numbering starts at the first timestamped record in view, so
    it is a log-relative index, not the device's boot session UUID."""
    stamps = [r for r in recs_with_time if r.get("epoch")]
    if len(stamps) < 2:
        return None
    n = 1
    start = stamps[0]
    for prev, cur in zip(stamps, stamps[1:]):
        if cur["epoch"] - prev["epoch"] > SESSION_GAP:
            n += 1
            start = cur
    return {"n": n, "since": start.get("ts") or "", "gap_s": SESSION_GAP,
            "def": "log-gap \u2265 30 min; not the device boot UUID"}


# ---- the views server.py serves (no HTTP here) ----------------------------
#
# One BeaconLog per log path, grown incrementally from its last read position,
# so the 2 s poll re-parses only what was appended.  Refreshes are serialised:
# the server is threaded, and two threads reading one offset would double-count.

_LOCK = threading.RLock()   # re-entrant: summary() -> log_of()
_LOGS = {}


def log_of(path):
    """The BeaconLog for `path`, refreshed; never raises on a missing log."""
    with _LOCK:
        log = _LOGS.get(path)
        if log is None:
            log = _LOGS[path] = BeaconLog(path)
        log.refresh()
        return log


def tag_of(query, log):
    """The tag a request asks for: ?tag=/u=, else the newest run in the log."""
    tag = (query.get("tag") or query.get("u") or "").strip()
    if not tag:
        tag = log.newest_tag()
    return tag if TAG_RE.match(tag) else ""


def summary(query, path):
    """The header block for one tag: verdict, /D, device, session, counts."""
    exact = query.get("exact") in ("1", "true")
    with _LOCK:
        log = log_of(path)
        tag = tag_of(query, log)
        recs = log.of_tag(tag, exact)
        try:
            st = os.stat(log.path)
        except OSError:
            st = None              # no log yet: an empty view, not an error
        now = time.time()
        last_rec = recs[-1] if recs else None
        live = None
        if last_rec and last_rec.get("epoch"):
            live = (now - last_rec["epoch"]) < IDLE and \
                last_rec["event"] not in TERM
        verdict = verdict_fields(log, tag, exact)
        counts = run_counts(log, tag, exact)
        gates = gate_ladder(counts, verdict)
        return {"ok": True, "log": log.path, "tag": tag,
                "newest_tag": log.newest_tag(),
                "verdict": verdict,
                "D": d_fields(log, tag, exact),
                "device": device_fields(log, tag, exact),
                "session": session_fields(log.recs),
                "counts": counts,
                "gates": gates,
                "headline": headline(verdict, counts, gates, live),
                "live": live,
                "last": ({"event": last_rec["event"], "time": last_rec["ts"],
                          "ago_s": round(now - last_rec["epoch"], 1)
                          if last_rec.get("epoch") else None}
                         if last_rec else None),
                "log_stat": {"size": st.st_size if st else 0,
                             "mtime": st.st_mtime if st else 0,
                             "mtime_iso": time.strftime(
                                 "%Y-%m-%dT%H:%M:%SZ",
                                 time.gmtime(st.st_mtime)) if st else "",
                             "now_epoch": now}}


def rows(query, path, limit=50):
    """The newest-first stream rows for one tag (`n` clamps to 1..2000)."""
    exact = query.get("exact") in ("1", "true")
    try:
        n = max(1, min(int(query.get("n") or "50"), 2000))
    except (TypeError, ValueError):
        n = 50
    with _LOCK:
        log = log_of(path)
        tag = tag_of(query, log)
        recs = log.of_tag(tag, exact)
    return {"ok": True, "log": os.path.abspath(path), "tag": tag,
            "exact": exact, "n": n, "total": len(recs),
            "newest_first": True, "rows": _rows_view(recs, n)}


def _rows_view(recs, limit):
    """The newest-first JSON rows for the stream (w18status.py /log shape)."""
    out = []
    for rec in reversed(recs[-limit:]):
        js = rec["json"] if isinstance(rec["json"], dict) else None
        out.append({"i": rec["n"], "time": rec["ts"], "ip": rec["ip"],
                    "tag": rec["tag"], "event": rec["event"],
                    "path": rec["path"], "body": rec["raw"],
                    "flat": rec["flat"], "json": js})
    return out
