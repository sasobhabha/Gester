# The draw is decided before the roll; ask it first.
"""pwn_preflight.py -- the fast TZone draw gate in front of the full roll.

The chain's reclaim depends on one of three TZone 416 buckets
(RESEARCH.md §1.1.1): the draw is a pure function of `kern.boottime` +
process name, so a bad draw makes every full roll worthless -- and a full
roll is minutes while the probe (`?probe=1&skippool=1`) is under a minute.

The probe roll beacons `/probeD {"D":"0x..."}` (skippool stops before the
expensive pool/plants):

  * D == 0x0   -> BAD-DRAW  (no Node*-bearing carrier shares Resolver's
                             bucket; reboot the iPhone to re-roll)
  * D != 0x0   -> GOOD      (lock the boot: the draw is the asset)
  * no beacon  -> UNKNOWN   (timeout / crash / wrong boot)

Every probe takes a fresh prefix from `TagAllocator`.  It is deliberately O(1):
no startup scan of historical run dirs or beacons.log (tags are cheap run ids;
historical reuse checking is not on the live path).

Nothing here talks to the host only: the only device action is the optional
reroll (pwn_reroll.reboot_iphone -> `pymobiledevice3 diagnostics restart` of
the iPhone, never the Mac).
"""
import asyncio
import calendar
import json
import os
import re
import shutil
import signal
import time
import urllib.parse

import pwn_reroll as _reroll
import pwn_stream as _stream
# The full-roll and probe levers live in ONE place: server.LEVERS and
# server.PROBE_LEVERS (published on /params?json=1 as `levers`/`probe_levers`
# for guide.html).  Read the same probe tail here so the driven preflight and
# the manual guide cannot disagree.  DEFAULT_BASE_EXTRA is empty: all canonical
# flags (iso=1, nc=1, stages2=uc1,uc2,pe, cap=1, poolq=100, ...) live in
# server.LEVERS, so callers need no extra query parameters on /r/<tag>.
import server as _server

DEFAULT_BASE_EXTRA = ""
PROBE_TAIL = _server.PROBE_TAIL
# Shared glue beacons are not tag-scoped: nc-native.js emits /beacon/nc/...,
# so the parser sees tag `nc` and stage `<name>`.  Keep them out of the
# active/duplicate-tag guard (they are not a competing page) but expose the
# full `nc/<name>` stage (e.g. nc/done) so hold proof can consume them.
GLOBAL_BEACON_TAGS = ("nc",)
DEFAULT_MAX_PROBES = 6
# The draw is a pure function of kern.boottime, and the phone re-rolls that
# when its clock syncs after a reboot -- so ONE good probe can flip bad while
# the roll runs (the Air g1797631649a incident).  Two consecutive GOOD probes
# on the same boot, with a settle gap, are the stable-draw evidence.
DEFAULT_CONFIRM_PROBES = 2
# A single probeD D=0 can be a landing miss (false BAD), so BAD-DRAW also
# needs confirmation: two BAD observations since the last GOOD on the same
# boot before rerolling or degrading the lock.
DEFAULT_CONFIRM_BAD = 2
GATE_SETTLE_S = 20.0
DEFAULT_TIMEOUT_S = 420.0
PROBE_POLL_S = 2.0
STOP_GRACE_S = 10.0
PROBE_TAG_BASE = "pf"
FULL_TAG_BASE = "g"
TAG_LETTERS = "abcdefghijkl"


# ------------------------------------------------------------------ tags
def _beacon_file(data_dir):
    return os.path.join(data_dir, "beacons.log")


class TagAllocator(object):
    """Cheap prefix allocator: <base><N>a..l, N strictly increasing.

    No historical beacon/run-dir scan: tags are run ids, not a global
    registry, and an epoch-millisecond seed keeps restarts collision-free
    without parsing every prior log on startup.
    """

    def __init__(self, data_dir, seed=None):
        self.data = data_dir
        self.cursor = int(seed if seed is not None
                          else time.time() * 1000.0)

    def alloc(self, base=PROBE_TAG_BASE):
        cand = "%s%d" % (base, self.cursor)
        self.cursor += 1
        return cand

    def note_used(self, prefix):
        """Compatibility no-op; the cursor already moves forward."""
        return None


# ---------------------------------------------------------------- beacon
def probe_extra(base_extra=None):
    """The probe URL levers: the full-roll levers plus probe=1&skippool=1."""
    base = DEFAULT_BASE_EXTRA if base_extra is None else base_extra
    base = _stream.strip_retry_param((base or "").strip("&"))
    return (base + "&" + PROBE_TAIL) if base else PROBE_TAIL


def probe_line_re(tag, name="probeD"):
    """The raw /beacon/<tag>%2F<name>? row in beacons.log (tag escaped)."""
    return re.compile(r"/beacon/%s(?:%%2F|/)%s(?:[? ])"
                      % (re.escape(tag), re.escape(name)))


def _decode_payload(text, marker):
    """The JSON object after `marker` in a (URL-decoded) beacon line.

    Accepts both the raw HTTP row (`/beacon/tag%2FprobeD?%7B...%7D HTTP/1.1`)
    and the decoded sink row (`tag/probeD?{"D":"0x0"}`).  Returns a dict or
    None when the tail has none (a truncated payload is not an error here).
    """
    i = text.rfind(marker)
    if i < 0:
        return None
    rest = text[i + len(marker):].lstrip("? ")
    try:
        obj, _end = json.JSONDecoder().raw_decode(rest)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def find_probe_d(beacons_path, tag):
    """D from the last probeD beacon of `tag`, or None when none was seen."""
    pat = probe_line_re(tag)
    found = None
    try:
        with open(beacons_path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if not pat.search(ln):
                    continue
                txt = urllib.parse.unquote(ln)
                obj = _decode_payload(txt, "probeD")
                if obj is not None and "D" in obj:
                    found = str(obj.get("D", ""))
                else:
                    # truncated payload (no closing quote yet): take the digits
                    m = re.search(r'"D"\s*:\s*"([^"\r\n]*)', txt)
                    found = m.group(1).strip() if m else ""
    except OSError:
        return None
    return found


def verdict(d):
    """GOOD / BAD-DRAW / UNKNOWN from the probe's D string."""
    s = (d or "").strip()
    if not s:
        return "UNKNOWN"
    try:
        return "BAD-DRAW" if int(s, 0) == 0 else "GOOD"
    except ValueError:
        return "GOOD"


def _clientx_hit(value):
    """Stage dump clientX: nonzero pointer -> True, 0x0 -> False, absent -> None."""
    s = str(value if value is not None else "").strip().strip('"').lower()
    if not s or s in ("null", "none"):
        return None
    try:
        return int(s, 16 if s.startswith("0x") else 10) != 0
    except ValueError:
        return None


def stage_probe_hit(ev, name):
    """Did stage/<name> take the chunk (clientX nonzero) in one beacon event?

    The ISO stage beacon payload is `{"st":"uc1","n":...,"dump":{"clientX":
    "...",...}}` under the run tag or its child tag `<tag>b<N>`.  A truncated
    payload still exposes `"clientX":"0x..."`, so the raw text is the fallback.
    Returns True (hit), False (0x0) or None (not present/unreadable).
    """
    payload = (ev or {}).get("payload") or {}
    if isinstance(payload, dict):
        dump = payload.get("dump")
        hit = _clientx_hit(dump.get("clientX")
                           if isinstance(dump, dict) else None)
        if hit is not None:
            return hit
        hit = _clientx_hit(payload.get("clientX"))
        if hit is not None:
            return hit
        stages = payload.get("stages")
        if isinstance(stages, list):
            for item in stages:
                if not isinstance(item, dict):
                    continue
                st = str(item.get("stage") or item.get("st") or "")
                if st != name:
                    continue
                d = item.get("dump")
                hit = _clientx_hit(d.get("clientX")
                                   if isinstance(d, dict) else None)
                if hit is not None:
                    return hit
                hit = _clientx_hit(item.get("clientX"))
                if hit is not None:
                    return hit
    txt = str((ev or {}).get("text") or (ev or {}).get("raw") or "")
    m = re.search(r'"clientX"\s*:\s*"?([^",}\s]+)', txt)
    if m:
        return _clientx_hit(m.group(1))
    return None


def stage_boot_class(uc1, pe):
    """Server boot class from the uc1/pe stage pair; '' while incomplete."""
    if uc1 is None or pe is None:
        return ""
    if uc1 and pe:
        return "good"
    if uc1 or pe:
        return "bad(bucket)"
    return "bad(no-class)"


# ------------------------------------------------------- beacon tail / parse
def parse_beacon_line(line, tag=None):
    """One beacons.log line -> {tag, stage, payload, text, ts, raw} or None.

    Accepts both the raw HTTP row (`... /beacon/<tag>%2Fstage?... HTTP/1.1`)
    and the decoded sink row (`<ts> <ip> /beacon/<tag>/stage?... 204 -`).
    """
    if not line:
        return None
    raw = line.rstrip("\n")
    try:
        dec = urllib.parse.unquote(raw)
    except Exception:
        dec = raw
    i = dec.find("/beacon/")
    if i < 0:
        return None
    rest = dec[i + 8:]
    m = re.match(r"([A-Za-z0-9_.-]+)(?:/|$)", rest)
    if not m:
        return None
    found_tag = m.group(1)
    if tag is not None and found_tag != tag:
        return None
    after = rest[m.end():]
    sm = re.match(r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)", after)
    stage = sm.group(1) if sm else ""
    if found_tag in GLOBAL_BEACON_TAGS and stage and \
            not stage.startswith(found_tag + "/"):
        stage = found_tag + "/" + stage
    after = after[sm.end():] if sm else after
    payload_text = after[1:] if after.startswith("?") else ""
    for cut in (" HTTP/", " 204 ", " 200 "):
        j = payload_text.find(cut)
        if j >= 0:
            payload_text = payload_text[:j]
    # raw rows end with ` HTTP/1.1"`; strip a trailing framing quote only
    if payload_text.endswith('"'):
        payload_text = payload_text[:-1]
    payload_text = payload_text.strip()
    payload = {}
    if payload_text[:1] in ("{", "["):
        try:
            obj = json.loads(payload_text)
            payload = obj if isinstance(obj, dict) else {"value": obj}
        except ValueError:
            pass
    if not payload:
        for mm in re.finditer(
                r'"([A-Za-z0-9_]+)"\s*:\s*("([^"]*)"|true|false|-?\d+)',
                payload_text):
            v = mm.group(3)
            if v is None:
                rawv = mm.group(2)
                v = (rawv == "true") if rawv in ("true", "false") else rawv
            payload[mm.group(1)] = v
        for kv in payload_text.split("&"):
            k, sep, v = kv.partition("=")
            if k and sep and k not in payload:
                payload[k] = v
    ts = ""
    tm = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\b",
                  raw)
    if tm:
        ts = tm.group(1)
    return {"tag": found_tag, "stage": stage, "payload": payload,
            "text": payload_text, "ts": ts, "raw": raw}


class BeaconTail(object):
    """Incremental, inode/rotation-safe tail of beacons.log.

    Only complete lines are consumed; a replaced (new inode) or truncated
    file restarts at offset 0.  A unique tag means starting at EOF is safe:
    no earlier row can belong to a new pass.
    """

    def __init__(self, path, start_at_end=False):
        self.path = path
        self.offset = 0
        self.ident = None
        try:
            st = os.stat(path)
            self.ident = (st.st_dev, st.st_ino)
            if start_at_end:
                self.offset = st.st_size
        except OSError:
            pass

    def read(self, tag=None, extra_tags=(), tag_prefixes=()):
        try:
            with open(self.path, "rb") as fh:
                st = os.fstat(fh.fileno())
                ident_now = (st.st_dev, st.st_ino)
                if self.ident is not None and ident_now != self.ident:
                    self.offset = 0
                elif st.st_size < self.offset:
                    self.offset = 0
                if st.st_size <= self.offset:
                    self.ident = ident_now
                    return []
                fh.seek(self.offset)
                data = fh.read()
        except OSError:
            return []
        cut = data.rfind(b"\n")
        if cut < 0:
            return []
        self.offset += cut + 1
        self.ident = ident_now
        text = data[:cut + 1].decode("utf-8", "replace")
        out = []
        extra = set(extra_tags or ())
        prefixes = tuple(tag_prefixes or ())
        for line in text.splitlines():
            if tag is None:
                ev = parse_beacon_line(line)
            elif extra or prefixes:
                ev = parse_beacon_line(line)
                if ev is not None:
                    et = ev.get("tag") or ""
                    if (et != tag and et not in extra
                            and not any(et.startswith(p) for p in prefixes)):
                        ev = None
            else:
                ev = parse_beacon_line(line, tag)
            if ev is not None and ev.get("stage"):
                out.append(ev)
        return out


class ProbeWatch(object):
    """Per-probe progress/early-death tracker (event-driven, no full scans)."""

    def __init__(self, tag, start, early_death_s=15.0):
        self.tag = tag
        self.start = float(start)
        self.early_death_s = float(early_death_s)
        self.s1built_at = None
        self.saw_setup = False
        self.saw_probe_d = False
        self.probe_d = None
        self.done_nofake = False
        self.saw_nofake = False
        self.stages = []

    def ingest(self, events, now):
        for ev in events or []:
            st = ev.get("stage") or ""
            self.stages.append(st)
            p = ev.get("payload") or {}
            if st == "probeD":
                self.saw_probe_d = True
                if "D" in p:
                    self.probe_d = str(p.get("D", ""))
                elif self.probe_d is None:
                    self.probe_d = ""
            elif st == "s1built":
                if self.s1built_at is None:
                    self.s1built_at = float(now)
            elif st == "setup":
                self.saw_setup = True
            elif st == "nofake":
                self.saw_nofake = True
            elif st == "done" and "no-fake" in (ev.get("text") or ""):
                self.done_nofake = True
        return self.summary(now)

    def summary(self, now):
        dead = False
        reason = ""
        if (self.s1built_at is not None and not self.saw_setup
                and float(now) - self.s1built_at >= self.early_death_s):
            dead, reason = True, "early-death:s1built-no-setup"
        elif self.done_nofake or self.saw_nofake:
            dead, reason = True, "nofake"
        return {"tag": self.tag, "probeD": self.probe_d,
                "seen": self.saw_probe_d, "saw_setup": self.saw_setup,
                "s1built": self.s1built_at is not None,
                "dead": dead, "reason": reason,
                "stages": list(self.stages)}


def _ts_epoch(stamp):
    if not stamp:
        return None
    try:
        return calendar.timegm(time.strptime(stamp[:19],
                                             "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return None


_ACTIVE_TAIL_BYTES = 512 * 1024


def _recent_tag_items_from_file(path, now, window_s, since=None):
    out = []
    try:
        st = os.stat(path)
        start = max(0, st.st_size - _ACTIVE_TAIL_BYTES)
        with open(path, "rb") as fh:
            if start > 0:
                fh.seek(start - 1)
                if fh.read(1) != b"\n":
                    # Seeking into a multi-MB log can land in the middle of
                    # a row; discard the truncated prefix so an untimestamped
                    # fragment is never mistaken for an unconditionally
                    # active tag.
                    fh.readline()
                else:
                    fh.seek(start)
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return out
    pat = re.compile(r"/beacon/([A-Za-z0-9_.-]+?)(?:%2F|/)")
    for line in data.splitlines():
        tag = None
        ts = None
        if line.lstrip().startswith("{"):
            try:
                row = json.loads(line)
                # kind=fq is clean-start epoch bookkeeping, not page/tag
                # activity; counting it makes every FQ tag look active for
                # active_window_s and livelocks DUPLICATE_TAG.
                if str(row.get("kind") or "") == "fq":
                    continue
                tag = row.get("tag") or ""
                ts = _ts_epoch(row.get("ts") or "")
            except ValueError:
                pass
        else:
            m = pat.search(line)
            if m:
                tag = m.group(1)
            fm = re.match(
                r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)",
                line)
            if fm:
                ts = _ts_epoch(fm.group(1))
        # A tag is only active if the row carries a parseable timestamp inside
        # the window.  Untimestamped/truncated rows cannot establish recency.
        # Shared glue beacons (tag `nc`) are not a competing page.
        if (tag and tag not in GLOBAL_BEACON_TAGS
                and ts is not None and (now - ts) <= window_s
                and (since is None or ts >= float(since))):
            out.append((tag, ts))
    return out


def _recent_tags_from_file(path, now, window_s):
    return [t for t, _ts in _recent_tag_items_from_file(path, now, window_s)]


def active_tag_times(data_dir, now=None, window_s=1800.0, since=None):
    """Tag -> latest in-window activity epoch (stale-tab / duplicate guard).

    When `since` is set (the pass's verified FQ epoch), activity from before
    that clean-start boundary is stale residue, not a competing active page;
    a restored old tab that beacons after the epoch still counts.
    """
    now = time.time() if now is None else float(now)
    times = {}
    for name in ("beacons.log", "w18-events.jsonl"):
        for t, ts in _recent_tag_items_from_file(
                os.path.join(data_dir, name), now, window_s, since=since):
            if t not in times or ts > times[t]:
                times[t] = ts
    return times


def active_tags(data_dir, now=None, window_s=1800.0, since=None):
    """Tags with recent beacon/event activity (stale-tab / duplicate guard)."""
    return sorted(active_tag_times(data_dir, now=now, window_s=window_s,
                                   since=since))


# ---------------------------------------------------------------- runner
async def _stop_child(p, grace=STOP_GRACE_S):
    """SIGINT, bounded wait, SIGKILL -- the nc8x.sh cleanup of one probe pwn."""
    try:
        if p.returncode is not None:
            return
    except AttributeError:
        return
    try:
        p.send_signal(signal.SIGINT)
    except (ProcessLookupError, OSError):
        return
    try:
        await asyncio.wait_for(p.wait(), grace)
    except asyncio.TimeoutError:
        try:
            p.kill()
        except ProcessLookupError:
            pass
        try:
            await p.wait()
        except Exception:
            pass


def _copy_run_dir(src, dst):
    if not os.path.isdir(src) or os.path.exists(dst):
        return False
    try:
        shutil.copytree(src, dst)
        return True
    except OSError:
        return False


async def run_probe(cfg, sink, alloc, extra=None, timeout=DEFAULT_TIMEOUT_S,
                    boot_expect="", evidence_root=None, sleep=asyncio.sleep,
                    pwn_argv=None, early_death_s=15.0, now_fn=time.time,
                    poll_s=PROBE_POLL_S):
    """One probe roll with a fresh tag; returns {tag, prefix, rc, d, verdict}.

    The pwn is launched detached from this process (its own `./pwn --rolls 1
    --prefix <pfx>`), polled for the probeD beacon, and stopped the moment
    the beacon lands (or the timeout / exit ends it).  The run dir is copied
    to the bootgate evidence dir before anything can rotate it.
    """
    prefix = alloc.alloc(PROBE_TAG_BASE)
    tag = prefix + "a"
    alloc.note_used(prefix)
    ev = os.path.join(evidence_root or _reroll.bootgate_dir(cfg), tag)
    try:
        os.makedirs(ev, exist_ok=True)
    except OSError:
        pass
    rigout = os.path.join(ev, "pwn.out")
    plog = os.path.join(ev, "probe.log")
    levers = extra or probe_extra()
    argv = pwn_argv or [os.path.join(cfg.root, "pwn"), "--rolls", "1",
                        "--prefix", prefix, "--utc"]
    env = dict(os.environ)
    env["W18_UDID"] = cfg.udid
    env["W18_SUP"] = "0"
    env["W18_EXTRA"] = _stream.strip_retry_param(levers)
    # Preflight/full-roll mode parity: the probe child must use the same
    # automation setting as the parent (never silently default to ON).
    if hasattr(cfg, "w18_automation"):
        env["W18_AUTOMATION"] = "1" if cfg.w18_automation else "0"
    if boot_expect:
        env["W18_BOOT_EXPECT"] = boot_expect

    def note(msg):
        try:
            with open(plog, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (_stream.stamp(), msg))
        except OSError:
            pass

    note("PROBE tag=%s start boot=%s extra=%s cmd=%s"
         % (tag, boot_expect or "?", levers, " ".join(argv)))
    sink.emit("BOOT", "PROBE tag=%s start (boot=%s)" % (tag, boot_expect or "?"), 0)
    t0 = now_fn()
    out_fh = open(rigout, "wb")
    try:
        p = await asyncio.create_subprocess_exec(
            *argv, env=env, stdout=out_fh, stderr=asyncio.subprocess.STDOUT)
    except OSError as exc:
        out_fh.close()
        sink.emit("ERR", "PROBE tag=%s could not start: %r" % (tag, exc), 0)
        note("PROBE start failed: %r" % (exc,))
        try:
            _reroll.BootLedger(cfg.state).append_probe(tag, boot_expect, "",
                                                       "UNKNOWN")
        except OSError:
            pass
        return {"tag": tag, "prefix": prefix, "rc": 127, "d": "",
                "verdict": "UNKNOWN", "boot": boot_expect, "levers": levers}
    seen = False
    tail = BeaconTail(_beacon_file(cfg.data), start_at_end=True)
    watch = ProbeWatch(tag, t0, early_death_s=early_death_s)
    try:
        while True:
            await sleep(poll_s)
            watch.ingest(tail.read(tag), now_fn())
            if watch.saw_probe_d:
                seen = True
                note("PROBE probeD seen -> stopping pwn pid=%s" % p.pid)
                sink.emit("BOOT", "PROBE probeD seen tag=%s -> stopping pwn"
                          % tag, 0)
                await _stop_child(p)
                break
            if watch.summary(now_fn())["dead"]:
                note("PROBE early-death %s -> stopping pwn pid=%s"
                     % (watch.summary(now_fn())["reason"], p.pid))
                sink.emit("WARN", "PROBE early-death tag=%s (%s) -> stopping "
                          "pwn" % (tag, watch.summary(now_fn())["reason"]), 0)
                await _stop_child(p)
                break
            if p.returncode is not None:
                break
            if now_fn() - t0 >= timeout:
                note("PROBE timeout %.0fs -> stopping pwn pid=%s"
                     % (timeout, p.pid))
                sink.emit("WARN", "PROBE timeout %.0fs tag=%s -> stopping pwn"
                          % (timeout, tag), 0)
                await _stop_child(p)
                break
        try:
            rc = await p.wait()
        except Exception:
            rc = -1
    finally:
        out_fh.close()
    d = watch.probe_d
    if d is None:
        d = find_probe_d(_beacon_file(cfg.data), tag)
    d = "" if d is None else d
    v = verdict(d)
    _copy_run_dir(os.path.join(cfg.data, "runs", tag),
                  os.path.join(ev, "run"))
    note("PROBE tag=%s rc=%s D=%s verdict=%s seen=%s"
         % (tag, rc, d or "none", v, seen))
    try:
        _reroll.BootLedger(cfg.state).append_probe(
            tag, boot_expect, d or "none", v)
    except OSError:
        pass
    sink.emit("BOOT", "PROBE tag=%s rc=%s D=%s verdict=%s"
              % (tag, rc, d or "none", v), 0)
    return {"tag": tag, "prefix": prefix, "rc": rc, "d": d,
            "verdict": v, "boot": boot_expect, "levers": levers}


def attach_url(base, tag, levers):
    """Canonical short attach URL: <base>/r/<tag>?<levers>."""
    b = (base or "").rstrip("/")
    q = (levers or "").strip("&")
    return "%s/r/%s%s" % (b, tag, ("?" + q) if q else "")


async def run_probe_attach(cfg, sink, alloc, extra=None,
                           timeout=DEFAULT_TIMEOUT_S, boot_expect="",
                           evidence_root=None, sleep=asyncio.sleep,
                           attach_base=None, bk=None, early_death_s=15.0,
                           now_fn=time.time, poll_s=PROBE_POLL_S):
    """One probe against an ALREADY-RUNNING server (no child, no bind).

    Uses the checked-in backend's HID open path (`bk_open_url`, retries,
    colon-safe typing, first-beacon verification) and the incremental
    BeaconTail; early death (`s1built` without `setup`, nofake) stops the
    probe immediately instead of waiting out the timeout.
    """
    prefix = alloc.alloc(PROBE_TAG_BASE)
    tag = prefix + "a"
    alloc.note_used(prefix)
    ev = os.path.join(evidence_root or _reroll.bootgate_dir(cfg), tag)
    try:
        os.makedirs(ev, exist_ok=True)
    except OSError:
        pass
    plog = os.path.join(ev, "probe.log")
    levers = _stream.strip_retry_param(extra or probe_extra())
    base = (attach_base or getattr(cfg, "attach_server", None)
            or getattr(cfg, "base_url", None)
            or os.environ.get("W18_BASE_URL") or "").strip()
    if not base:
        sink.emit("ERR", "PROBE attach requires --attach-server/W18_BASE_URL", 0)
        return {"tag": tag, "prefix": prefix, "rc": 2, "d": "",
                "verdict": "UNKNOWN", "boot": boot_expect, "levers": levers,
                "mode": "attach", "reason": "attach-required"}
    url = attach_url(base, tag, levers)

    def note(msg):
        try:
            with open(plog, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (_stream.stamp(), msg))
        except OSError:
            pass

    note("PROBE attach tag=%s url=%s boot=%s" % (tag, url, boot_expect or "?"))
    sink.emit("BOOT", "PROBE attach tag=%s start (boot=%s)"
              % (tag, boot_expect or "?"), 0)
    if bk is None:
        import pwn_backend_air
        bk = pwn_backend_air.AirBackend(cfg, sink)
    # Held page guard before any FQ/tap/tab/nav.
    marker_path = os.path.join(cfg.data, "state", "recovery-HOLD-OK.json")
    if os.path.exists(marker_path):
        hint = ("clear it explicitly after operator approval with: "
                "./pwn recover --clear-hold")
        note("PROBE attach refused: valid hold marker exists; %s" % hint)
        sink.emit("WARN", "PROBE attach refused: valid hold marker exists; "
                  "%s" % hint, 0)
        try:
            _reroll.BootLedger(cfg.state).append_probe(
                tag, boot_expect, "none", "UNKNOWN")
        except OSError:
            pass
        return {"tag": tag, "prefix": prefix, "rc": 2, "d": "",
                "verdict": "UNKNOWN", "boot": boot_expect, "levers": levers,
                "mode": "attach", "reason": "hold-marker",
                "opened": {"ok": False, "verdict": "HOLD_REFUSED"}}
    # Same recovery transaction shape as a pass: verified clean_start ->
    # epoch -> open -> verify.  Probes get their own tag/epoch.
    clean = None
    if hasattr(bk, "bk_clean_start"):
        try:
            clean = await bk.bk_clean_start(tag, ev)
        except Exception as exc:
            clean = {"ok": False, "verified": False, "verdict": "FQ_FAIL",
                     "detail": repr(exc)[:160]}
    if (not isinstance(clean, dict) or not clean.get("verified")
            or not clean.get("ok", True) or clean.get("epoch") is None):
        verd = ((clean or {}).get("verdict")
                if isinstance(clean, dict) else "FQ_UNVERIFIED")
        reason = "hold-marker" if verd == "HOLD_REFUSED" else "fq-unverified"
        note("PROBE attach clean-start rejected: %s %s"
             % (verd or "FQ_UNVERIFIED",
                (clean or {}).get("detail") if isinstance(clean, dict) else ""))
        try:
            _reroll.BootLedger(cfg.state).append_probe(
                tag, boot_expect, "none", "UNKNOWN")
        except OSError:
            pass
        return {"tag": tag, "prefix": prefix, "rc": 127, "d": "",
                "verdict": "UNKNOWN", "boot": boot_expect, "levers": levers,
                "mode": "attach", "reason": reason,
                "clean_start": clean if isinstance(clean, dict) else {},
                "opened": {"ok": False, "verdict": verd or "FQ_UNVERIFIED"}}
    if not clean.get("fq_published"):
        try:
            _server.publish_fq_event(
                cfg.data, tag, clean.get("epoch"),
                safari_pids=clean.get("safari_pids") or [],
                webcontent_pids=clean.get("webcontent_pids") or [],
                verified=True, now=now_fn(), source="probe_clean_start")
        except Exception:
            pass
    tail = BeaconTail(_beacon_file(cfg.data), start_at_end=True)
    watch = ProbeWatch(tag, now_fn(), early_death_s=early_death_s)
    opened = {"ok": False, "detail": "no backend"}
    try:
        opened = await bk.bk_open_url(url, run=ev)
    except Exception as exc:
        opened = {"ok": False, "detail": repr(exc)[:160]}
    reason = ""
    ov = str((opened or {}).get("verdict") or "").upper()
    open_ok = bool(isinstance(opened, dict) and opened.get("ok")
                   and not opened.get("fq_required")
                   and (not ov or ov in ("VERIFIED", "OK"))
                   and opened.get("verified", True) is not False)
    if not open_ok:
        reason = (ov if ov.startswith(("NAV_", "HOLD_", "FQ_"))
                  else "HID_FAIL")
        note("PROBE attach open failed: %s %s"
             % (reason, (opened or {}).get("detail") or ""))
    else:
        t0 = now_fn()
        while True:
            await sleep(poll_s)
            prog = watch.ingest(tail.read(tag), now_fn())
            if prog["seen"]:
                break
            if prog["dead"]:
                reason = prog["reason"]
                note("PROBE attach early-death %s" % reason)
                break
            if now_fn() - t0 >= timeout:
                reason = "timeout"
                break
    d = watch.probe_d
    if d is None:
        d = ""
    d = str(d)
    v = verdict(d)
    _copy_run_dir(os.path.join(cfg.data, "runs", tag),
                  os.path.join(ev, "run"))
    note("PROBE attach tag=%s D=%s verdict=%s reason=%s"
         % (tag, d or "none", v, reason or "ok"))
    try:
        _reroll.BootLedger(cfg.state).append_probe(tag, boot_expect,
                                                   d or "none", v)
    except OSError:
        pass
    sink.emit("BOOT", "PROBE attach tag=%s D=%s verdict=%s%s"
              % (tag, d or "none", v, (" (" + reason + ")") if reason else ""),
              0)
    return {"tag": tag, "prefix": prefix, "rc": 0 if open_ok else 127,
            "d": d, "verdict": v, "boot": boot_expect, "levers": levers,
            "mode": "attach", "reason": reason, "opened": opened,
            "epoch": clean.get("epoch"), "clean_start": clean,
            "verified_fq": True}


async def run_gate(cfg, sink, max_probes=DEFAULT_MAX_PROBES,
                   timeout=DEFAULT_TIMEOUT_S, reroll=False, reroll_max=None,
                   unlock=False, seed=None, base_extra=None, fallback="stop",
                   lock_good=True, alloc=None, bk=None, probe_fn=None,
                   reroll_fn=None, rebind_fn=None,
                   confirm_probes=DEFAULT_CONFIRM_PROBES,
                   confirm_bad=DEFAULT_CONFIRM_BAD,
                   settle=GATE_SETTLE_S, sleep=asyncio.sleep,
                   attach_base=None, early_death_s=15.0, now_fn=time.time,
                   stop_on_bad=False):
    """The preflight gate: probe -> (reroll iPhone if bad) -> fresh tag.

    A GOOD draw is only trusted after `confirm_probes` consecutive GOOD probes
    on the same boot (default 2, `settle` seconds apart): the post-boot clock
    sync re-rolls kern.boottime, so a single GOOD can flip bad.  Only a
    confirmed BAD-DRAW may reroll the iPhone; UNKNOWN is a no-draw/network
    result and is reprobed on the same boot (never a reboot).  A BAD-DRAW
    under a matching GOOD boot lock is a lock-conflict: unstable, same-boot
    reprobe only, and it does not increment the reroll counter.  A gate that
    finishes BAD-DRAW on a boot carrying a matching GOOD lock invalidates
    that lock to mode="degraded" (the good draw is no longer empirically
    true); it never reboots on its own.  A single probeD D=0 can be a
    landing/feng-shui miss (false BAD), so BAD-DRAW is also confirmed:
    `confirm_bad` BAD-DRAW probes since the last GOOD on the same boot
    (default 2) are required before rerolling or degrading the lock.  Mixed
    BAD/GOOD keeps probing the same boot; UNKNOWN reprobes same boot and
    does not erase BAD evidence; budget exhaustion without a confirmed
    verdict returns UNCONFIRMED (never reboot/degrade).  `stop_on_bad=True`
    is a compatibility alias for confirm_bad=1.  `confirm_probes=1` is the
    old single-GOOD lock behavior.

    `reroll_max=0` means unbounded rerolls: the per-boot probe budget
    (`max_probes`) resets after every successful reroll that actually moves
    to a new boot, so the gate keeps rebooting the iPhone across boots until
    a confirmed GOOD draw.  `reroll_max=None` keeps the bounded default
    (`max_probes`) for compatibility; explicit `reroll_max=N` stays bounded.
    A failed reroll does not reset the budget (no tight same-boot spin), and
    UNKNOWN / lock-conflict remain bounded to `max_probes` on one boot.
    After a successful reroll, `rebind_fn` (if provided) is awaited to stop
    the old listener and rebuild the host/TLS/origin for the new USB
    link-local IP; its returned base replaces `attach_base` for subsequent
    probes.  A rebind failure/None is logged and keeps the old base (the
    next probe fails closed as UNKNOWN; no host/device action).

    Returns {verdict, d, tag, boot, history, rerolls, reroll_max,
    unbounded_reroll, confirms, unstable, lock_conflict, boot_undecided,
    reason, locked, lock_path, stop, fallback}.
    `stop` is True when the gate ended with no confirmed GOOD draw and
    fallback == "stop" (the caller exits 6).
    """
    alloc = alloc or TagAllocator(cfg.data, seed)
    reroll_fn = reroll_fn or _reroll.reroll_once
    if reroll_max is None:
        reroll_max = max_probes
    reroll_max = int(reroll_max)
    if reroll_max < 0:
        reroll_max = int(max_probes)
    unbounded_reroll = (reroll_max == 0)
    if bk is None:
        import pwn_backend_air
        bk = pwn_backend_air.AirBackend(cfg, sink)
    if probe_fn is None:
        if attach_base:
            async def probe_fn(c, s, a, **kw):
                return await run_probe_attach(
                    c, s, a, attach_base=attach_base, bk=bk,
                    early_death_s=early_death_s, now_fn=now_fn, sleep=sleep,
                    **kw)
        else:
            probe_fn = run_probe
    lock = _reroll.BootLock(_reroll.lock_path(cfg))
    levers = probe_extra(base_extra)
    confirm = max(1, int(confirm_probes or 1))
    confirm_bad = max(1, int(confirm_bad or 1))
    if stop_on_bad:
        confirm_bad = 1
    history = []
    streak = []                 # the consecutive GOOD probe rows (boot/tag/D)
    bad_streak = []             # BAD-DRAW rows since last GOOD on this boot
    unstable = False
    verdict_ = "UNKNOWN"
    d = ""
    tag = ""
    boot = ""
    cycle_boot = ""
    k = 0
    rerolls = 0
    locked = False
    lock_conflict = False
    lock_conflict_logged = False
    while k < max_probes:
        k += 1
        boot = await _reroll._boot_id(bk)
        if cycle_boot and boot and boot != cycle_boot:
            sink.emit("BOOT", "DRAW-BOOT MOVED %s -> %s: probe streaks reset"
                      % (cycle_boot, boot), 0)
            streak = []
            bad_streak = []
        if boot:
            cycle_boot = boot
        res = await probe_fn(cfg, sink, alloc, extra=levers,
                             timeout=timeout, boot_expect=boot)
        history.append(res)
        verdict_ = res.get("verdict", "UNKNOWN")
        d = res.get("d", "")
        tag = res.get("tag", "")
        lj = lock.read()
        lock_matches_boot = bool(
            lj.get("mode") == "good" and lj.get("session")
            and boot and lj.get("session") == boot)
        if verdict_ == "GOOD":
            bad_streak = []
            if streak:
                prev_boot = streak[-1].get("boot") or ""
                if boot and prev_boot and boot != prev_boot:
                    # The boot moved between confirm probes: the earlier GOOD
                    # belongs to another draw, so the chain restarts here.
                    sink.emit("BOOT", "DRAW-BOOT MOVED %s -> %s: confirm chain "
                              "restarts" % (prev_boot, boot), 0)
                    streak = []
            streak.append({"tag": tag, "d": d, "boot": boot})
        else:
            if streak:
                unstable = True
                sink.emit("WARN", "DRAW-UNSTABLE: GOOD %s then %s %s -- "
                          "not locking, the reroll loop continues"
                          % ("/".join(x["d"] or "?" for x in streak),
                             verdict_, d or "none"), 0)
            streak = []
        sink.emit("BOOT", "PREFLIGHT attempt=%d/%d tag=%s verdict=%s D=%s "
                  "boot=%s confirm=%d/%d bad=%d/%d"
                  % (k, max_probes, tag, verdict_, d or "none", boot or "?",
                     len(streak), confirm, len(bad_streak), confirm_bad), 0)
        if verdict_ == "GOOD" and len(streak) >= confirm:
            # Read the boot again: the lock must name the boot the GOOD draw
            # belongs to (a reboot during the probes would have moved it).
            boot = (await _reroll._boot_id(bk)) or boot
            if lock_good:
                locked = bool(lock.write(
                    session=boot, draw=d,
                    evidence=[x["tag"] for x in streak]))
            sink.emit("BOOT", "PREFLIGHT GOOD tag=%s D=%s boot=%s -- %s"
                      % (tag, d, boot or "?",
                         "LOCKED" if locked else
                         ("not locked" if not lock_good else "LOCK FAILED")), 0)
            break
        if verdict_ == "GOOD":
            # One GOOD is not enough.  Settle (the clock sync re-rolls the
            # draw right after a boot) and probe again on this same boot.
            if k < max_probes:
                sink.emit("BOOT", "CONFIRM %d/%d D=%s: settle %.0fs, then "
                          "re-probe" % (len(streak), confirm, d or "none",
                                        settle), 0)
                await sleep(settle)
                continue
            unstable = True
            verdict_ = "UNCONFIRMED"
            sink.emit("WARN", "DRAW-UNCONFIRMED: GOOD D=%s needs %d "
                      "consecutive probes but --max %d ran out"
                      % (d or "none", confirm, max_probes), 0)
            break
        if verdict_ == "UNKNOWN":
            if k < max_probes:
                sink.emit("WARN", "PROBE UNKNOWN (no probeD): same-boot "
                          "reprobe, no reboot", 0)
                continue
            break
        if verdict_ == "BAD-DRAW":
            bad_streak.append({"tag": tag, "d": d, "boot": boot})
            if len(bad_streak) < confirm_bad:
                if k < max_probes:
                    sink.emit("WARN", "BAD-TOLERATED: BAD-DRAW D=%s %d/%d "
                              "(boot=%s) -- same-boot re-probe, no reboot"
                              % (d or "none", len(bad_streak), confirm_bad,
                                 boot or "?"), 0)
                    continue
                unstable = True
                verdict_ = "UNCONFIRMED"
                sink.emit("WARN", "DRAW-UNCONFIRMED: BAD-DRAW D=%s needs %d "
                          "BAD probes but --max %d ran out -- no reboot, "
                          "no degrade" % (d or "none", confirm_bad,
                                          max_probes), 0)
                break
            if lock_matches_boot:
                lock_conflict = True
                unstable = True
                if not lock_conflict_logged:
                    lock_conflict_logged = True
                    sink.emit("WARN", "LOCK-CONFLICT: BAD-DRAW D=%s x%d under "
                              "matching GOOD lock boot=%s (locked draw=%s) -- "
                              "same-boot re-probe only, no reboot, rerolls "
                              "unchanged"
                              % (d or "none", len(bad_streak), boot,
                                 lj.get("draw") or "?"), 0)
                sink.emit("WARN", "REROLL refused (no reboot): BAD-DRAW "
                          "D=%s x%d under matching GOOD lock boot=%s"
                          % (d or "0x0", len(bad_streak), boot or "?"), 0)
                break
            if stop_on_bad:
                break
        can_reroll = reroll and (
            unbounded_reroll or (rerolls < reroll_max and k < max_probes))
        if verdict_ == "BAD-DRAW" and can_reroll:
            limit_s = "unbounded" if unbounded_reroll else str(reroll_max)
            sink.emit("BOOT", "BAD-DRAW detected D=%s boot=%s -> REROLL "
                      "iPhone only (attempt %d/%s)"
                      % (d or "0x0", boot or "?", rerolls + 1, limit_s), 0)
            sink.emit("BOOT", "REROLL after %s (iPhone only)" % verdict_, 0)
            try:
                r = await reroll_fn(cfg, sink, bk=bk, unlock=unlock)
            except Exception as exc:      # a reboot that fails is not a hang
                r = {"ok": False, "reason": repr(exc)}
            if not r.get("ok") and "locked GOOD" in str(r.get("reason", "")):
                lock_conflict = True
                unstable = True
                if not lock_conflict_logged:
                    lock_conflict_logged = True
                    sink.emit("WARN", "LOCK-CONFLICT: BAD-DRAW under matching "
                              "GOOD lock (%s) -- same-boot reprobe only, no "
                              "reboot, rerolls unchanged"
                              % r.get("reason", ""), 0)
                continue
            rerolls += 1
            sink.emit("BOOT", "REROLL %d/%s after %s (iPhone only)"
                      % (rerolls, limit_s, verdict_), 0)
            if not r.get("ok"):
                sink.emit("WARN", "REROLL failed: %s"
                          % r.get("reason", "unknown"), 0)
            else:
                old_boot = boot
                new_boot = str(r.get("new") or "")
                if not new_boot:
                    new_boot = await _reroll._boot_id(bk)
                if new_boot and old_boot and new_boot != old_boot:
                    sink.emit("BOOT", "BOOT new=%s old=%s after REROLL %d "
                              "-> re-probe" % (new_boot, old_boot, rerolls), 0)
                    streak = []
                    bad_streak = []
                    if unbounded_reroll:
                        k = 0
                elif new_boot and old_boot and new_boot == old_boot:
                    sink.emit("WARN", "REROLL reported ok but boot unchanged "
                              "%s -- per-boot budget not reset" % old_boot, 0)
                if rebind_fn is not None:
                    old_base = attach_base
                    try:
                        new_base = await rebind_fn()
                    except Exception as exc:   # keep old base, fail closed
                        new_base = None
                        sink.emit("WARN", "REBIND failed after REROLL %d: %r"
                                  % (rerolls, exc), 0)
                    if new_base is None:
                        sink.emit("WARN", "REBIND unavailable after REROLL %d "
                                  "-- keeping attach_base %s"
                                  % (rerolls, old_base or "?"), 0)
                    else:
                        new_base = str(new_base).strip().rstrip("/")
                        if not new_base:
                            sink.emit("WARN", "REBIND returned empty base "
                                      "after REROLL %d -- keeping %s"
                                      % (rerolls, old_base or "?"), 0)
                        else:
                            attach_base = new_base
                            sink.emit("SERVER", "REBIND attach_base %s -> %s "
                                      "after REROLL %d (next probe uses new "
                                      "host)" % (old_base or "?", attach_base,
                                                 rerolls), 0)
        elif verdict_ == "BAD-DRAW":
            break
    lock_invalidated = False
    if (verdict_ == "BAD-DRAW" and lock_good
            and len(bad_streak) >= confirm_bad):
        lj = lock.read()
        if (lj.get("mode") == "good" and lj.get("session")
                and boot and lj.get("session") == boot):
            lock_conflict = True
            unstable = True
            lock_invalidated = bool(lock.write(
                session=boot, draw=d or "0x0",
                evidence=[h.get("tag") for h in history if h.get("tag")],
                mode="degraded", reason="re-observed BAD-DRAW"))
            sink.emit("WARN", "LOCK-INVALIDATED boot=%s -> degraded after "
                      "BAD-DRAW D=%s (no reboot)"
                      % (boot, d or "none"), 0)
    if verdict_ != "GOOD":
        if verdict_ == "UNKNOWN":
            if fallback == "stop":
                sink.emit("WARN", "PREFLIGHT boot-undecided: no probeD after "
                          "%d probes (boot=%s) -- no reboot"
                          % (k, boot or "?"), 0)
            else:
                sink.emit("WARN", "PREFLIGHT fallback=roll: boot-undecided "
                          "(no probeD) -- proceeding WITHOUT a good draw", 0)
        elif fallback == "stop":
            sink.emit("WARN", "PREFLIGHT STOP: no good draw after %d probes "
                      "(boot=%s)" % (k, boot or "?"), 0)
        else:
            sink.emit("WARN", "PREFLIGHT fallback=roll: proceeding WITHOUT a "
                      "good draw", 0)
    reason = ""
    if verdict_ == "GOOD":
        reason = ""
    elif lock_conflict:
        reason = "lock-conflict"
    elif verdict_ == "UNKNOWN":
        reason = "boot-undecided"
    return {"verdict": verdict_, "d": d, "tag": tag, "boot": boot,
            "history": history, "rerolls": rerolls,
            "reroll_max": reroll_max,
            "unbounded_reroll": unbounded_reroll,
            "confirms": [x["d"] for x in streak] if verdict_ == "GOOD" else [],
            "confirm_probes": confirm,
            "confirm_bad": confirm_bad,
            "bad_confirms": ([x.get("tag") for x in bad_streak]
                             if verdict_ == "BAD-DRAW" else []),
            "unstable": unstable,
            "lock_conflict": lock_conflict,
            "boot_undecided": verdict_ == "UNKNOWN",
            "reason": reason,
            "locked": locked,
            "lock_path": _reroll.lock_path(cfg),
            "lock_invalidated": lock_invalidated,
            "boot_degraded": verdict_ == "BAD-DRAW",
            "stop": bool(verdict_ != "GOOD" and fallback == "stop"),
            "fallback": fallback,
            "attach_base": attach_base or ""}
