#!/usr/bin/env python3
"""visualizer.py — replay and visualise beacon logs in a TUI.

Reads the raw beacon stream (server beacons.log, a pwn run.log carrying BEACON
lines, a vphone raw /beacon/... log, decoded/flattened logs, or a live stream),
groups frame beacons (gqb1b3, nc23ab3, ...) under their parent roll tag, and
replays the timestamps with a heap-centric dashboard:

  * chain pipeline: boot -> leak -> b1/b2/b3 -> spray stages -> D/final
  * 416-byte TZone geometry around the leaked R target
  * known pointer fields from every dump (leak, stage/*, bigfill, final)
  * pool prewarm + per-stage allocation/free counts
  * live event stream with pause/step/seek/scroll/speed/tag/loop controls

Standalone:  ./visualizer.py [options] <beacon-log>
Live follow: ./visualizer.py --follow <beacon-log>
As a module: import visualizer; visualizer.replay(path, tag=..., ...)
             import visualizer; visualizer.replay_live(path, tag=...)

It is read-only and depends only on the Python standard library (curses).
"""

from __future__ import annotations

import argparse
import bisect
import collections
import curses
import datetime as _dt
import json
import locale
import math
import os
import re
import sys
import textwrap
import time
import urllib.parse
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# constants / small utilities

KNOWN_STAGES = ["dbfree", "uc1", "uc2", "pe", "ae", "btn", "trans", "fill"]
STAGE_SHORT = {
    "dbfree": "dbfree", "uc1": "uc1", "uc2": "uc2", "pe": "pe",
    "ae": "ae", "btn": "btn", "trans": "trans", "fill": "fill",
}
STAGE_OPS = {
    "dbfree": "RenderButton frees",
    "uc1": "fresh Resolvers",
    "uc2": "unshare flush",
    "pe": "PE carriers",
    "ae": "AE carriers",
    "btn": "buttons",
    "trans": "transitions",
    "fill": "fill Resolvers",
}
TOUCH_FIELDS = [
    "identifier", "clientX", "clientY", "pageX", "pageY", "screenX",
    "screenY", "radiusX", "radiusY", "rotationAngle", "force",
    "altitudeAngle", "azimuthAngle",
]
FIELD_ORDER = [
    "screenX", "clientX", "clientY", "pageY", "pageX", "screenY",
    "radiusY", "radiusX", "rotationAngle", "altitudeAngle", "azimuthAngle",
    "force", "identifier",
]
CHUNK = 416  # Style::Resolver / RenderButton 416-byte TZone sizeClass
PAGE = 0x4000  # 16 KiB geometry window used by the schematic slot strip

ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")
CLOCK_RE = re.compile(r"\[?(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\]?")
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
BLOCKS = " ▏▎▍▌▋▊▉█"
BARS = "▁▂▃▄▅▆▇█"


def now_iso(ts):
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    s = text.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return _dt.datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def clock_seconds(m):
    h, mi, sec = int(m.group(1)), int(m.group(2)), int(m.group(3))
    frac = m.group(4)
    return h * 3600 + mi * 60 + sec + (float("0." + frac) if frac else 0.0)


def fmt_dur(sec, tenths=True):
    sec = max(0.0, float(sec or 0.0))
    if tenths:
        total_tenths = int(round(sec * 10))
        m, s = divmod(total_tenths, 600)
        return f"{m:02d}:{s // 10:02d}.{s % 10}"
    total = int(sec)
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def fmt_pct(num, den):
    if not den:
        return " 0%"
    return f"{int(round(100.0 * num / den)):3d}%"


def fmt_hex(v, pad=0):
    if v is None:
        return "-"
    return "0x%0*x" % (pad, v) if pad else "0x%x" % v


def hexint(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip().lower()
    if not s:
        return None
    if s.startswith("0x"):
        s = s[2:]
    if not s or any(c not in "0123456789abcdef" for c in s):
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None


def is_pointer_like(v):
    # same rule as the page's ptrFields(): top 32 bits are 0 or 1, low part
    # is above 16 MiB.  Doubles / float32 garbage fall outside this window.
    return v is not None and 0x01000000 <= v < 0x200000000


def fit_text(s, width):
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width == 1:
        return s[:1]
    return s[: width - 1] + "…"


def wrap_plain(text, width):
    if width <= 0:
        return []
    return textwrap.wrap(text, width=width, break_long_words=True,
                         break_on_hyphens=False) or [""]


# ---------------------------------------------------------------------------
# parsing

def salvage_json(text):
    """Best-effort extraction from a JSON payload truncated by the page beacon."""
    d = {}
    pat = re.compile(
        r'"([^"\\]+)"\s*:\s*("(?:[^"\\]|\\.)*"|true|false|null|'
        r'-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)')
    for m in pat.finditer(text):
        k, raw = m.group(1), m.group(2)
        try:
            val = json.loads(raw)
        except Exception:
            val = raw.strip('"')
        if k != "ua":
            d[k] = val
    if d:
        d["_truncated"] = True
        d["_raw"] = text
    return d


def _split_flat_tokens(text):
    tokens, cur = [], []
    depth = 0
    quote = None
    esc = False
    for ch in text:
        if quote:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "{[(":
            depth += 1
            cur.append(ch)
        elif ch in "}])":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch.isspace() and depth == 0:
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        tokens.append("".join(cur))
    return tokens


def _parse_scalar(raw):
    raw = raw.strip()
    if not raw:
        return ""
    if raw[0] in "{[\"'-0123456789tfn":
        try:
            return json.loads(raw)
        except Exception:
            pass
    return raw


def parse_flat_kv(text):
    out = {}
    for tok in _split_flat_tokens(text.strip()):
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k:
                out[k] = _parse_scalar(v)
        else:
            out[tok] = True
    return out


def parse_payload(text):
    text = (text or "").strip()
    if not text or text == "-":
        return {}
    if text[0] in "{[":
        try:
            return json.loads(text)
        except Exception:
            salv = salvage_json(text)
            if salv:
                return salv
            return {"_raw": text}
    tokens = _split_flat_tokens(text)
    if any("=" in tok for tok in tokens):
        kw = parse_flat_kv(text)
        if kw:
            return kw
    return {"_raw": text}


def _extract_time(s):
    """Return ('iso', epoch) / ('clock', seconds) / (None, None)."""
    m = ISO_RE.search(s[:96])
    if m:
        t = parse_iso(m.group(1))
        if t is not None:
            return ("iso", t)
    if s.startswith("[") or " BEACON " in s or " BCN " in s:
        m = CLOCK_RE.search(s[:40])
        if m:
            return ("clock", clock_seconds(m))
    return (None, None)


def parse_line(line):
    s = line.rstrip("\r\n")
    if not s.strip() or s.lstrip().startswith("#"):
        return None
    if s.startswith("AROUT "):
        return None
    tkind, tval = _extract_time(s)

    if "/beacon/" in s:
        path = s[s.index("/beacon/") + len("/beacon/"):].strip()
        seg, _, body = path.partition("?")
        seg_dec = urllib.parse.unquote_plus(seg)
        tag, _, event = seg_dec.partition("/")
        payload = parse_payload(urllib.parse.unquote_plus(body))
        return {"tkind": tkind, "tval": tval, "tag": tag, "event": event,
                "payload": payload, "line": s}

    if " BEACON " in s:
        rest = s.split(" BEACON ", 1)[1].strip()
        parts = rest.split(None, 1)
        if len(parts) >= 1:
            full = parts[0]
            payload_txt = parts[1] if len(parts) > 1 else ""
            tag, _, event = full.partition("/")
            return {"tkind": tkind, "tval": tval, "tag": tag, "event": event,
                    "payload": parse_payload(payload_txt), "line": s}

    m = re.search(r"(?:^|\s)BCN\b", s)
    if m:
        after = s[m.end():].strip()
        parts = after.split(None, 2)
        if len(parts) >= 2:
            tag, event = parts[0], parts[1]
            payload = parse_payload(parts[2] if len(parts) > 2 else "")
            return {"tkind": tkind, "tval": tval, "tag": tag, "event": event,
                    "payload": payload, "line": s}

    if tkind == "iso":
        # server beacons-decoded.log: <ts> <ip> <tag> <event> <flat payload>
        parts = s.split(None, 4)
        if len(parts) >= 4 and re.match(r"^[0-9a-fA-F:.]+$", parts[1]) and (
                "." in parts[1] or ":" in parts[1]):
            tag, event = parts[2], parts[3]
            rest = parts[4] if len(parts) > 4 else ""
            payload = parse_payload(rest)
            return {"tkind": "iso", "tval": tval, "tag": tag, "event": event,
                    "payload": payload, "line": s}
    return None


def frame_parent_map(all_tags):
    """gqb1b3 / ncb3 / nc23ab3 are frame tags of an existing parent roll tag."""
    out = {}
    for tag in all_tags:
        m = re.match(r"^(.+)b(\d+)$", tag)
        if m and m.group(1) in all_tags:
            out[tag] = m.group(1)
    return out


@dataclass
class Event:
    idx: int = 0
    tag: str = ""
    root: str = ""
    attempt: int = 0
    event: str = ""
    payload: object = field(default_factory=dict)
    line: str = ""
    raw_t: float | None = None
    play_t: float = 0.0
    line_no: int = 0
    time_kind: str | None = None


@dataclass
class RunGroup:
    root: str
    attempt: int
    label: str
    events: list = field(default_factory=list)
    has_real_time: bool = True
    time_kind: str | None = None
    first_file_line: int = 0
    outcome: str = ""
    outcome_kind: str = "dim"


def load_groups(path, min_gap=0.20, synth_gap=0.5):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()

    raw = []
    for lineno, line in enumerate(lines, 1):
        rec = parse_line(line)
        if rec is None:
            continue
        rec["line_no"] = lineno
        raw.append(rec)
    return groups_from_records(raw, min_gap=min_gap, synth_gap=synth_gap)


def groups_from_records(raw, min_gap=0.20, synth_gap=0.5):
    """Fold parsed beacon records (in file order) into replayable RunGroups.

    `load_groups` is the static-file wrapper; `LiveFeed` calls this again with
    the growing record list, so an appended log and a re-read file produce
    exactly the same groups.  Records carry their file `line_no`.
    """
    if not raw:
        return []

    all_tags = {r["tag"] for r in raw if r["tag"]}
    fmap = frame_parent_map(all_tags)

    tag_attempt = {}
    tag_active = collections.defaultdict(bool)
    records = []
    for rec in raw:
        tag = rec["tag"]
        if not tag:
            continue
        parent = fmap.get(tag)
        if parent:
            root = parent
            att = tag_attempt.get(parent, 0)
        else:
            root = tag
            if tag not in tag_attempt:
                tag_attempt[tag] = 0
            if rec["event"] == "probe" and tag_active[tag]:
                tag_attempt[tag] += 1
                tag_active[tag] = False
            att = tag_attempt[tag]
            if not rec["event"].startswith("drv/") and rec["event"] not in (
                    "probe", "build", "s1built"):
                tag_active[tag] = True
        rec["root"] = root
        rec["attempt"] = att
        records.append(rec)

    # assign real timestamps / clock wrap
    last_clock = None
    clock_day = 0
    base_day = _dt.datetime(2000, 1, 1, tzinfo=_dt.timezone.utc).timestamp()
    for rec in records:
        kind, val = rec["tkind"], rec["tval"]
        if kind == "iso":
            rec["raw_t"] = val
        elif kind == "clock":
            if last_clock is not None and val < last_clock - 12 * 3600:
                clock_day += 86400
            last_clock = val
            rec["raw_t"] = base_day + clock_day + val
        else:
            rec["raw_t"] = None

    # group
    groups = {}
    for rec in records:
        key = (rec["root"], rec["attempt"])
        if key not in groups:
            label = rec["root"] if rec["attempt"] == 0 else (
                "%s#%d" % (rec["root"], rec["attempt"] + 1))
            groups[key] = RunGroup(root=rec["root"], attempt=rec["attempt"],
                                   label=label,
                                   first_file_line=rec["line_no"])
        ev = Event(tag=rec["tag"], root=rec["root"], attempt=rec["attempt"],
                   event=rec["event"], payload=rec["payload"], line=rec["line"],
                   raw_t=rec["raw_t"], line_no=rec["line_no"],
                   time_kind=rec["tkind"])
        groups[key].events.append(ev)

    out = []
    for grp in groups.values():
        evs = grp.events
        for i, ev in enumerate(evs):
            ev.idx = i
        grp.first_file_line = evs[0].line_no if evs else 0
        real = [ev for ev in evs if ev.raw_t is not None]
        grp.has_real_time = len(real) == len(evs) and len(evs) > 0
        kinds = {ev.time_kind for ev in evs}
        grp.time_kind = next(iter(kinds)) if len(kinds) == 1 else None
        if grp.has_real_time:
            t0 = evs[0].raw_t
            prev_pt = -1e9
            for ev in evs:
                desired = max(0.0, ev.raw_t - t0)
                pt = max(desired, prev_pt + min_gap)
                ev.play_t = pt
                prev_pt = pt
        else:
            # synth timeline for timestamp-less raw vphone logs
            for i, ev in enumerate(evs):
                ev.play_t = i * synth_gap
        grp.duration = max(0.0, evs[-1].play_t if evs else 0.0)
        analyze_outcome(grp)
        out.append(grp)

    # best / richest first, then chronological
    def score(grp):
        st = RunState()
        for ev in grp.events:
            st.apply(ev)
        s = 0
        if st.R is not None:
            s += 4
        if st.leak:
            s += 3
        if any(i.stage_idx is not None for i in st.stages.values()):
            s += 5
        if st.batch3 is not None:
            s += 2
        if st.D is not None:
            s += 3
        s += min(20, len(grp.events) // 3)
        return (-s, grp.first_file_line)

    out.sort(key=score)
    return out


# ---------------------------------------------------------------------------
# live tailing

def active_group(groups):
    """The roll whose newest beacon is newest in the file (live default).

    Ties go to the group that started later, so a fresh roll that has only its
    `probe` line still wins over the previous roll's long history.
    """
    if not groups:
        return None

    def key(grp):
        last = grp.events[-1].line_no if grp.events else 0
        return (last, grp.first_file_line)

    return max(groups, key=key)


class LiveTail:
    """Incremental reader for a log that is being appended to right now.

    Only complete lines (terminated by `\\n`) are parsed; a partial trailing
    line is held back until it completes.  If the writer stalls with a partial
    line for `partial_grace` seconds, the line is parsed tentatively so a
    final newline-less record still appears; a later completion replaces that
    tentative record instead of duplicating it.  Truncation and rotation
    (inode change, size going backwards) reset the record list and re-read.
    """

    def __init__(self, path, poll_interval=0.35, partial_grace=1.5):
        self.path = path
        self.poll_interval = max(0.01, float(poll_interval))
        self.partial_grace = max(0.0, float(partial_grace))
        self.records = []          # parsed records, in file order
        self.line_no = 0           # complete lines consumed
        self.offset = 0            # bytes committed (just past the last \n)
        self.ident = None          # (st_dev, st_ino) of the file we follow
        self.pending = ""          # decoded bytes after the last newline
        self.head = None           # first 128 bytes: catches in-place rewrite
        self.exists = False
        self.error = ""
        self.resets = 0
        self.last_poll = 0.0
        self.last_growth = 0.0
        self._tent_rec = None
        self._last_poll_mono = 0.0

    def _reset(self):
        self.records = []
        self.line_no = 0
        self.offset = 0
        self.pending = ""
        self._tent_rec = None
        self.resets += 1

    def _head_bytes(self):
        try:
            with open(self.path, "rb") as fh:
                return fh.read(128)
        except OSError:
            return b""

    def _drop_tentative(self):
        if self._tent_rec is not None:
            try:
                self.records.remove(self._tent_rec)
            except ValueError:
                pass
            self._tent_rec = None

    def poll(self, force=False):
        """Read what was appended.  True when records/groups changed."""
        mono = time.monotonic()
        if not force and (mono - self._last_poll_mono) < self.poll_interval:
            return False
        self._last_poll_mono = mono
        changed = False
        try:
            st = os.stat(self.path)
        except OSError as exc:
            self.error = str(exc)
            if self.exists:
                self.exists = False
                changed = True
            self.last_poll = mono
            return changed
        self.error = ""
        sig = (getattr(st, "st_dev", 0), getattr(st, "st_ino", 0))
        head = self._head_bytes()
        rotated = (self.ident is not None and sig != self.ident)
        truncated = st.st_size < self.offset
        # only bytes we have already passed may not change; the head normally
        # extends as a short file grows, which is not a rewrite
        rewritten = (self.head is not None and len(head) >= len(self.head)
                     and head[:len(self.head)] != self.head)
        if rotated or truncated or rewritten:
            # rotated / truncated / rewritten in place: the old timeline is gone
            self._reset()
            self.ident = sig
            changed = True
        elif self.ident is None:
            self.ident = sig
        self.head = head
        if not self.exists:
            self.exists = True
            changed = True
        self.last_poll = mono
        if st.st_size <= self.offset:
            # no new bytes; a partial line may still deserve a tentative parse
            if (self.pending and self._tent_rec is None
                    and (mono - self.last_growth) >= self.partial_grace):
                rec = parse_line(self.pending)
                if rec is not None:
                    rec["line_no"] = self.line_no + 1
                    self.records.append(rec)
                    self._tent_rec = rec
                    changed = True
            return changed
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self.offset)
                blob = fh.read()
        except OSError as exc:
            self.error = str(exc)
            return changed
        if not blob:
            return changed
        text = self.pending + blob.decode("utf-8", "replace")
        self.offset += len(blob)
        self.last_growth = mono
        parts = text.split("\n")
        self.pending = parts.pop()      # incomplete tail (usually "")
        if not parts and self._tent_rec is not None:
            # the same unfinished line grew: refresh it in place, never hide it
            try:
                self.records.remove(self._tent_rec)
            except ValueError:
                pass
            self._tent_rec = None
            rec = parse_line(self.pending)
            if rec is not None:
                rec["line_no"] = self.line_no + 1
                self.records.append(rec)
                self._tent_rec = rec
            return True
        self._drop_tentative()
        for raw_line in parts:
            self.line_no += 1
            rec = parse_line(raw_line)
            if rec is None:
                continue
            rec["line_no"] = self.line_no
            self.records.append(rec)
            changed = True
        if (self.pending and (mono - self.last_growth) >= self.partial_grace):
            rec = parse_line(self.pending)
            if rec is not None:
                rec["line_no"] = self.line_no + 1
                self.records.append(rec)
                self._tent_rec = rec
                changed = True
        return changed


class LiveFeed(object):
    """A `LiveTail` plus the grouping that the visualiser consumes.

    `tag` pins one roll (exact root or display label); without it the viewer
    auto-follows whichever roll owns the newest line, so a new tag appearing
    mid-run is picked up by the App.
    """

    def __init__(self, path, tag=None, min_gap=0.20, synth_gap=0.5,
                 poll_interval=0.35, prefix=None):
        self.path = path
        self.tag = (str(tag).strip() if tag else "") or None
        self.prefix = (str(prefix).strip() if prefix else "") or None
        self.min_gap = max(0.0, float(min_gap))
        self.synth_gap = max(0.01, float(synth_gap))
        self.tail = LiveTail(path, poll_interval=poll_interval)
        self.groups = []
        self.revision = 0
        self.refresh(force=True)

    def _filter(self, groups):
        if self.tag:
            groups = choose_groups(groups, self.tag)
        elif self.prefix:
            groups = [g for g in groups
                      if g.root.startswith(self.prefix)
                      or g.label.startswith(self.prefix)]
        return groups

    def refresh(self, force=False):
        if not self.tail.poll(force=force):
            return False
        self.groups = self._filter(groups_from_records(
            self.tail.records, min_gap=self.min_gap,
            synth_gap=self.synth_gap))
        self.revision += 1
        return True

    def active(self):
        return active_group(self.groups)

    @property
    def waiting(self):
        return not self.groups


# ---------------------------------------------------------------------------
# state folding

@dataclass
class StageInfo:
    name: str
    in_idx: int | None = None
    stage_idx: int | None = None
    n: int | None = None
    ms: float | None = None
    dump: dict = field(default_factory=dict)


class RunState:
    def __init__(self):
        self.count = 0
        self.last_ev = None
        self.seen_events = set()
        self.stages = collections.OrderedDict(
            (s, StageInfo(s)) for s in KNOWN_STAGES)
        self.batches = {}
        self.spawns = {}
        self.bigfill = 0
        self.pool_b = None
        self.pool_ms = None
        self.pool_seen = False
        self.pool_total = None
        self.pool_done_ms = None
        self.pool_done = False
        self.prealloc = None
        self.R = None
        self.leak = None
        self.A = None
        self.D = None
        self.pageY = None
        self.D_payload = None
        self.final = None
        self.fields = {}
        self.field_ints = {}
        self.changed = set()
        self.latest_ptr_names = set()
        self.screenX_is_R = None
        self.nofake = False
        self.aftrigger = None
        self.then = None
        self.done_events = []
        self.gate = {}
        self.quiet_seen = False
        self.parent_done_err = None
        self.last_stage = None
        self.pw = None
        self.warmed = None

    def apply(self, ev):
        idx = ev.idx
        self.count = idx + 1
        self.last_ev = ev
        e = ev.event
        p = ev.payload if isinstance(ev.payload, dict) else {}
        self.seen_events.add(e)
        self.changed = set()
        self.latest_ptr_names = set()

        if e.startswith("in/"):
            st = e[3:]
            info = self._stage(st)
            if info.in_idx is None:
                info.in_idx = idx
        elif e.startswith("stage/"):
            st = e[6:]
            info = self._stage(st)
            info.stage_idx = idx
            if isinstance(p.get("n"), int):
                info.n = p["n"]
            elif isinstance(p.get("n"), float):
                info.n = int(p["n"])
            if isinstance(p.get("ms"), (int, float)):
                info.ms = float(p["ms"])
            dump = p.get("dump")
            if not isinstance(dump, dict):
                dump = p if any(k in p for k in TOUCH_FIELDS) else {}
            if dump:
                info.dump = dump
                self.ingest_fields(dump)
            self.last_stage = st
        elif e == "combo":
            # nc25 ?iso=1 full handoff: one beacon carries the stage counts
            for st in ("uc1", "uc2", "pe"):
                if st not in p:
                    continue
                info = self._stage(st)
                info.stage_idx = idx
                if isinstance(p.get(st), (int, float)):
                    info.n = int(p[st])
                elif isinstance(p.get(st), str) and p[st].isdigit():
                    info.n = int(p[st])
            self.last_stage = "pe" if "pe" in p else self.last_stage
        elif e == "leak":
            self.leak = p
            r = hexint(p.get("R"))
            if r is not None:
                self.R = r
            self.ingest_fields(p)
        elif e.startswith("bigfill"):
            self.bigfill += 1
            d = p.get("d") if isinstance(p.get("d"), dict) else None
            if d:
                self.ingest_fields(d)
            else:
                self.ingest_fields(p)
        elif e == "D":
            self.D_payload = p
            self.D = hexint(p.get("D"))
            self.A = hexint(p.get("A"))
            self.pageY = hexint(p.get("pageY"))
        elif e == "final":
            self.final = p
            self.ingest_fields(p)
        elif e == "pool":
            self.pool_seen = True
            if isinstance(p.get("b"), (int, float)):
                self.pool_b = int(p["b"])
            if isinstance(p.get("ms"), (int, float)):
                self.pool_ms = p["ms"]
        elif e == "pooldone":
            self.pool_seen = True
            self.pool_done = True
            if isinstance(p.get("total"), (int, float)):
                self.pool_total = int(p["total"])
            if isinstance(p.get("ms"), (int, float)):
                self.pool_done_ms = p["ms"]
        elif e == "prealloc":
            self.prealloc = p
        elif e == "nofake":
            self.nofake = True
        elif e == "aftrigger":
            self.aftrigger = p
        elif e == "then":
            self.then = p
        elif e == "done":
            self.done_events.append((ev.tag, p))
            if ev.tag == ev.root:
                self.parent_done_err = p.get("err") or p.get("api") or p.get("_raw")
        elif e == "pw":
            self.pw = p
        elif e == "warmed":
            self.warmed = p
        elif e == "qgo" or e == "quiet" or e.startswith("q") and e in (
                "qcap", "qre", "q1", "q2"):
            self.quiet_seen = True

        m = re.match(r"^batch(\d+)$", e)
        if m:
            self.batches[int(m.group(1))] = p
            stages = p.get("stages")
            if isinstance(stages, list):
                for item in stages:
                    if not isinstance(item, dict):
                        continue
                    st = item.get("stage")
                    if not st:
                        continue
                    info = self._stage(st)
                    if info.stage_idx is None:
                        info.stage_idx = idx
                        if isinstance(item.get("n"), (int, float)):
                            info.n = int(item["n"])
                        if isinstance(item.get("ms"), (int, float)):
                            info.ms = float(item["ms"])
                        dump = item.get("dump")
                        if isinstance(dump, dict):
                            info.dump = dump
        m = re.match(r"^spawn(\d+)$", e)
        if m:
            self.spawns[int(m.group(1))] = p

        if e in ("pl/install", "pl/selftest", "pl/phasec", "gckill",
                 "gckill_err", "pl/restored", "pl/restore_err", "budget",
                 "pl/err", "pl/veto", "pl/gckill_ad", "pl/arr"):
            self.gate[e] = p

    def _stage(self, name):
        if name not in self.stages:
            self.stages[name] = StageInfo(name)
        return self.stages[name]

    def ingest_fields(self, d):
        if not isinstance(d, dict):
            return
        ptr = d.get("ptr")
        if isinstance(ptr, list):
            names = set()
            for item in ptr:
                if isinstance(item, str):
                    names.add(item.split(":", 1)[0])
            self.latest_ptr_names = names
        for k in TOUCH_FIELDS:
            if k not in d:
                continue
            v = d[k]
            if isinstance(v, str):
                raw = v.strip()
            else:
                raw = str(v)
            iv = hexint(v)
            old_raw = self.fields.get(k)
            old_iv = self.field_ints.get(k)
            if old_raw != raw or old_iv != iv:
                self.changed.add(k)
            self.fields[k] = raw
            self.field_ints[k] = iv
        if "screenX" in self.field_ints and self.R is not None:
            self.screenX_is_R = self.field_ints.get("screenX") == self.R
        elif "screenX_is_R" in d:
            self.screenX_is_R = bool(d.get("screenX_is_R"))

    @property
    def batch3(self):
        return self.batches.get(3)

    def field_value(self, name):
        return self.field_ints.get(name)

    def pointer_rows(self):
        """Rows for the heap panel: (name, value, relation, changed, kind)."""
        rows = []
        if self.R is None and self.D is None:
            return rows
        R = self.R
        D = self.D
        A = self.A
        candidate_names = []
        preferred = list(FIELD_ORDER)
        for n in preferred:
            if n not in self.field_ints and n not in self.fields:
                continue
            v = self.field_ints.get(n)
            interesting = (
                n == "screenX" or n in self.latest_ptr_names or
                v == R or is_pointer_like(v))
            if interesting:
                candidate_names.append(n)
        for n in self.latest_ptr_names:
            if n not in candidate_names and n in self.fields:
                candidate_names.append(n)

        def relation(v):
            if v is None:
                return "unparsed"
            if R is not None and v == R:
                return "= R  target"
            if D is not None and D != 0 and v == D:
                return "= D"
            if A is not None and A != 0 and v == A:
                return "= A (=R)" if A == R else "= A"
            if v == 0:
                return "zero"
            if R is not None and 0x01000000 <= v < 0x200000000:
                diff = v - R
                if abs(diff) <= 0xffffffff:
                    sign = "+" if diff >= 0 else "-"
                    return "R%s0x%x" % (sign, abs(diff))
            return "float/junk" if v is not None and v > 0xfffffffffff else "other"

        field_rows = []
        for n in candidate_names:
            v = self.field_ints.get(n)
            field_rows.append((n, v, relation(v), n in self.changed, "field"))
        # prioritise =R, changed, then screenX and pointer-like fields
        def key(row):
            n, v, rel, changed, kind = row
            return (
                0 if rel.startswith("= R") else 1,
                0 if changed else 1,
                preferred.index(n) if n in preferred else 99,
            )
        field_rows.sort(key=key)
        return field_rows

    def wedge_stage(self):
        missing = [i for i in self.stages.values()
                   if i.in_idx is not None and i.stage_idx is None]
        if not missing:
            return None
        return max(missing, key=lambda i: i.in_idx or -1).name

    def current_summary(self):
        if self.R is None and self.D is None:
            if self.last_stage:
                return "stage/%s completed" % self.last_stage
            if self.last_ev:
                return "%s · %s" % (self.last_ev.event,
                                    preview_payload(self.last_ev, 48))
            return "waiting for beacons"
        parts = []
        if self.D is not None:
            parts.append("LANDED D=%s" % fmt_hex(self.D)
                         if self.D else "D=0x0 (noland)")
        if self.R is not None:
            if self.screenX_is_R:
                parts.append("screenX=R")
            elif "screenX" in self.fields:
                parts.append("screenX≠R")
        if self.last_stage:
            info = self.stages.get(self.last_stage)
            if info and info.n is not None:
                parts.append("%s n=%d" % (self.last_stage, info.n))
            else:
                parts.append(self.last_stage)
        if self.spawns.get(3) is not None and self.D is None:
            parts.append("b3 spawned")
        for info in self.stages.values():
            if info.in_idx is not None and info.stage_idx is None:
                parts.append("in/%s sent" % info.name)
        return " · ".join(parts) if parts else "running"


# ---------------------------------------------------------------------------
# outcome analysis

def analyze_outcome(grp):
    st = RunState()
    for ev in grp.events:
        st.apply(ev)
    events = grp.events
    label, kind = _outcome_of(st, events)
    grp.outcome, grp.outcome_kind = label, kind


def _outcome_of(st, events):
    # prims / gates ---------------------------------------------------------
    install = st.gate.get("pl/install")
    selftest = st.gate.get("pl/selftest")
    phasec = st.gate.get("pl/phasec")
    if (install and bool(install.get("ret")) and selftest and
            bool(selftest.get("ok")) and phasec and bool(phasec.get("ok"))):
        return ("READY", "good")
    # landed? ---------------------------------------------------------------
    if st.D is not None:
        if st.D == 0:
            return ("D=0x0 · noland", "warn")
        if install and not bool(install.get("ret")):
            return ("LANDED · install fail", "warn")
        return ("LANDED · D=%s" % fmt_hex(st.D), "good")
    # failed touch / terminal errors ---------------------------------------
    if st.nofake or (st.parent_done_err == "no-fake"):
        at = ""
        for ev in events:
            if ev.event == "nofake":
                p = ev.payload or {}
                if isinstance(p, dict) and ("at" in p or "RT" in p):
                    at = " at=%s/%s" % (p.get("at"), p.get("RT"))
        return ("NO-FAKE" + at, "bad")
    wedge = st.wedge_stage()
    if wedge:
        return ("WEDGE @ %s" % wedge, "bad")
    if st.parent_done_err:
        return ("END · %s" % str(st.parent_done_err)[:20], "warn")
    if st.batch3 is not None and st.D is None:
        return ("NOLAND · final missing", "warn")
    if st.final is not None and st.D is None:
        return ("NOLAND · no D", "warn")
    if st.pool_done and st.leak is None:
        return ("STOP after pool", "warn")
    if st.spawns.get(3) is not None and not any(
            i.in_idx is not None or i.stage_idx is not None
            for i in st.stages.values()) and st.batch3 is None:
        return ("WEDGE @ spawn3", "bad")
    if events:
        return ("STOP @ %s" % events[-1].event, "warn")
    return ("EMPTY", "dim")


# ---------------------------------------------------------------------------
# event presentation

def event_note(ev):
    e = ev.event
    p = ev.payload if isinstance(ev.payload, dict) else {}
    if e.startswith("drv/"):
        return "driver-side event (tab / nav / blanknav / sessfail)"
    if e == "probe":
        return "JS primitives probe (Touch, EventList, Image, PointerEvent, AudioEncoder)"
    if e == "build":
        key = p.get("key", "?")
        car = p.get("carrier", "?")
        csz = p.get("carrierSize", "?")
        rsz = p.get("resolver", "?")
        return f"build {key} · carrier {car}/{csz} · resolver {rsz}"
    if e == "s1built":
        return "stage-1 backing store allocated (27 MB Brotli source)"
    if e == "pool":
        return "prewarming 416-B bucket streams (each decompresses S1)"
    if e == "pooldone":
        return "pool prewarm complete — every TZone bucket stocked"
    if e == "setup":
        return "font-face touches / document.fonts state"
    if e == "cv":
        return "content-visibility state (on/off, element/node/frames)"
    if e == "then":
        return "FontFaceSet.then getter fired inside layout — the aimed trigger"
    if e == "aftrigger":
        fired = p.get("fired")
        return ("trigger fired · touch list inspection" if fired
                else "trigger did NOT fire (fired=false) — no fake touch")
    if e == "prealloc":
        return "one allocation of every JS-reachable 416-B TZone type"
    if e == "leak":
        return "leaked fake Touch wrapper; R is read from its screenX slot"
    if e == "combo":
        return "full iso combo returned (uc1 + uc2 + pe counts in one beacon)"
    if re.match(r"^spawn\d+$", e):
        return "spawn fresh aim iframe (%s)" % preview_payload(ev, 32)
    if re.match(r"^batch\d+$", e):
        return "frame batch result — landed count / hit / spray stage dumps"
    if e.startswith("bigfill"):
        return "extra carrier allocation batch after landing"
    if e.startswith("in/"):
        st = e[3:]
        return f"entering stage {st} — if stage/{st} never follows, died here"
    if e.startswith("stage/"):
        st = e[6:]
        return f"stage {st} returned — dump shows fake Touch fields after it"
    if e.startswith("scan/"):
        return "in-frame module scan bounds (hit test over planted records)"
    if e == "D":
        return "read/write base D acquired → LANDED; A aliases the R chunk"
    if e == "final":
        return "post-reclaim dump · screenX_is_R shows if chunk still reads as R"
    if e == "done":
        err = p.get("err")
        if err:
            return "terminal beacon: error=%s" % err
        if p.get("aim") == "frame":
            return "frame finished its task (aim/spray summary)"
        return "terminal parent beacon"
    if e == "nofake":
        return "fake Touch not found after trigger retries"
    if e == "write":
        return "plant/write phase (D+0x48 chase)"
    if e in ("e5", "e5x", "ev", "t4", "t1"):
        return "anchor / fake-object / primitive validation"
    if e.startswith("pl/") or e in ("gckill", "budget", "quiet"):
        return "prims / installer / GC-quiet stage"
    if e == "pw":
        return "write primitive warm-up"
    if e in ("warmed", "warm"):
        return "write primitive warmed"
    return e


def _compact_val(v):
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        try:
            return json.dumps(v, separators=(",", ":"), ensure_ascii=False)
        except Exception:
            return str(v)
    if v is None:
        return "null"
    return str(v)


def preview_payload(ev, limit=160):
    p = ev.payload
    if not p:
        return ""
    if isinstance(p, dict):
        e = ev.event
        if set(p.keys()) == {"_raw"}:
            return fit_text(str(p.get("_raw")), limit)
        if e.startswith("stage/"):
            parts = []
            if "n" in p:
                parts.append("n=%s" % _compact_val(p["n"]))
            if "ms" in p:
                parts.append("ms=%s" % _compact_val(p["ms"]))
            dump = p.get("dump") if isinstance(p.get("dump"), dict) else {}
            for k in ("screenX", "clientX", "pageY", "screenX_is_R"):
                if k in dump:
                    parts.append("%s=%s" % (k, _compact_val(dump[k])))
            if "n" not in p and "st" in p:
                parts.append("st=%s" % _compact_val(p["st"]))
            if not parts:
                parts = ["%s=%s" % (k, _compact_val(v)) for k, v in p.items()
                         if not str(k).startswith("_") and k != "dump"][:4]
            out = " ".join(parts)
        elif e == "leak":
            parts = []
            for k in ("R", "li", "j", "clientX", "clientY", "screenY", "radiusY"):
                if k in p:
                    parts.append("%s=%s" % (k, _compact_val(p[k])))
            out = " ".join(parts)
        elif p.get("aim") == "frame" and e == "done":
            parts = ["aim=frame"]
            for k in ("p", "hits", "mods", "tot", "mi", "o", "stale"):
                if k in p:
                    parts.append("%s=%s" % (k, _compact_val(p[k])))
            out = " ".join(parts)
        else:
            parts = []
            for k, v in p.items():
                if str(k).startswith("_") or k == "ua":
                    continue
                if k == "dump" and isinstance(v, dict):
                    parts.append("dump{%s}" % preview_dump(v, 80))
                elif isinstance(v, dict):
                    s = _compact_val(v)
                    parts.append("%s=%s" % (k, s[:90]))
                elif isinstance(v, list):
                    s = _compact_val(v)
                    parts.append("%s=%s" % (k, s[:90]))
                else:
                    parts.append("%s=%s" % (k, _compact_val(v)))
            out = " ".join(parts)
    else:
        out = _compact_val(p)
    return fit_text(out, limit)


def preview_dump(dump, limit=100):
    bits = []
    for k in ("screenX", "clientX", "clientY", "pageY", "R", "screenX_is_R"):
        if k in dump:
            bits.append("%s=%s" % (k, _compact_val(dump[k])))
    if not bits:
        for k, v in list(dump.items())[:4]:
            bits.append("%s=%s" % (k, _compact_val(v)))
    return fit_text(" ".join(bits), limit)


# ---------------------------------------------------------------------------
# theme / drawing primitives

class Theme:
    def __init__(self, scr, use_color=True):
        self.enabled = bool(use_color and curses.has_colors())
        self.map = {}
        names = {
            "accent": (39, curses.COLOR_CYAN),
            "green": (42, curses.COLOR_GREEN),
            "yellow": (214, curses.COLOR_YELLOW),
            "orange": (209, curses.COLOR_YELLOW),
            "red": (203, curses.COLOR_RED),
            "magenta": (177, curses.COLOR_MAGENTA),
            "blue": (75, curses.COLOR_BLUE),
            "teal": (44, curses.COLOR_CYAN),
            "gray": (244, curses.COLOR_WHITE),
            "white": (255, curses.COLOR_WHITE),
        }
        if not self.enabled:
            fallback = {
                "accent": curses.A_BOLD, "green": curses.A_BOLD,
                "yellow": curses.A_BOLD, "orange": curses.A_BOLD,
                "red": curses.A_BOLD, "magenta": curses.A_BOLD,
                "blue": curses.A_BOLD, "teal": curses.A_BOLD,
                "gray": curses.A_DIM, "white": curses.A_BOLD,
            }
            self.map = fallback
            return
        try:
            curses.start_color()
            try:
                curses.use_default_colors()
                bg = -1
            except Exception:
                bg = curses.COLOR_BLACK
            high = curses.COLORS >= 256
            for i, (name, (c256, c8)) in enumerate(names.items(), 1):
                curses.init_pair(i, c256 if high else c8, bg)
                self.map[name] = curses.color_pair(i)
        except Exception:
            self.enabled = False
            self.map = {k: 0 for k in names}

    def __getitem__(self, name):
        return self.map.get(name, 0)


def put(scr, y, x, s, attr=0, w=None):
    H, W = scr.getmaxyx()
    if y < 0 or y >= H or x >= W:
        return
    if x < 0:
        s = s[-x:]
        x = 0
    if w is not None:
        if w <= 0:
            return
        s = s[:w]
    if x + len(s) > W:
        s = s[: max(0, W - x)]
    if not s:
        return
    try:
        scr.addstr(y, x, s, attr)
    except curses.error:
        pass


def draw_box(scr, y, x, h, w, title, th, color="teal"):
    if h < 3 or w < 6:
        return (y + 1, x + 1, max(0, h - 2), max(0, w - 2))
    border = th[color]
    put(scr, y, x, "╭" + "─" * (w - 2) + "╮", border)
    for r in range(y + 1, y + h - 1):
        put(scr, r, x, "│", border)
        put(scr, r, x + w - 1, "│", border)
    put(scr, y + h - 1, x, "╰" + "─" * (w - 2) + "╯", border)
    if title and w > 6:
        t = fit_text(title, w - 6)
        put(scr, y, x + 2, " " + t + " ",
            th["accent"] | curses.A_BOLD, w - 4)
    return (y + 1, x + 2, h - 2, w - 4)


def draw_bar(scr, y, x, width, frac, th, color="green", partial_color="yellow"):
    if width <= 0:
        return
    frac = max(0.0, min(1.0, frac))
    scaled = frac * width
    full = int(scaled)
    rem = scaled - full
    idx = int(rem * (len(BLOCKS) - 1) + 0.5)
    if full >= width:
        put(scr, y, x, "█" * width, th[color] | curses.A_BOLD)
        return
    if full:
        put(scr, y, x, "█" * full, th[color] | curses.A_BOLD)
    if idx > 0 and full < width:
        put(scr, y, x + full, BLOCKS[idx], th[partial_color])
        full += 1
    rest = width - full
    if rest > 0:
        put(scr, y, x + full, "░" * rest, th["gray"])


# ---------------------------------------------------------------------------
# application / playback

class App:
    def __init__(self, path, groups, sel=0, speed=1.0, loop=False,
                 use_color=True, paused=False, live=None, auto_tag=True,
                 live_at_edge=True):
        self.path = path
        self.groups = groups
        self.sel = sel
        self.speed = speed
        self.loop = loop
        self.use_color = use_color
        self.playing = not paused
        self.pos = 0.0
        self.frame = 0
        self.last_mono = time.monotonic()
        self.scroll_back = 0
        self.help = False
        self.status_msg = ""
        self.status_until = 0.0
        self.live = live                  # LiveFeed when following, else None
        self.auto_tag = bool(live is not None and auto_tag)
        self.live_at_edge = bool(live_at_edge)
        self.live_updates = 0
        self._load_group()
        if live is not None and self.events and self.live_at_edge:
            # live view opens on the current edge; Home / r replays from the
            # start of the roll if the operator wants the history
            self.pos = self.duration
            self._sync(force=True)

    def _load_group(self):
        if not self.groups:
            # live view before the first beacon: keep a drawable empty state
            label = "(waiting)"
            if self.live is not None and getattr(self.live, "tag", None):
                label = "(waiting for %s)" % self.live.tag
            self.grp = RunGroup(root="", attempt=0, label=label)
            self.events = []
            self.times = []
            self.duration = 0.0
            self.pos = 0.0
            self.scroll_back = 0
            self.state = RunState()
            self.revealed = 0
            return
        self.grp = self.groups[self.sel]
        self.events = self.grp.events
        self.times = [ev.play_t for ev in self.events]
        self.duration = max(self.grp.duration, 0.0)
        self.pos = 0.0
        self.scroll_back = 0
        self.state = RunState()
        self.revealed = 0
        self._sync(force=True)

    def switch_group(self, delta):
        if not self.groups:
            return
        self.sel = (self.sel + delta) % len(self.groups)
        was_playing = self.playing
        self._load_group()
        self.playing = was_playing
        self.pos = 0.0
        self._sync(force=True)

    def refresh_live(self):
        """Poll the followed file; graft new events on without losing state.

        The current play position is kept.  If the viewer was at the live edge
        (all known events revealed) it stays there and plays new events as
        they arrive.  When auto-following and a newer roll tag appears, switch
        to it and open at its edge.  A paused/scrolled-back viewer is left
        where it is.
        """
        if self.live is None:
            return False
        if not self.live.refresh():
            return False
        self.live_updates += 1
        groups = self.live.groups
        if not groups:
            if self.groups:
                self.groups = []
                self._load_group()
            return True
        old_label = self.grp.label if self.events else None
        old_count = len(self.events)
        at_edge = (not self.events) or (self.revealed >= old_count)
        target = None
        if self.auto_tag:
            target = self.live.active()
        else:
            for g in groups:
                if g.label == old_label:
                    target = g
                    break
            if target is None:
                target = groups[0]
                at_edge = True
        if target is None:
            return False
        self.groups = groups
        for i, g in enumerate(groups):
            if g is target:
                self.sel = i
                break
        self.grp = target
        self.events = target.events
        self.times = [ev.play_t for ev in self.events]
        self.duration = max(0.0, target.duration)
        if target.label != old_label:
            # a new roll owns the newest line: follow it from its edge
            self.pos = self.duration
            self.scroll_back = 0
            self._sync(force=True)
            if self.auto_tag:
                self.playing = True
            return True
        if at_edge and self.playing:
            self.pos = max(self.pos, self.duration)
        elif self.pos > self.duration:
            self.pos = self.duration
        # Rebuild the folded state: new events may change an earlier stage's
        # dump, so an incremental tail apply is not enough.
        self._sync(force=True)
        return True

    def _sync(self, force=False):
        if not self.events:
            self.revealed = 0
            self.state = RunState()
            return
        r = bisect.bisect_right(self.times, self.pos + 1e-8)
        r = max(0, min(len(self.events), r))
        if force or r < self.state.count:
            self.state = RunState()
            for i in range(r):
                self.state.apply(self.events[i])
        elif r > self.state.count:
            for i in range(self.state.count, r):
                self.state.apply(self.events[i])
        self.revealed = r
        max_back = max(0, r - 1)
        if self.scroll_back > max_back:
            self.scroll_back = max_back

    def toggle_play(self):
        if self.playing:
            self.playing = False
            return
        if not self.events:
            return
        if self.pos >= self.duration and self.duration > 0:
            if self.live is not None:
                # at the live edge: resume there, do not replay the roll
                self.pos = self.duration
                self._sync()
                self.playing = True
                return
            self.pos = 0.0
            self.scroll_back = 0
            self._sync(force=True)
        self.playing = True

    def step_event(self, delta):
        if not self.events:
            return
        self.playing = False
        if delta > 0:
            if self.revealed < len(self.events):
                newpos = self.times[self.revealed] + 1e-6
            else:
                newpos = self.duration
        else:
            if self.revealed >= 2:
                newpos = self.times[self.revealed - 2] + 1e-7
            else:
                newpos = 0.0
        self.pos = max(0.0, min(self.duration, newpos))
        self._sync()

    def jump_to_next_event(self):
        if not self.events:
            return
        self.playing = False
        if self.revealed < len(self.events):
            self.pos = max(0.0, min(self.duration,
                                    self.times[self.revealed] + 1e-6))
        self._sync()

    def seek_frac(self, frac):
        if not self.events:
            return
        self.playing = False
        self.pos = max(0.0, min(self.duration, frac * self.duration))
        self.scroll_back = 0
        self._sync()

    def restart(self):
        self.pos = 0.0
        self.scroll_back = 0
        self.playing = True
        self._sync(force=True)

    def adjust_speed(self, factor):
        new = self.speed * factor
        if new > 128:
            new = 128.0
        if new < 0.0625:
            new = 0.0625
        self.speed = new
        self.flash("speed %.3g×" % self.speed)

    def flash(self, text):
        self.status_msg = text
        self.status_until = time.monotonic() + 2.0

    def tick(self):
        mono = time.monotonic()
        dt = min(0.25, max(0.0, mono - self.last_mono))
        self.last_mono = mono
        self.frame += 1
        if self.playing and self.events:
            if self.duration <= 0:
                if not self.loop and self.live is None:
                    self.playing = False
            else:
                self.pos += dt * self.speed
                if self.pos >= self.duration:
                    if self.loop:
                        self.pos = 0.0
                        self.scroll_back = 0
                        self._sync(force=True)
                    elif self.live is not None:
                        # live: hold at the edge and wait for the next beacon
                        self.pos = self.duration
                        self._sync()
                    else:
                        self.pos = self.duration
                        self.playing = False
                        self._sync()
                else:
                    self._sync()
        if self.status_until and mono > self.status_until:
            self.status_msg = ""

    def current_event(self):
        if not self.events or self.revealed == 0:
            return None
        return self.events[self.revealed - 1]

    def next_event(self):
        if self.revealed < len(self.events):
            return self.events[self.revealed]
        return None


# ---------------------------------------------------------------------------
# rendering panels

def make_chips(state, revealed, total, idx):
    """Chain checkpoints as (label, icon, color, text_override)."""
    s = state
    def seen(name):
        return name in s.seen_events

    def stage_chip(name, label):
        if seen(name):
            return (label, "✓", "green", None)
        return (label, "·", "gray", None)

    pool_state = "done" if s.pool_done else ("active" if s.pool_seen else "pending")
    trig_state = "done" if seen("then") or seen("aftrigger") else "pending"
    if s.aftrigger is not None and s.aftrigger.get("fired") is False:
        trig_state = "warn"

    chips = []
    chips.append(("probe", "✓" if seen("probe") else "·",
                  "green" if seen("probe") else "gray", None))
    chips.append(("build", "✓" if seen("build") else "·",
                  "green" if seen("build") else "gray", None))
    if pool_state == "done":
        chips.append(("pool", "✓", "green", None))
    elif pool_state == "active":
        chips.append(("pool", "◐", "yellow", None))
    else:
        chips.append(("pool", "·", "gray", None))
    if seen("setup") or seen("cv"):
        chips.append(("setup", "✓", "green", None))
    else:
        chips.append(("setup", "·", "gray", None))
    if trig_state == "done":
        chips.append(("trigger", "✓", "green", None))
    elif trig_state == "warn":
        chips.append(("trigger", "!", "yellow", None))
    else:
        chips.append(("trigger", "·", "gray", None))
    if s.leak is not None:
        chips.append(("leak", "✦", "magenta", None))
    else:
        chips.append(("leak", "·", "gray", None))

    for n in (1, 2, 3):
        b = s.batches.get(n)
        sp = s.spawns.get(n) is not None
        if b is not None:
            hit = b.get("hit")
            icon = "✓" if hit is not False else "✗"
            color = "green" if hit is not False else "red"
            chips.append(("b%d" % n, icon, color, None))
        elif sp:
            chips.append(("b%d" % n, "◐", "yellow", None))
        else:
            chips.append(("b%d" % n, "·", "gray", None))

    if s.D is not None:
        if s.D:
            chips.append(("D", "◆", "magenta", None))
        else:
            chips.append(("D=0", "✗", "yellow", None))
    elif s.final is not None:
        chips.append(("D", "✗", "red", None))
    else:
        chips.append(("D", "·", "gray", None))

    if seen("final"):
        chips.append(("final", "✓", "green", None))
    else:
        chips.append(("final", "·", "gray", None))

    # prims / quiet events only when present or after landing
    prim_names = ("pl/install", "pl/selftest", "pl/phasec", "gckill",
                  "pl/restored", "budget")
    if any(seen(n) for n in prim_names):
        ok = (s.gate.get("pl/install") or {}).get("ret") and (
            s.gate.get("pl/selftest") or {}).get("ok") and (
            s.gate.get("pl/phasec") or {}).get("ok")
        if ok:
            chips.append(("prims", "✓", "green", None))
        elif any(n in s.gate for n in ("pl/err", "pl/restore_err", "gckill_err")):
            chips.append(("prims", "✗", "red", None))
        else:
            chips.append(("prims", "◐", "yellow", None))
    if s.quiet_seen or seen("quiet"):
        chips.append(("quiet", "✓", "green", None))
    return chips


def draw_header(scr, app, th, W):
    grp = app.grp
    y = 0
    # line 0: title / metadata / final outcome
    put(scr, y, 0, "✦ VISUALIZER", th["magenta"] | curses.A_BOLD)
    x = 13
    put(scr, y, x, " · ", th["gray"], 3)
    x += 3
    label = "run %s" % grp.label
    put(scr, y, x, label, th["accent"] | curses.A_BOLD)
    x += len(label)
    if len(app.groups) > 1:
        extra = " [%d/%d]" % (app.sel + 1, len(app.groups))
        put(scr, y, x, extra, th["gray"])
        x += len(extra)
    if app.live is not None:
        pulse = SPINNER[(app.frame // 3) % len(SPINNER)] if app.events else "◌"
        badge = " %s LIVE %d" % (pulse, len(app.events))
        put(scr, y, x, badge, th["green"] | curses.A_BOLD)
        x += len(badge)
    put(scr, y, x, " · ", th["gray"], 3)
    x += 3
    meta = os.path.basename(app.path)
    if not grp.has_real_time:
        meta += " · synth timeline"
    elif grp.time_kind == "clock" and app.events and app.events[0].raw_t:
        meta += " · clock " + _dt.datetime.fromtimestamp(
            app.events[0].raw_t, _dt.timezone.utc).strftime("%H:%M:%SZ")
    elif app.events and app.events[0].raw_t:
        try:
            meta += " · " + _dt.datetime.fromtimestamp(
                app.events[0].raw_t, _dt.timezone.utc).strftime(
                    "%Y-%m-%d %H:%MZ")
        except Exception:
            pass
    badge = "final: " + grp.outcome
    badge_w = len(badge) if len(badge) < W - 16 else 0
    meta_w = max(0, W - x - badge_w - 4) if badge_w else max(0, W - x - 2)
    put(scr, y, x, fit_text(meta, meta_w), th["gray"])
    if badge_w:
        color = {"good": th["green"], "bad": th["red"],
                 "warn": th["yellow"]}.get(grp.outcome_kind, th["gray"])
        put(scr, y, W - badge_w - 1, badge, color | curses.A_BOLD)

    # line 1: transport / timing
    y = 1
    if not app.events:
        if app.live is not None:
            state_txt, sym = "WAIT", "◌"
        else:
            state_txt, sym = "NO BEACONS", "·"
    elif app.playing:
        state_txt, sym = "PLAY", SPINNER[(app.frame // 2) % len(SPINNER)]
    elif app.revealed >= len(app.events) and app.pos >= app.duration:
        state_txt, sym = "END", "■"
    else:
        state_txt, sym = "PAUSE", "❚❚"
    put(scr, y, 1, sym.ljust(2), th["accent"] | curses.A_BOLD)
    put(scr, y, 4, "%-5s" % state_txt,
        th["green"] if app.playing else th["yellow"], 5)
    put(scr, y, 11, "%5.3g×" % app.speed, th["yellow"] | curses.A_BOLD, 7)
    x = 20
    put(scr, y, x, "T+", th["gray"])
    put(scr, y, x + 2, fmt_dur(app.pos), th["white"] | curses.A_BOLD, 9)
    put(scr, y, x + 11, "/", th["gray"])
    put(scr, y, x + 13, fmt_dur(app.duration), th["gray"], 9)
    x += 23
    cur = app.current_event()
    if grp.has_real_time and cur and cur.raw_t is not None:
        try:
            ts = _dt.datetime.fromtimestamp(
                cur.raw_t, _dt.timezone.utc).strftime("%H:%M:%SZ")
            put(scr, y, x, ts, th["teal"], 9)
            x += 10
        except Exception:
            pass
    nxt = app.next_event()
    if nxt is not None:
        wait = max(0.0, nxt.play_t - app.pos)
        text = "next +%.1fs %s" % (wait, nxt.event)
        if x + len(text) < W - 1:
            put(scr, y, x, fit_text(text, W - x - 1), th["gray"])

    # line 2: progress
    y = 2
    put(scr, y, 1, "▕", th["gray"])
    right_txt = ""
    if app.live is not None and not app.events:
        right_txt = " waiting for first beacon…"
    elif app.live is not None and app.playing:
        right_txt = " %3d%%  LIVE · %d events  (q quits)" % (
            int(round(100.0 * (app.pos / app.duration))) if app.duration else 0,
            len(app.events))
    elif app.playing and app.duration > 0:
        eta = max(0.0, (app.duration - app.pos) / max(app.speed, 1e-9))
        right_txt = " %3d%%  ETA %s" % (
            int(round(100.0 * app.pos / app.duration)), fmt_dur(eta, False))
    elif app.events and app.pos >= app.duration:
        right_txt = " 100%  COMPLETE"
    else:
        right_txt = " %3d%%  PAUSED" % (
            int(round(100.0 * (app.pos / app.duration))) if app.duration else 0)
    bar_x = 2
    bar_w = max(8, W - 2 - len(right_txt) - 4)
    frac = (app.pos / app.duration) if app.duration > 0 else (
        1.0 if app.events else 0.0)
    draw_bar(scr, y, bar_x, bar_w, frac, th, "accent", "yellow")
    put(scr, y, bar_x + bar_w + 1, "▏", th["gray"])
    put(scr, y, bar_x + bar_w + 2, right_txt, th["white"], W - (bar_x + bar_w + 2) - 1)

    # line 3: separator
    put(scr, 3, 0, "─" * W, th["gray"] | curses.A_DIM)


def draw_chain(scr, app, th, y, x, h, w):
    title = "CHAIN · %s" % app.grp.label
    iy, ix, ih, iw = draw_box(scr, y, x, h, w, title, th, "teal")
    if ih <= 0 or iw <= 0:
        return
    state = app.state
    row = iy

    # checkpoint chips, wrapped over up to 3 rows
    chips = make_chips(state, app.revealed, len(app.events), app.sel)
    cxp = ix
    used_rows = 0
    max_chip_rows = 3 if ih >= 7 else (2 if ih >= 5 else 1)
    for label, icon, color, _ in chips:
        txt = "%s %s" % (icon, label)
        need = len(txt) + 1
        if cxp + len(txt) > ix + iw:
            if used_rows + 1 >= max_chip_rows:
                if cxp < ix + iw - 1:
                    put(scr, row, cxp, "…", th["gray"])
                break
            used_rows += 1
            row += 1
            cxp = ix
        attr = th[color] | (curses.A_BOLD if color != "gray" else 0)
        put(scr, row, cxp, txt, attr)
        cxp += len(txt) + 1
    row += 1

    # stage pills, 4 per row (or adaptive)
    stage_names = list(state.stages.keys())
    # keep the standard order, append extras
    pills = []
    active_stage = None
    dead_stage = None
    for st in stage_names:
        info = state.stages[st]
        if info.stage_idx is not None:
            status = "done"
        elif info.in_idx is not None:
            if app.revealed >= len(app.events):
                status = "dead"
                dead_stage = st
            else:
                status = "active"
        else:
            status = "pending"
        if status == "active":
            active_stage = st
        pills.append((st, status))

    if row < iy + ih:
        # choose columns that fit: "icon label" plus 2 spaces
        colw = max(10, min(14, (iw // 4) if iw >= 32 else iw // 2))
        cols = max(1, iw // colw)
        pr = row
        pc = 0
        max_stage_rows = max(1, min(3, (iy + ih - row) - 1))
        rows_used = 0
        for idx_p, (st, status) in enumerate(pills):
            c = idx_p % cols
            r = idx_p // cols
            if r >= max_stage_rows:
                break
            rows_used = max(rows_used, r + 1)
            px = ix + c * colw
            py = row + r
            label = STAGE_SHORT.get(st, st)
            if status == "done":
                info = state.stages[st]
                txt = "✓ %s" % label
                if info.n is not None and colw >= len(txt) + len(str(info.n)) + 2:
                    txt += " %d" % info.n
                put(scr, py, px, fit_text(txt, colw - 1), th["green"] | curses.A_BOLD)
            elif status == "active":
                sym = SPINNER[(app.frame // 2) % len(SPINNER)] if app.playing else "▶"
                txt = "%s %s" % (sym, label)
                put(scr, py, px, fit_text(txt, colw - 1),
                    th["yellow"] | curses.A_BOLD | curses.A_REVERSE)
            elif status == "dead":
                txt = "✗ %s" % label
                put(scr, py, px, fit_text(txt, colw - 1), th["red"] | curses.A_BOLD)
            else:
                txt = "· %s" % label
                put(scr, py, px, fit_text(txt, colw - 1), th["gray"] | curses.A_DIM)
        row += rows_used
        if row > iy + ih:
            row = iy + ih

    # detail / summary line
    if row < iy + ih:
        detail = ""
        if active_stage:
            detail = "in/%s sent → awaiting stage/%s" % (active_stage, active_stage)
        elif dead_stage:
            detail = "in/%s sent · no stage/%s — died here" % (
                dead_stage, dead_stage)
        elif state.last_ev and state.last_ev.event.startswith("stage/"):
            info = state.stages.get(state.last_stage)
            bits = ["stage/%s returned" % state.last_stage]
            if info and info.n is not None:
                bits.append("n=%d" % info.n)
            if info and info.ms is not None:
                bits.append("%.0fms" % info.ms)
            detail = " · ".join(bits)
        elif state.last_ev:
            detail = event_note(state.last_ev)
        if detail:
            put(scr, row, ix, fit_text(detail, iw), th["gray"])
        row += 1

    # summary bottom line
    if row < iy + ih:
        summary = state.current_summary()
        color = "yellow"
        if state.D:
            color = "green"
        elif state.nofake or (state.wedge_stage() and app.revealed >= len(app.events)):
            color = "red"
        put(scr, row, ix, fit_text(summary, iw),
            th[color] | curses.A_BOLD)


def draw_heap(scr, app, th, y, x, h, w):
    title = "HEAP · R / 416-B geometry / known pointers"
    iy, ix, ih, iw = draw_box(scr, y, x, h, w, title, th, "magenta")
    if ih <= 0 or iw <= 0:
        return
    state = app.state
    row = iy
    R = state.R
    if R is None:
        put(scr, row, ix, fit_text(
            "R  —  waiting for /leak (fake Touch screenX)", iw), th["yellow"])
        row += 1
        if row < iy + ih:
            # empty scaffold so the panel still reads as a memory strip
            n_slots = max(7, min(21, (iw // 3) | 1))
            for i in range(n_slots):
                s = "██" if i == n_slots // 2 else "░░"
                col = th["gray"] | (curses.A_BOLD if i == n_slots // 2 else curses.A_DIM)
                put(scr, row, ix + i * 3, s, col)
            row += 1
        if row < iy + ih:
            put(scr, row, ix, fit_text(
                "leak readable at /leak once trigger fires", iw), th["gray"])
        return

    page = R & ~(PAGE - 1)
    off = R - page
    slot = off // CHUNK
    # line 0: R summary + current state, compact enough to avoid a separate row
    summary = "R %s  slot %d  off 0x%x" % (fmt_hex(R), slot, off)
    put(scr, row, ix, fit_text(summary, iw), th["magenta"] | curses.A_BOLD)
    sx = ix + len(fit_text(summary, iw))
    if state.D is not None:
        if state.D:
            state_txt, state_col = "  ·  LANDED D=%s" % fmt_hex(state.D), "green"
        else:
            state_txt, state_col = "  ·  D=0x0 (noland)", "yellow"
    elif state.screenX_is_R:
        state_txt, state_col = "  ·  screenX=R ✓", "teal"
    elif state.screenX_is_R is False:
        state_txt, state_col = "  ·  screenX≠R", "yellow"
    else:
        state_txt, state_col = "  ·  R leaked", "gray"
    if sx < ix + iw:
        put(scr, row, sx, fit_text(state_txt, ix + iw - sx),
            th[state_col] | curses.A_BOLD)
    row += 1

    # slot strip + short legend on the same line
    if row < iy + ih:
        legend = "  center █ = R · 416 B/slot"
        if iw < 48:
            legend = "  █=R · 416B"
        avail = max(3, (iw - len(legend)) // 2)
        if avail % 2 == 0:
            avail -= 1
        n_slots = max(3, min(17, avail))
        center = n_slots // 2
        known = {}
        for k, v in state.field_ints.items():
            if v is None or v == R:
                continue
            diff = v - R
            if diff % CHUNK == 0:
                idx2 = center + diff // CHUNK
                if 0 <= idx2 < n_slots:
                    known.setdefault(idx2, []).append(k)
        for i in range(n_slots):
            attrs = th["gray"] | curses.A_DIM
            cell = "░░"
            if i == center:
                cell = "██"
                attrs = th["magenta"] | curses.A_BOLD
            elif i in known:
                cell = "◆◆"
                attrs = th["teal"]
            put(scr, row, ix + i * 2, cell, attrs)
        lx = ix + n_slots * 2
        put(scr, row, lx, fit_text(legend, ix + iw - lx), th["gray"])
        row += 1

    # pointer table
    rows = state.pointer_rows()
    if row < iy + ih and rows:
        put(scr, row, ix, "%-2s %-13s %-16s %s" % (
            "", "field", "address", "relation"), th["gray"] | curses.A_DIM)
        row += 1
        left = max(0, iy + ih - row)
        if len(rows) > left:
            show = rows[:max(0, left - 1)]
            more = len(rows) - len(show)
        else:
            show = rows[:left]
            more = 0
        name_w = 13
        val_w = 18
        for name, val, rel, changed, kind in show:
            if row >= iy + ih:
                break
            mark = "Δ" if changed else " "
            c_attr = th["gray"]
            if rel.startswith("= R"):
                c_attr = th["magenta"] | curses.A_BOLD
            elif changed:
                c_attr = th["yellow"] | curses.A_BOLD
            elif rel in ("zero", "unparsed"):
                c_attr = th["gray"] | curses.A_DIM
            if name in state.latest_ptr_names:
                mark = "*" if not changed else "Δ"
            line = "%s %-13s %-18s %s" % (
                mark, fit_text(name, name_w), fit_text(fmt_hex(val), val_w), rel)
            put(scr, row, ix, fit_text(line, iw), c_attr)
            row += 1
        if more > 0 and row < iy + ih:
            put(scr, row, ix, "… +%d more known fields" % more, th["gray"])
    elif row < iy + ih:
        put(scr, row, ix, "no pointer fields in latest dump yet", th["gray"])


def draw_groom(scr, app, th, y, x, h, w):
    title = "GROOM · pool & heap ops"
    iy, ix, ih, iw = draw_box(scr, y, x, h, w, title, th, "blue")
    if ih <= 0 or iw <= 0:
        return
    state = app.state
    row = iy
    # pool line
    if state.pool_done:
        total = state.pool_total or 0
        label = "pool  %4d  %.1fs" % (total, (state.pool_done_ms or 0) / 1000.0)
        bar_w = max(6, iw - len(label) - 2)
        put(scr, row, ix, "pool", th["teal"])
        draw_bar(scr, row, ix + 6, bar_w, 1.0, th, "teal", "teal")
        put(scr, row, ix + 6 + bar_w + 2, label[6:], th["teal"])
        row += 1
    elif state.pool_seen:
        b = state.pool_b or 0
        ms = (state.pool_ms or 0) / 1000.0
        frac = (b / 255.0) if b else 0.02
        label = "b=%3d/255 %.1fs" % (b, ms)
        bar_w = max(6, iw - len(label) - 8)
        put(scr, row, ix, "pool", th["teal"])
        draw_bar(scr, row, ix + 6, bar_w, frac, th, "teal", "yellow")
        put(scr, row, ix + 6 + bar_w + 1, label, th["teal"])
        row += 1
    else:
        put(scr, row, ix, "pool  waiting for prewarm", th["gray"])
        row += 1

    # stage ops bars
    observed = [(st, info.n) for st, info in state.stages.items()
                if info.stage_idx is not None or info.in_idx is not None]
    if row >= iy + ih:
        return
    if not observed:
        put(scr, row, ix, fit_text(
            "stage heap ops appear when b3 enters the spray", iw), th["gray"])
        return
    avail = iy + ih - row
    # choose standard-order observed; ensure current active/last stage visible
    ordered = []
    for st in state.stages:
        info = state.stages[st]
        if info.stage_idx is not None or info.in_idx is not None:
            ordered.append((st, info.n))
    active = None
    for st in ordered:
        info = state.stages[st[0]]
        if info.in_idx is not None and info.stage_idx is None:
            active = st[0]
    chosen = ordered[:avail]
    if active and active not in [c[0] for c in chosen] and chosen:
        chosen[-1] = next((c for c in ordered if c[0] == active), chosen[-1])
        chosen.sort(key=lambda c: list(state.stages).index(c[0]))
    max_n = max([n for _, n in ordered if n is not None] + [1])
    more = len(ordered) - len(chosen)
    for st, n in chosen:
        if row >= iy + ih:
            break
        info = state.stages[st]
        is_active = info.in_idx is not None and info.stage_idx is None
        color = "yellow" if is_active else "teal" if info.stage_idx is not None else "gray"
        label = STAGE_SHORT.get(st, st)
        desc = STAGE_OPS.get(st, "stage")
        num = "%4d" % n if n is not None else "   ·"
        fixed = 6 + 1 + 4 + 1 + 1 + len(desc)
        bar_w = max(4, min(16, iw - fixed - 2))
        put(scr, row, ix, "%-6s %s " % (fit_text(label, 6), num), th[color])
        if n:
            frac = math.log1p(n) / math.log1p(max_n)
            draw_bar(scr, row, ix + 12, bar_w, frac, th, color, color)
        else:
            put(scr, row, ix + 12, "·" * bar_w, th["gray"] | curses.A_DIM)
        put(scr, row, ix + 12 + bar_w + 1,
            fit_text(desc, max(0, iw - 12 - bar_w - 1)), th["gray"])
        row += 1
    if more > 0 and row < iy + ih:
        put(scr, row, ix, "… +%d more stages" % more, th["gray"])


def _is_zero_val(v):
    if isinstance(v, str):
        iv = hexint(v)
        if iv is not None and v.strip().lower().startswith("0x"):
            return iv == 0
        try:
            return float(v) == 0.0
        except Exception:
            return False
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, float)):
        return v == 0
    return False


def payload_lines(ev, width, max_lines):
    p = ev.payload if isinstance(ev.payload, dict) else {}
    if not p:
        return []
    if set(p.keys()) == {"_raw"}:
        return [(None, ln) for ln in wrap_plain(
            str(p.get("_raw")), max(1, width))[:max_lines]]
    merged = {}
    if isinstance(p.get("dump"), dict):
        for k, v in p.items():
            if k != "dump" and not str(k).startswith("_") and k != "ua":
                merged[k] = v
        for k, v in p["dump"].items():
            merged.setdefault(k, v)
    elif isinstance(p.get("d"), dict):
        for k, v in p.items():
            if k != "d" and not str(k).startswith("_") and k != "ua":
                merged[k] = v
        for k, v in p["d"].items():
            merged.setdefault(k, v)
    else:
        for k, v in p.items():
            if not str(k).startswith("_") and k != "ua":
                merged[k] = v

    keys = list(merged.keys())
    meta_order = [
        "R", "D", "A", "round", "batch", "st", "n", "ms", "li", "j",
        "err", "ret", "ok", "aim", "hits", "mods", "tot", "mi", "o",
        "stale", "landed", "hit", "spray",
    ]
    meta_first = [k for k in meta_order if k in merged]
    if any(k in TOUCH_FIELDS for k in keys):
        touch_keys = [k for k in FIELD_ORDER
                      if k in merged and not _is_zero_val(merged[k])]
        order = [k for k in meta_first if k not in touch_keys]
        order += touch_keys
        order += [k for k in keys
                  if k not in order and k not in ("ptr", "screenX_is_R")]
        order += [k for k in ("screenX_is_R", "ptr") if k in merged]
    else:
        order = meta_first + [k for k in keys if k not in meta_first]

    lines = []
    seen = set()
    for k in order:
        if k in seen:
            continue
        seen.add(k)
        v = merged[k]
        val = _compact_val(v)
        line = "%s %s" % (k, val)
        for i, wrapped in enumerate(wrap_plain(line, max(1, width))):
            prefix = k if i == 0 else None
            lines.append((prefix, wrapped))
            if len(lines) >= max_lines:
                return lines
    return lines


def draw_now(scr, app, th, y, x, h, w):
    cur = app.current_event()
    title = "NOW · event"
    if cur:
        title = "NOW · %s · %s" % (fmt_dur(cur.play_t), cur.event)
    iy, ix, ih, iw = draw_box(scr, y, x, h, w, title, th, "yellow")
    if ih <= 0 or iw <= 0:
        return
    if cur is None:
        put(scr, iy, ix, "waiting for the first beacon…", th["gray"])
        return
    row = iy
    note = event_note(cur)
    for ln in wrap_plain(note, iw)[:1]:
        put(scr, row, ix, ln, th["yellow"] | curses.A_BOLD)
        row += 1
    if row >= iy + ih:
        return
    dt = 0.0
    if cur.idx > 0:
        dt = cur.play_t - app.events[cur.idx - 1].play_t
    # header line with raw tag + delta
    meta = "%s · +%.2fs since prev" % (cur.tag, dt)
    put(scr, row, ix, fit_text(meta, iw), th["gray"] | curses.A_DIM)
    row += 1
    max_lines = max(0, iy + ih - row)
    if max_lines == 0:
        return
    plines = payload_lines(cur, iw, max_lines)
    for k, line in plines:
        if row >= iy + ih:
            break
        if k and line.startswith(k + " "):
            put(scr, row, ix, k, th["accent"])
            rest = line[len(k):]
            put(scr, row, ix + len(k), rest, th["white"], iw - len(k))
        else:
            put(scr, row, ix, line, th["white"], iw)
        row += 1
    if not plines and row < iy + ih:
        put(scr, row, ix, "(no payload)", th["gray"] | curses.A_DIM)


def event_row_attr(ev, th):
    e = ev.event
    p = ev.payload if isinstance(ev.payload, dict) else {}
    if e == "done" and p.get("err"):
        return th["red"]
    if e == "nofake":
        return th["red"]
    if e.startswith("in/"):
        return th["yellow"]
    if e.startswith("stage/"):
        return th["green"]
    if e in ("leak", "D", "final") or e.startswith("batch"):
        return th["magenta"]
    if e.startswith("scan/") or e.startswith("spawn"):
        return th["blue"]
    if e.startswith("pool") or e.startswith("bigfill"):
        return th["teal"]
    if e in ("probe", "build", "s1built", "setup", "cv", "then", "aftrigger",
             "prealloc", "bigfill1"):
        return th["accent"]
    return th["white"]


def draw_events(scr, app, th, y, x, h, w):
    title = "EVENT STREAM · %d/%d" % (app.revealed, len(app.events))
    if app.scroll_back:
        title += " · scrolled -%d" % app.scroll_back
    else:
        title += " · follow"
    iy, ix, ih, iw = draw_box(scr, y, x, h, w, title, th, "teal")
    if ih <= 0 or iw <= 0:
        return
    evs = app.events[:app.revealed]
    if not evs:
        put(scr, iy, ix, "waiting for first beacon…", th["gray"])
        return
    end = max(1, len(evs) - app.scroll_back)
    start = max(0, end - ih)
    end = min(len(evs), end)
    # column widths
    idx_w = 4
    time_w = 8
    dt_w = 6
    tag_w = min(11, max(6, iw // 8))
    ev_w = min(17, max(10, iw // 5))
    for r, ev in enumerate(evs[start:end]):
        row = iy + r
        if row >= iy + ih:
            break
        is_cur = (ev.idx == app.revealed - 1)
        dt = 0.0 if ev.idx == 0 else ev.play_t - app.events[ev.idx - 1].play_t
        dt_txt = "%+5.1fs" % dt
        pv = preview_payload(ev, 180)
        line = "%3d %s %s %-*s %-*s %s" % (
            ev.idx + 1, fmt_dur(ev.play_t), dt_txt, tag_w,
            fit_text(ev.tag, tag_w), ev_w, fit_text(ev.event, ev_w), pv)
        if is_cur:
            put(scr, row, ix, fit_text(line, iw),
                curses.A_REVERSE | curses.A_BOLD)
        else:
            attr = event_row_attr(ev, th)
            # dim the index/time prefix a little by drawing in pieces
            prefix = "%3d %s %s " % (ev.idx + 1, fmt_dur(ev.play_t), dt_txt)
            put(scr, row, ix, prefix, th["gray"], iw)
            rest = "%-*s %-*s %s" % (
                tag_w, fit_text(ev.tag, tag_w), ev_w,
                fit_text(ev.event, ev_w), pv)
            put(scr, row, ix + len(prefix), fit_text(rest, max(0, iw - len(prefix))),
                attr)


def draw_footer(scr, app, th, H, W):
    y = H - 1
    put(scr, y, 0, " " * W, th["gray"])
    if app.status_msg:
        put(scr, y, 1, fit_text(app.status_msg, W - 2),
            th["yellow"] | curses.A_BOLD)
        return
    keys = [
        ("Space", "play/pause"), ("←/→", "step"), ("↑/↓", "log"),
        ("+/-", "speed"), ("g", "next"), ("t", "tag"), ("r", "restart"),
    ]
    right = "? help · q quit"
    limit = W - len(right) - 2
    x = 1
    for k, v in keys:
        txt = "%s %s" % (k, v)
        if x + len(txt) + 2 > limit:
            break
        put(scr, y, x, k, th["accent"] | curses.A_BOLD)
        x += len(k) + 1
        put(scr, y, x, v, th["gray"])
        x += len(v)
        put(scr, y, x, " · ", th["gray"])
        x += 3
    put(scr, y, W - len(right) - 1, right, th["gray"])
    if len(app.groups) > 1 and x + 12 < limit:
        extra = "tag %d/%d" % (app.sel + 1, len(app.groups))
        put(scr, y, limit - len(extra), extra, th["teal"])


def draw_help(scr, app, th, H, W):
    lines = [
        ("VISUALIZER — keys", th["magenta"] | curses.A_BOLD),
        ("", 0),
        ("Space       play / pause (at end: replay from start)", th["white"]),
        ("← / →       step one event backward / forward", th["white"]),
        ("↑ / ↓       scroll event stream (older / newer)", th["white"]),
        ("PgUp/PgDn   seek backward / forward by 10%", th["white"]),
        ("Home / End  seek start / end", th["white"]),
        ("g           jump to next unrevealed event", th["white"]),
        ("+ / -       speed up / slow down (×2)", th["white"]),
        ("t           cycle roll tags in the log", th["white"]),
        ("l           toggle loop playback", th["white"]),
        ("r           restart current roll", th["white"]),
        ("q / Esc     quit", th["white"]),
        ("", 0),
        ("LIVE (--follow): the log is polled; new beacons append without a",
         th["gray"]),
        ("restart.  The newest roll tag is followed until you press t; the",
         th["gray"]),
        ("view opens on the live edge (Home/r replays the roll from the top).",
         th["gray"]),
        ("", 0),
        ("Log formats: server beacons.log, pwn run.log BEACON lines, BCN",
         th["gray"]),
        ("stream/decoded logs, vphone raw /beacon/... logs.  Timestamp-less",
         th["gray"]),
        ("logs use a synthetic 0.5 s timeline.  The heap strip is a",
         th["gray"]),
        ("schematic centered on R; only labeled pointers are measured.", th["gray"]),
    ]
    box_h = min(H - 4, len(lines) + 2)
    box_w = min(W - 4, 78)
    by = max(1, (H - box_h) // 2)
    bx = max(1, (W - box_w) // 2)
    for r in range(by, by + box_h):
        put(scr, r, bx, " " * box_w, th["white"])
    iy, ix, ih, iw = draw_box(scr, by, bx, box_h, box_w, "HELP", th, "magenta")
    for i, (txt, attr) in enumerate(lines[:ih]):
        put(scr, iy + i, ix, fit_text(txt, iw), attr)


def draw(scr, app, th):
    H, W = scr.getmaxyx()
    scr.erase()
    if H < 16 or W < 68:
        msg = "visualizer needs at least 68×16 (now %d×%d)" % (W, H)
        put(scr, H // 2, max(0, (W - len(msg)) // 2), fit_text(msg, W),
            th["yellow"] | curses.A_BOLD)
        scr.refresh()
        return
    draw_header(scr, app, th, W)
    footer_y = H - 1
    body_y = 4
    body_h = footer_y - body_y
    if body_h < 10:
        body_h = max(1, H - body_y - 1)

    if body_h >= 30:
        events_h, mid_h = 8, 11
    elif body_h >= 23:
        events_h, mid_h = 6, 9
    else:
        events_h, mid_h = 5, 6
    top_h = body_h - events_h - mid_h
    if top_h < 8:
        # squeeze middle/events first on tiny terminals
        deficit = 8 - top_h
        take_mid = min(deficit, max(0, mid_h - 5))
        mid_h -= take_mid
        deficit -= take_mid
        take_ev = min(deficit, max(0, events_h - 4))
        events_h -= take_ev
        top_h = body_h - events_h - mid_h

    left_w = max(34, int(W * 0.44))
    right_w = W - left_w
    draw_chain(scr, app, th, body_y, 0, top_h, left_w)
    draw_heap(scr, app, th, body_y, left_w, top_h, right_w)

    mid_y = body_y + top_h
    groom_w = max(32, int(W * 0.38))
    draw_groom(scr, app, th, mid_y, 0, mid_h, groom_w)
    draw_now(scr, app, th, mid_y, groom_w, mid_h, W - groom_w)

    ev_y = mid_y + mid_h
    draw_events(scr, app, th, ev_y, 0, events_h, W)
    draw_footer(scr, app, th, H, W)
    if app.help:
        draw_help(scr, app, th, H, W)
    scr.refresh()


# ---------------------------------------------------------------------------
# main / input loop

def decode_escape(stdscr):
    """Decode common terminal escape sequences ourselves (tmux's End etc. can
    disagree with terminfo).  Return a curses key constant, 27 for a lone Esc,
    or None for an unknown sequence."""
    stdscr.timeout(25)
    nxt = stdscr.getch()
    if nxt == -1:
        stdscr.timeout(50)
        return 27
    if nxt not in (ord("["), ord("O")):
        stdscr.timeout(50)
        return None
    buf = chr(nxt)
    stdscr.timeout(15)
    while len(buf) < 8:
        c = stdscr.getch()
        if c == -1:
            break
        if c < 256:
            buf += chr(c)
            if c == ord("~") or chr(c).isalpha():
                break
    stdscr.timeout(50)
    mapping = {
        "[A": curses.KEY_UP, "OA": curses.KEY_UP,
        "[B": curses.KEY_DOWN, "OB": curses.KEY_DOWN,
        "[C": curses.KEY_RIGHT, "OC": curses.KEY_RIGHT,
        "[D": curses.KEY_LEFT, "OD": curses.KEY_LEFT,
        "[H": curses.KEY_HOME, "OH": curses.KEY_HOME,
        "[1~": curses.KEY_HOME, "[7~": curses.KEY_HOME,
        "[F": curses.KEY_END, "OF": curses.KEY_END,
        "[4~": curses.KEY_END, "[8~": curses.KEY_END,
        "[5~": curses.KEY_PPAGE, "[6~": curses.KEY_NPAGE,
    }
    return mapping.get(buf)


def run_ui(stdscr, app, use_color):
    try:
        curses.curs_set(0)
    except Exception:
        pass
    stdscr.keypad(True)
    stdscr.timeout(50)
    th = Theme(stdscr, use_color)

    while True:
        app.refresh_live()
        app.tick()
        draw(stdscr, app, th)
        try:
            ch = stdscr.getch()
        except KeyboardInterrupt:
            return
        if ch == -1:
            continue
        if app.help:
            app.help = False
            continue
        if ch in (ord("q"), ord("Q")):
            return
        if ch == 27:
            ch2 = decode_escape(stdscr)
            if ch2 == 27:
                return
            if ch2 is None:
                continue
            ch = ch2
        if ch == ord(" "):
            app.toggle_play()
        elif ch == curses.KEY_LEFT:
            app.step_event(-1)
        elif ch == curses.KEY_RIGHT:
            app.step_event(1)
        elif ch == curses.KEY_UP:
            max_back = max(0, app.revealed - 1)
            app.scroll_back = min(max_back, app.scroll_back + 1)
        elif ch == curses.KEY_DOWN:
            app.scroll_back = max(0, app.scroll_back - 1)
        elif ch == curses.KEY_PPAGE:
            app.seek_frac(max(0.0, app.pos / max(app.duration, 1e-9) - 0.10))
        elif ch == curses.KEY_NPAGE:
            app.seek_frac(min(1.0, app.pos / max(app.duration, 1e-9) + 0.10))
        elif ch == curses.KEY_HOME:
            app.seek_frac(0.0)
        elif ch == curses.KEY_END:
            app.seek_frac(1.0)
        elif ch == curses.KEY_RESIZE:
            pass
        elif ch in (ord("+"), ord("="), ord("]")):
            app.adjust_speed(2.0)
        elif ch in (ord("-"), ord("_"), ord("[")):
            app.adjust_speed(0.5)
        elif ch in (ord("g"), ord("G")):
            app.jump_to_next_event()
        elif ch == ord("r"):
            app.restart()
        elif ch in (ord("t"), ord("T")):
            if len(app.groups) > 1:
                app.auto_tag = False
                app.switch_group(1)
                app.flash("tag %s (%d/%d) · manual" % (
                    app.grp.label, app.sel + 1, len(app.groups)))
        elif ch == ord("l"):
            app.loop = not app.loop
            app.flash("loop %s" % ("on" if app.loop else "off"))
        elif ch in (ord("?"), ord("h")):
            app.help = True
        elif ch == ord("k"):
            max_back = max(0, app.revealed - 1)
            app.scroll_back = min(max_back, app.scroll_back + 1)
        elif ch == ord("j"):
            app.scroll_back = max(0, app.scroll_back - 1)


# ---------------------------------------------------------------------------
# module API (also usable from pwn_foreground in a separate viewer process)

__all__ = [
    "Event", "RunGroup", "RunState", "App", "Theme",
    "load_groups", "groups_from_records", "choose_groups", "active_group",
    "LiveTail", "LiveFeed", "run_replay", "replay", "replay_live", "main",
]


def choose_groups(groups, tag=None):
    """Filter loaded groups by roll tag/display label (None -> all)."""
    if not tag:
        return list(groups)
    wanted = str(tag).strip()
    return [g for g in groups
            if g.root == wanted or g.label == wanted]


def run_replay(groups, path="<memory>", sel=0, speed=2.0, loop=False,
               paused=False, use_color=True, live=None, auto_tag=True):
    """Run the interactive curses visualiser over already-loaded groups.

    `live` is a LiveFeed: the UI then polls it every frame and grafts new
    beacons onto the current view.  Returns the App instance after the user
    quits (useful for tests / embedding).
    """
    if not groups and live is None:
        raise ValueError("no beacon groups to display")
    if groups:
        sel = max(0, min(len(groups) - 1, int(sel)))
    try:
        locale.setlocale(locale.LC_ALL, "")
    except Exception:
        pass
    app = App(path, groups, sel=sel, speed=speed, loop=loop,
              use_color=use_color, paused=paused, live=live,
              auto_tag=auto_tag)
    try:
        curses.wrapper(run_ui, app, use_color)
    except KeyboardInterrupt:
        pass
    return app


def replay(path, tag=None, speed=2.0, loop=False, paused=False,
           use_color=True, min_gap=0.20, synth_gap=0.5):
    """Load PATH, pick TAG (or the richest roll), and run the visualiser."""
    groups = load_groups(path, min_gap=max(0.0, float(min_gap)),
                         synth_gap=max(0.01, float(synth_gap)))
    if not groups:
        raise ValueError("no beacon lines found in %s" % path)
    groups = choose_groups(groups, tag)
    if not groups:
        raise KeyError("tag %r not found" % tag)
    return run_replay(groups, path=path, speed=speed, loop=loop,
                      paused=paused, use_color=use_color)


def tty_ok():
    """True when curses has an interactive terminal to work with."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def replay_live(path, tag=None, speed=1.0, loop=False, paused=False,
                use_color=True, min_gap=0.20, synth_gap=0.5,
                poll_interval=0.35, prefix=None):
    """Follow PATH while it is being appended to, and run the visualiser.

    Opens on the newest (active) roll at its live edge unless TAG pins one.
    Returns the App after the user quits; raises RuntimeError with a readable
    message when there is no interactive terminal.
    """
    if not tty_ok():
        raise RuntimeError(
            "the visualiser needs an interactive terminal (curses); "
            "run it from a terminal")
    feed = LiveFeed(path, tag=tag, min_gap=min_gap, synth_gap=synth_gap,
                    poll_interval=poll_interval, prefix=prefix)
    sel = 0
    groups = feed.groups
    act = feed.active() if not tag else None
    if act is not None:
        for i, g in enumerate(groups):
            if g is act:
                sel = i
                break
    return run_replay(groups, path=path, sel=sel, speed=speed, loop=loop,
                      paused=paused, use_color=use_color, live=feed,
                      auto_tag=not tag)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="visualizer.py",
        description="Replay and visualise beacon logs in a TUI.")
    ap.add_argument("file", help="beacon log (beacons.log, run.log, raw vphone log, ...)")
    ap.add_argument("-t", "--tag", default=None,
                    help="roll tag to show (default: richest run in the file; "
                         "with --follow: the newest/active roll)")
    ap.add_argument("-s", "--speed", type=float, default=None,
                    help="initial playback speed multiplier (default 2.0 ×; "
                         "--follow defaults to 1.0 ×)")
    ap.add_argument("--loop", action="store_true", help="loop playback")
    ap.add_argument("--paused", action="store_true",
                    help="start paused at the beginning")
    ap.add_argument("-f", "--follow", "--live", dest="follow",
                    action="store_true",
                    help="follow a log that is still being written: poll for "
                         "new beacons, keep the view live, auto-follow the "
                         "newest roll tag (created if missing)")
    ap.add_argument("--poll", type=float, default=0.35,
                    metavar="SECS",
                    help="follow poll interval in seconds (default 0.35)")
    ap.add_argument("--prefix", default=None,
                    help="with --follow: only follow rolls whose tag starts "
                         "with PREFIX (e.g. vz1)")
    ap.add_argument("--min-gap", type=float, default=0.20,
                    help="minimum seconds between events on timestamped logs "
                         "(keeps same-second bursts watchable; default 0.20)")
    ap.add_argument("--synth-gap", type=float, default=0.5,
                    help="seconds between events when a log has no timestamps "
                         "(default 0.5)")
    ap.add_argument("--no-color", action="store_true", help="disable color")
    ap.add_argument("--list-tags", action="store_true",
                    help="list detected roll tags and exit")
    args = ap.parse_args(argv)

    if args.speed is None:
        args.speed = 1.0 if args.follow else 2.0
    if args.speed <= 0:
        ap.error("--speed must be > 0")
    if args.poll <= 0:
        ap.error("--poll must be > 0")

    if args.follow:
        if args.list_tags:
            if not os.path.exists(args.file):
                ap.error("no such file: %s" % args.file)
            groups = load_groups(args.file, min_gap=max(0.0, args.min_gap),
                                 synth_gap=max(0.01, args.synth_gap))
            groups = choose_groups(groups, args.tag)
            for g in groups:
                print("%-14s %4d events  %-22s %s" % (
                    g.label, len(g.events), g.outcome,
                    "timestamps" if g.has_real_time else "synthetic"))
            return 0
        if not tty_ok():
            print("visualizer: --follow needs an interactive terminal "
                  "(curses).", file=sys.stderr)
            print("  Start the pwn normally, then attach from a terminal:\n"
                  "      %s --follow %s" % (os.path.basename(sys.argv[0])
                                           or "visualizer.py", args.file),
                  file=sys.stderr)
            return 3
        try:
            replay_live(args.file, tag=args.tag,
                        speed=args.speed,
                        loop=args.loop, paused=args.paused,
                        use_color=not args.no_color,
                        min_gap=max(0.0, args.min_gap),
                        synth_gap=max(0.01, args.synth_gap),
                        poll_interval=args.poll, prefix=args.prefix)
        except (RuntimeError, OSError, curses.error) as exc:
            print("visualizer: %s" % exc, file=sys.stderr)
            print("  Attach later with: visualizer.py --follow %s"
                  % args.file, file=sys.stderr)
            return 3
        return 0

    if not os.path.exists(args.file):
        ap.error("no such file: %s" % args.file)
    try:
        groups = load_groups(args.file, min_gap=max(0.0, args.min_gap),
                             synth_gap=max(0.01, args.synth_gap))
    except OSError as exc:
        ap.error("cannot read %s: %s" % (args.file, exc))
    if not groups:
        print("visualizer: no beacon lines found in %s" % args.file,
              file=sys.stderr)
        return 1
    if args.tag:
        filtered = choose_groups(groups, args.tag)
        if not filtered:
            print("visualizer: tag %r not found (available: %s)" % (
                args.tag.strip(), ", ".join(g.label for g in groups)),
                file=sys.stderr)
            return 2
        groups = filtered
    if args.list_tags:
        for g in groups:
            print("%-14s %4d events  %-22s %s" % (
                g.label, len(g.events), g.outcome,
                "timestamps" if g.has_real_time else "synthetic"))
        return 0

    run_replay(groups, path=args.file, sel=0, speed=args.speed,
               loop=args.loop, paused=args.paused,
               use_color=not args.no_color)
    return 0


if __name__ == "__main__":
    sys.exit(main())
