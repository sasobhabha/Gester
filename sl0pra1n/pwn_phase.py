#!/usr/bin/env python3
"""pwn_phase.py -- data/state/phase.json: where the pwn is, right now.

A3 of RESEARCH.md §1.7.1, designed in RESEARCH.md §1.7.2.  The phone's screen is blank by design from the ?iso=1 quiesce (just
before the aimed free) until the nc-native panel attaches -- the whole release
-> reclaim -> install -> rows stretch.  The pwn, however, KNOWS where the roll
is: the PhaseClock (pwn_supervisor.py) already tails run.log and beacons.log
every 5 s.  This module is the missing piece: it persists that knowledge as
ONE small JSON file a host-side reader can poll during the blank window.

What a host UI does with it (RESEARCH.md §1.7.2, still future):
  * `GET /live/phase` on server.py becomes a 5-line handler that cats this
    file (additive, like /live/summary -- no existing key changes);
  * index.html gains a live card above the verdict card that renders
    state/stage/phase_s/silence_s and a `next` line;
  * the liveness bug (a running roll renders as a failure) is fixed by
    `headline()`/`_verdict_fields()` reading `state`: "running"/"holding"
    must never render as a verdict.

Contract (all rules from RESEARCH.md §1.7.2):
  * FILE FIRST, STREAM SECOND -- write failures are swallowed; phase.json
    never appears in the stream, never blocks, never raises into the driver;
  * ATOMIC -- <path>.tmp in the same directory, then os.replace(): a reader
    either sees the whole previous snapshot or the whole new one, never a
    torn file.  os.replace on the same filesystem is atomic on APFS/ext4;
  * TOLERANT -- a missing parent directory is created on the first write; if
    it cannot be, the writer disables itself (write() returns False forever,
    and nothing else changes);
  * NO HOT PATH -- called from the 5 s phase watcher, the 30 s hold sampler
    and a handful of attempt boundaries; NEVER from the beacon path, logline
    or any per-beacon code;
  * NO SECRETS -- pid/udid/port/target are the same values data/state/
    target.env already publishes for the same purpose (the device claim);
    no tokens, no cookies, no page payloads, no crash bodies.

Schema (v1, keys in this order, stable for human readers):

  {"v": 1,
   "hb": "2026-12-19T12:51:32Z",   heartbeat: when THIS snapshot was written
   "state": "running",             running|stalled|holding|decided|idle
   "stage": "landing",             boot|launch|nav|landing|install|rows|
                                   restored|hold|decided|idle
   "since": "2026-12-19T12:47:05Z" when the current stage began
   "tag": "c43d",                  the roll's tag (a run id)
   "attempt": 1, "roll": 4, "rolls": 12,
   "phase_s": 174.2,               seconds inside the current stage
   "silence_s": 17.6,              seconds since the roll's last own evidence
   "last_beacon": {"name": "pool", "hb": "2026-12-19T12:51:20Z"},
   "ladder": ["nav", "D"],         chain milestones reached, in order
   "verdict": "",                  set when state=decided: the class
   "d": null, "death": "", "wedge_phase": null, "hold_s": null, "rc": null,
   "next": "",                     the one-line NEXT hint (see NEXT below)
   "dir": "data/runs/c43d",        this roll's evidence directory
   "pid": 73355, "udid": "...", "port": 8443,
   "target": "air", "prefix": "c43"}

`pct` is deliberately absent: the honest progress signal today is the
ladder + phase_s + silence_s trio; a future slice may parse the /pool beacon
payload (b/256, RESEARCH.md §1.7.2) and add "pct": 0.75 without breaking any
reader (additive keys only).

Reading it: pwn_phase.read_phase(path) -> dict or None (torn/missing/invalid
files read as None, never raise); pwn_phase.age_s(doc) -> seconds since the
heartbeat (the caller passes its own now() so tests are deterministic).  A
reader that sees state=running but age_s() > silence threshold should render
STALLED -- per-phase thresholds are RESEARCH.md §1.7.2 table.

Usage (pwn_driver.py already wires this):

    import pwn_phase
    pw = pwn_phase.PhaseWriter(os.path.join(cfg.state, "phase.json"),
                               meta={"pid": os.getpid(), ...})
    pw.write(tag="c43a", stage="boot", state="running")   # never raises
    doc = pwn_phase.read_phase(path)
"""

import calendar
import json
import os
import time

__all__ = ["PhaseWriter", "read_phase", "age_s", "iso_z", "NEXT", "STAGES"]

# The stage ladder, in order.  boot..launch are driver-side (before any page
# load); nav..restored mirror PhaseClock.ORDER (pwn_supervisor.py) lowercased,
# which is where the roll is between "nav ok" and "/pl/restored"; hold is the
# gated park; decided/idle end the story.
STAGES = ("boot", "launch", "nav", "landing", "install", "rows",
          "restored", "hold", "decided", "idle")

# One-line NEXT hints (RESEARCH.md §1.7.2 blame table, the subset a decided
# roll can state without new evidence).  Empty string = "nothing to do".
NEXT = {
    "landed": "landed: the chain completed on this roll -- evidence is in "
              "the run dir; the tab may still be parked (hold)",
    "gated": "gated: the sweep stopped on purpose; the tab is still parked "
             "on the device (the hold is the observability)",
    "holding": "hold: by design the hold ends only on a renderer death or "
               "when the operator stops the pwn",
    "noland": "chain walked, no primitive this roll -- re-roll",
    "nofake": "landing lottery loss (no stale Touch slot existed) -- not a "
              "pwn fault; re-roll",
    "errfonts": "font-load failure at /done -- page asset/serving fault, "
                "not the chain",
    "wedge": "wedge: the phase deadline expired with no beacon -- re-roll "
             "(--verbose 2 shows the TICK heartbeat)",
}


def iso_z(t=None):
    """The pwn's own timestamp shape (pwn_stream.stamp()): ...Z, UTC."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def age_s(doc, now=None):
    """Seconds since the snapshot's heartbeat; None when unreadable.

    The caller passes `now` (epoch float) so tests and host UIs are
    deterministic; both sides use UTC, so no local timezone ever leaks in.
    """
    if not doc or not isinstance(doc.get("hb"), str):
        return None
    try:
        # calendar.timegm is the inverse of time.gmtime: the pwn's stamps are
        # UTC ("...Z"), so local time (time.mktime) must never enter this.
        hb = calendar.timegm(time.strptime(doc["hb"], "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None
    return round((now if now is not None else time.time()) - hb, 1)


def read_phase(path):
    """The reader a host UI (or a one-shot `cat`-and-parse) calls.

    Returns the dict, or None when the file is missing, torn or not the
    schema's shape (v != 1).  Never raises: an unreadable phase.json must
    degrade to "unknown", not break the page that renders it.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("v") != 1:
        return None
    return doc


class PhaseWriter(object):
    """One atomic JSON snapshot of where the pwn is; never raises.

    `write(**fields)` merges the given fields into the retained snapshot
    (fields not named stay from the previous write -- the driver calls at
    coarse boundaries) and replaces the file atomically.  The stage change
    bookkeeping (the `since` timestamp) is the writer's job, so callers stay
    one-liners.  Returns True when the file landed, False otherwise (a
    False return is never an error the driver should act on).
    """

    KEYS = ("v", "hb", "state", "stage", "since", "tag", "attempt", "roll",
            "rolls", "phase_s", "silence_s", "last_beacon", "ladder",
            "verdict", "d", "death", "wedge_phase", "hold_s", "rc", "next",
            "dir", "pid", "udid", "port", "target", "prefix",
            # RESEARCH.md §3.3.4 (additive): the page-level liveness verdict
            # and the crash summary the hold ended/samples with
            "page_state", "page_reloads", "crashes_today")

    def __init__(self, path, meta=None):
        self.path = path or ""
        self.doc = {"v": 1}
        self.enabled = bool(self.path)
        self._last_stage = None
        if meta:
            # static identity: the same facts target.env publishes
            for k in ("pid", "udid", "port", "target", "prefix", "rolls"):
                if meta.get(k) is not None:
                    self.doc[k] = meta[k]
        if self.enabled:
            # tolerate a missing dir from the start (a foreground pwn creates
            # data/state only at sweep start)
            try:
                os.makedirs(os.path.dirname(self.path) or ".",
                            exist_ok=True)
            except OSError:
                self.enabled = False

    # -- one atomic replace -------------------------------------------------
    def write(self, **fields):
        if not self.enabled:
            return False
        try:
            now_z = iso_z()
            doc = self.doc
            stage = fields.get("stage")
            if stage is not None:
                doc["stage"] = stage
                if stage != self._last_stage:
                    doc["since"] = now_z
                    self._last_stage = stage
            if fields.get("last_beacon"):
                doc["last_beacon"] = {"name": fields["last_beacon"],
                                      "hb": now_z}
            for k, val in fields.items():
                if k in ("last_beacon", "stage"):
                    continue
                if val is not None or k in ("verdict", "next", "hold_s",
                                            "wedge_phase", "d", "rc"):
                    doc[k] = val
            doc["hb"] = now_z
            body = json.dumps({k: doc.get(k) for k in self.KEYS
                               if k in doc})
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(body)
                fh.flush()
            os.replace(tmp, self.path)
            return True
        except Exception:
            # a status file may never break the pwn: swallow, stay quiet,
            # and try again on the next boundary (the .tmp litter is at most
            # one file and is replaced, not appended, next time)
            return False
