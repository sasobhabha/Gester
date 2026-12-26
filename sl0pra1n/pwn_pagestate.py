# Every page tells you when it is about to die.  This one beacons.
"""pwn_pagestate.py -- page-level liveness/reload detection for the hold.

Why (RESEARCH.md §2.4.3; RESEARCH.md §3.3.4):

The probe-less hold (W18_AUTOMATION=off) is process-only: WebContent pid
count + crash-store delta.  It CANNOT see a page restart.  The 20:20Z case
is the proof: three same-URL reloads of the chain page under
"READY HOLD ... wc_pids=2 crash=none" for hours, the re-run died on
`done err="no-fake"`, and the hold still looked healthy.  A JS probe would
close the blind spot but can wedge the renderer; this module closes it from
OUTSIDE the renderer, read-only, with no page change and no HID:

  * reload counter -- every GET of the chain page URL for the tag is one
    document load; GETs beyond the first are reloads.  Source: the server's
    own access log, data/w18-events.jsonl `req` rows (the same file /status
    reads).  `/r/<tag>` 302 hops are counted separately as `opens`.
  * page heartbeat -- data/beacons.log already carries the page's own
    beacons (probe/build/s1built/pool/pooldone/.../sum/done/pl/restored).
    The last one is the page's heartbeat: `hb_age` seconds old, and its
    stage says whether the current chain run reached a terminal boundary.
  * page_state -- unknown / alive / reloaded / stale, computed from the two
    above (PageTracker.sample()).  The driver adds it to the HOLD line,
    phase.json and the attempt record; W18_PAGESTATE_END may opt it into
    the death policy (pwn_supervisor.hold_should_end_no_probe).

Cost per 30 s hold sample: two incremental tail reads (offsets only
advance; a shrunk or replaced file -- rotation -- resets them, and a line
still being written waits whole for the next read).  Never raises: a
missing or malformed log degrades to `unknown`, never into the hold loop.
No JS probe, no page edit, no HID: chain semantics are untouched.
"""
import calendar
import json
import os
import re
import time
import urllib.parse

__all__ = ["PageTracker", "describe", "unknown_sample", "PAGE_NAME",
           "RUN_START_BEACONS", "TERMINAL_BEACONS", "TRIGGER_STAGES",
           "STALE_S", "FRESH_S"]

# The served chain page (server.py PAGE; pwn_backend_air.bk_default_page).
PAGE_NAME = "w18-gcquiet4-gck-quiet2-pq.html"

# Beacon stages that OPEN a chain run (each run of the page emits one of
# these; a reload re-runs the chain and re-emits them).
RUN_START_BEACONS = ("probe", "build", "s1built", "pool")

# Beacon stages that CLOSE a chain run (the run reached a terminal boundary:
# done/sum are the chain's own end beacons, nc/done the row summary,
# pl/restored the defuse pass, final/hold/holdend the arroll markers).
TERMINAL_BEACONS = ("done", "sum", "nc/done", "pl/restored", "final",
                    "hold", "holdend")

# Beacons that mark the trigger/landing phase of a run.  Any document GET
# after one of these on the same tag is an unexpected post-trigger reload
# (never the deliberate nofake eval reload, which happens earlier).
# NOTE: do NOT include bare "aftrigger": the cold first load emits
# /aftrigger {"fired":false} before nofake, and the deliberate eval reload
# GET follows it.  Only second-load trigger/landing stages belong here.
TRIGGER_STAGES = ("then", "pdet", "leak", "batch1", "D", "t4",
                  "cont/trig", "cont/a0")

# A run that is open but silent this long is stale (a held page AFTER its
# terminal beacon is never stale -- quiet is normal there).  The Air pool
# decode alone runs ~350 s and beacons at least every ~60 s, so 900 s is
# generous; tests shrink it.
STALE_S = 900.0
# Beacons fresher than this count as "the page is reporting right now".
FRESH_S = 120.0

# Bound on the in-memory beacon tail (a months-old hold beacons continuously;
# only the recent tail decides the state).
_BCN_KEEP = 4000

# One line longer than this with no newline yet is junk, not a torn write
# (every line the pwn logs is far smaller): skip it instead of re-reading it.
_LINE_MAX = 1 << 20


def _ts_epoch(stamp):
    """'2026-12-19T20:24:27Z' or '...27.123Z' -> epoch float (None on junk)."""
    if not stamp:
        return None
    try:
        base = calendar.timegm(time.strptime(stamp[:19],
                                             "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None
    tail = str(stamp)[19:]
    if tail.startswith("."):
        m = re.match(r"\.(\d+)", tail)
        if m:
            base = float(base) + float("0." + m.group(1))
    return base


def describe(ps):
    """The HOLD-line fragment for one sample() verdict dict."""
    hb = ps.get("hb_age")
    return "page=%s reloads=%d hb=%s" % (
        ps.get("state", "unknown"), ps.get("reloads", 0),
        ("%.0fs" % hb) if hb is not None else "-")


def unknown_sample(opens=0):
    """The verdict for 'no evidence' -- also what the driver falls back to
    when the tracker itself fails: every key sample() can return is here."""
    return {"state": "unknown", "reloads": 0, "same_url_reloads": 0,
            "opens": opens, "page_gets": 0, "hb_age": None,
            "last_beacon": None, "chain_runs": 0, "terminal": False,
            "reload_after_nofake": False, "reload_after_trigger": False,
            "evidence": 0,
            "epoch": None, "epoch_verified": False, "fq_unverified": False,
            "clean_start_ok": True, "clean_start_violations": [],
            "restored_full_url": False}


class PageTracker(object):
    """One tag's page liveness, from the logs the pwn already keeps.

    Read-only: tails data/beacons.log (the page's own beacons) and
    data/w18-events.jsonl (the server's req rows) incrementally.  Never
    raises: a missing or malformed log degrades to `unknown`, never into
    the hold loop.  `sample(now)` is the whole API the driver needs.
    """

    def __init__(self, data_dir, tag, page=PAGE_NAME, stale_s=STALE_S,
                 fresh_s=FRESH_S):
        self.data = data_dir or ""
        self.tag = tag or ""
        self.page = page
        self.stale_s = float(stale_s)
        self.fresh_s = float(fresh_s)
        self._off_bcn = 0
        self._off_ev = 0
        self._id_bcn = None       # (st_dev, st_ino) of each log: a file that
        self._id_ev = None        # was REPLACED restarts its tail at 0
        self._bcn = []          # [(epoch, stage)] in arrival order
        self._gets = []         # [(seq, epoch, q-dict)] this tag's page GETs
        self._opens = 0         # /r/<tag> 302 hops (open attempts)
        self._open_seqs = []    # [(seq, ts)] this tag's /r hops in order
        self._all_opens = []    # [(seq, ts, tag)] every /r hop seen
        self._all_docs = []     # doc GETs (any tag) after scan start
        self._epochs = []       # kind=fq records in arrival order
        self._seq = 0           # event-file arrival ordinal (epoch boundary)
        self._nofake_ts = []    # epochs of `nofake` beacons (self-retry hint)

    # ------------------------------------------------------------ scanning
    def _tail(self, path, off, ident):
        """(new_offset, identity, text): the COMPLETE lines the file grew by
        since `off`.  Read-only, never raises: a missing file gives
        (off, ident, '').

        * Rotation -- a file replaced under us (new inode) or truncated
          (shrank) -- restarts at 0.  Size alone is not enough: a log
          recreated and already regrown past `off` would be read mid-line.
        * A trailing line the writer has not finished (no newline yet) is
          NOT consumed: the offset stops after the last newline, so that
          line is read whole next time instead of parsed torn and then
          lost.  Byte offsets, so a multi-byte character split by the cut
          cannot misalign the next read (no UTF-8 sequence holds 0x0A)."""
        try:
            with open(path, "rb") as fh:
                st = os.fstat(fh.fileno())
                ident_now = (st.st_dev, st.st_ino)
                if ident is not None and ident_now != ident:
                    off = 0
                elif st.st_size < off:
                    off = 0
                if st.st_size <= off:
                    return off, ident_now, ""
                fh.seek(off)
                data = fh.read()
        except OSError:
            return off, ident, ""
        cut = data.rfind(b"\n")
        if cut < 0:
            if len(data) > _LINE_MAX:
                return off + len(data), ident_now, ""
            return off, ident_now, ""
        return (off + cut + 1, ident_now,
                data[:cut + 1].decode("utf-8", "replace"))

    def _scan_beacons(self):
        if not self.data:
            return
        off, ident, data = self._tail(os.path.join(self.data, "beacons.log"),
                                      self._off_bcn, self._id_bcn)
        self._off_bcn, self._id_bcn = off, ident
        if not data:
            return
        pat = re.compile(r"/beacon/%s(?:%%2F|/)([A-Za-z0-9][A-Za-z0-9_./-]*)"
                         % re.escape(self.tag))
        for line in data.splitlines():
            f = line.split(" ", 2)
            if len(f) < 3:
                continue
            m = pat.search(f[2])
            if not m:
                continue
            stage = urllib.parse.unquote(m.group(1)).split("?")[0]
            ts = _ts_epoch(f[0]) or 0
            self._bcn.append((ts, stage))
            if stage == "nofake":
                self._nofake_ts.append(ts)
        if len(self._bcn) > _BCN_KEEP:
            del self._bcn[:-_BCN_KEEP // 2]

    def _scan_events(self):
        if not self.data:
            return
        off, ident, data = self._tail(os.path.join(self.data, "w18-events.jsonl"),
                                      self._off_ev, self._id_ev)
        self._off_ev, self._id_ev = off, ident
        if not data:
            return
        for line in data.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            self._seq += 1
            kind = row.get("kind")
            if kind == "fq":
                if (row.get("tag") or "") != self.tag:
                    continue
                ver = row.get("verified")
                if isinstance(ver, str):
                    ver = ver.strip().lower() in ("1", "true", "yes", "on")
                ep = row.get("epoch")
                ep_ts = _ts_epoch(row.get("ts") or "") or 0
                if not ep_ts:
                    try:
                        ep_ts = float(ep)
                    except (TypeError, ValueError):
                        ep_ts = 0
                self._epochs.append({
                    "seq": self._seq, "epoch": ep, "ts": ep_ts,
                    "verified": bool(ver),
                    "safari_pids": row.get("safari_pids") or [],
                    "webcontent_pids": row.get("webcontent_pids") or [],
                })
                continue
            if kind != "req":
                continue
            p = row.get("path")
            p = p if isinstance(p, str) else ("" if p is None else str(p))
            method = str(row.get("method") or "GET").strip().upper()
            # GET-only document classification: HEAD/open-fetch probes are
            # not document loads and must never increment page_gets/reloads.
            if method != "GET":
                continue
            tag = row.get("tag") or ""
            ts = _ts_epoch(row.get("ts") or "") or 0
            if p.startswith("/r/"):
                hop_tag = str(row.get("tag") or "")
                if not hop_tag:
                    hop_tag = p[len("/r/"):].split("/", 1)[0]
                self._all_opens.append((self._seq, ts, hop_tag))
                if hop_tag == self.tag:
                    self._opens += 1
                    self._open_seqs.append((self._seq, ts))
                continue
            is_doc = (p.endswith("/" + self.page) or p == self.page)
            if not is_doc:
                continue
            q = row.get("q")
            qd = q if isinstance(q, dict) else {}
            self._all_docs.append({
                "seq": self._seq, "ts": ts, "tag": tag, "path": p, "q": qd,
            })
            # Only rows belonging to this exact tag count toward this
            # tracker's page_gets/reloads.  Foreign document loads are kept
            # separately so a restored old-tag tab is reported, not ignored.
            if tag == self.tag:
                self._gets.append((self._seq, ts, qd))

    # ------------------------------------------------------------ verdict
    def sample(self, now=None):
        """One verdict dict; `now` is an epoch float for determinism."""
        now = now if now is not None else time.time()
        self._scan_beacons()
        self._scan_events()
        any_ep = self._epochs[-1] if self._epochs else None
        # Only a VERIFIED clean-start epoch is a document-counting boundary:
        # an unverified/skip marker must never reset/hide reload evidence.
        ver_eps = [e for e in self._epochs if e["verified"]]
        latest_ep = ver_eps[-1] if ver_eps else None
        ep_seq = latest_ep["seq"] if latest_ep else None
        ep_ts = latest_ep["ts"] if latest_ep else 0
        # Document loads are counted only AFTER the latest matching verified
        # FQ epoch marker.  Restored/pre-epoch loads cannot become reloads.
        gets_raw = [g for g in self._gets
                    if ep_seq is None or g[0] > ep_seq]
        open_seqs = [o for o in self._open_seqs
                     if ep_seq is None or o[0] > ep_seq]
        opens = len(open_seqs) if ep_seq is not None else self._opens
        beacons = self._bcn
        if ep_ts > 0:
            # Timestamped pre-epoch beacons belong to the old renderer.
            # Timestamp-less rows (legacy/test fixtures) stay visible.
            beacons = [b for b in beacons if (not b[0]) or b[0] >= ep_ts]
        # Clean-start violations: a chain-page document GET in this epoch
        # with no preceding /r/<tag> hop is a restored full-URL load; a
        # document GET for another tag after our epoch is a restored old-tag
        # load.  Neither is silently ignored.
        violations = []
        if ep_seq is not None or self._all_docs:
            docs = [d for d in self._all_docs
                    if ep_seq is None or d["seq"] > ep_seq]
            hops = [h for h in self._all_opens
                    if ep_seq is None or h[0] > ep_seq]
            self_markers = [h[0] for h in hops if h[2] == self.tag] + [
                d["seq"] for d in docs if d["tag"] == self.tag]
            first_self = min(self_markers) if self_markers else None
            for d in docs:
                if d["tag"] == self.tag:
                    ok_hop = any(
                        h[2] == self.tag and h[0] < d["seq"] for h in hops)
                    if not ok_hop:
                        violations.append({
                            "kind": "full_url_without_open_hop",
                            "tag": self.tag, "path": d["path"],
                            "ts": d["ts"]})
                else:
                    # A restored old-tag document load before our target
                    # /r/<tag> hop (or first target GET) is pre-open residue
                    # from Safari session restore; the open gate commits the
                    # new URL over it.  Any foreign load after our target
                    # open is a real competing/restored-tab violation.
                    if first_self is not None and d["seq"] < first_self:
                        continue
                    violations.append({
                        "kind": "restored_old_tag_load",
                        "tag": d["tag"], "path": d["path"], "ts": d["ts"]})
        gets = [(ts, q) for _seq, ts, q in gets_raw]
        if not beacons and not gets:
            ps = unknown_sample(opens)
            ps.update({
                "epoch": latest_ep["epoch"] if latest_ep else None,
                "epoch_verified": bool(any_ep and any_ep["verified"]),
                "fq_unverified": bool(any_ep and not any_ep["verified"]),
                "clean_start_ok": not violations,
                "clean_start_violations": violations,
                "restored_full_url": bool(violations),
            })
            return ps
        runs = 0
        run_open = False
        terminal = False
        last_beacon_stage = None
        last_beacon_ts = None
        last_terminal_ts = None
        for ts, stage in beacons:
            last_beacon_stage = stage
            last_beacon_ts = ts
            if stage in RUN_START_BEACONS:
                if not run_open:
                    runs += 1
                    run_open = True
                    terminal = False
            elif stage in TERMINAL_BEACONS:
                terminal = True
                run_open = False
                last_terminal_ts = ts
        # a document GET with no beacon of its own still opens a run (the
        # page loaded even if its JS never beaconed), and a GET after the
        # last terminal beacon RE-opens the run (a reload re-runs the chain)
        last_get_ts = gets[-1][0] if gets else None
        if gets and runs == 0:
            runs = 1
            run_open = not terminal
        if gets and (last_terminal_ts is None or last_get_ts > last_terminal_ts):
            run_open = True
            terminal = False
        current_terminal = terminal and not run_open
        reloads = max(0, len(gets) - 1)
        by_q = {}
        for _ts, q in gets:
            key = tuple(sorted((str(k), str(v)) for k, v in q.items()))
            by_q[key] = by_q.get(key, 0) + 1
        same_url_reloads = max([c - 1 for c in by_q.values()] or [0])
        reload_after_nofake = any(
            any(nf <= ts for nf in self._nofake_ts) for ts, _q in gets[1:])
        trigger_ts = max([ts for ts, stage in beacons
                          if ts and stage in TRIGGER_STAGES] or [0])
        # beacons.log timestamps are second-truncated (e.g. "23:46:50Z")
        # while w18-events GET timestamps carry milliseconds.  A trigger
        # at 23:46:50.948Z stored as 23:46:50.000 must not make the initial
        # GET at 23:46:50.070Z look like a post-trigger reload.  When the
        # trigger timestamp is whole-second, require a GET strictly after
        # that second; same-second reloads are still caught by the locked
        # eval-reload allowance once the grace window closes.
        trigger_cut = trigger_ts
        if trigger_ts and trigger_ts == int(trigger_ts):
            trigger_cut = trigger_ts + 1.0
        reload_after_trigger = bool(
            trigger_cut and any(ts > trigger_cut for ts, _q in gets))
        hb_age = round(now - last_beacon_ts, 1) if last_beacon_ts else None
        last_ev = max([x for x in (last_beacon_ts, last_get_ts) if x] or [0])
        state = "alive"
        if not current_terminal:
            if last_ev and (now - last_ev) > self.stale_s:
                state = "stale"
            elif reloads > 0:
                state = "reloaded"
        return {"state": state, "reloads": reloads,
                "same_url_reloads": same_url_reloads,
                "opens": opens, "page_gets": len(gets),
                "hb_age": hb_age, "last_beacon": last_beacon_stage,
                "chain_runs": runs, "terminal": current_terminal,
                "reload_after_nofake": reload_after_nofake,
                "reload_after_trigger": reload_after_trigger,
                "evidence": len(beacons) + len(gets),
                "epoch": latest_ep["epoch"] if latest_ep else None,
                "epoch_verified": bool(any_ep and any_ep["verified"]),
                "fq_unverified": bool(any_ep and not any_ep["verified"]),
                "clean_start_ok": not violations,
                "clean_start_violations": violations,
                "restored_full_url": any(
                    v.get("kind") in ("full_url_without_open_hop",
                                      "restored_old_tag_load")
                    for v in violations)}
