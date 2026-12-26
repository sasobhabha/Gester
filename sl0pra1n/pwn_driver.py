# It's gonna take a lot to drag me away from you; there's nothing that a
# hundred men or more could ever do.
"""pwn_driver.py -- the 12-roll campaign loop, in one process.

Ported from the legacy shell sweep (+ the `bk_*` backend seam) with the record
contract of RESEARCH.md §3.1.1 held byte for byte:

  data/state/campaign8-loop.log   the same leading-UPPERCASE-token records,
                                  same wording, same field order
  data/state/c8-pid-ledger.tsv    the same 18-column header and rows
  data/state/target.env           udid= port= data= pid=, the device claim
  data/state/sweep-watch.log      `<iso8601Z> <text>` milestones, written at
                                  the moment they happen (watch-sweep.sh's job,
                                  minus the 10 s poll)
  data/runs/<tag>/*               boot.txt, saf-*/wc-*/fq.log, run.log,
                                  class.json, status.json

What is different is only HOW: the roll is awaited in this process instead of
`exec`'d, the class run is imported instead of spawned, `/status` is built
in-process, and every blocking `pmd` call is awaited (pwn_backend_air.py).
"""
import asyncio
import contextlib
import importlib.util
import io
import json
import os
import re
import time
import urllib.parse

import pwn_stream as _stream
import pwn_supervisor as _sup
import pwn_phase as _phase
import pwn_pagestate as _page

# the legacy sweep's `LETTERS=(a b c ... l)` was a ZSH array and therefore
# 1-indexed: `for i in 1..12 -> LETTERS[$i]` is a..l.  Index it as i-1 here
# (an off-by-one made the tag-reuse scan check c8b..c8l and miss c8a—which
# is exactly the tag a sweep is most likely to collide with).
LETTERS = "abcdefghijkl"

# Gate HOLD sampling: how often the driver re-reads the crash receipts while
# arroll holds the gated tab.  Diagnostic only -- it does not change hold_s
# (5400 s, passed by pwn_backend_air); it just means a death DURING the hold
# is recorded within ~half a minute instead of being lost with the gate.
HOLD_SAMPLE_S = 30


class TagAlloc(object):
    """This sweep's tag sequence, plus the tags minted for internal retries.

    A tag is a run id (`data/runs/<tag>/`, and `/status` unions its beacons),
    so it is used ONCE.  `next_planned()` hands out the planned sequence
    (prefix + a..l); an internal rc=2 retry calls `fresh_retry()` and gets a
    tag that has never been used.  The retry must NOT fall back onto the spent
    tag: its run dir already exists, so run_one's reuse guard would refuse it
    and end the whole sweep -- that is how a single flaky roll killed c26.

    The guard itself is untouched: a tag the CALLER chose still hard-fails on
    reuse.  The allocator merely never chooses a taken tag for a retry.
    """

    def __init__(self, prefix, rolls, runs=None, beacons=None):
        self.prefix = prefix
        self.rolls = max(1, int(rolls))
        self.runs = runs            # data/runs: skip stale retry names on disk
        self.beacons = beacons      # beacons.log: a tag there is already used
        self._planned = 0
        self._retry = 0
        self.handed_out = set()

    def next_planned(self):
        """The next planned tag: prefix + a..l, legacy sweep order."""
        i = self._planned + 1
        if i > len(LETTERS):
            return self.fresh_retry()
        self._planned = i
        tag = self.prefix + LETTERS[i - 1]
        self.handed_out.add(tag)
        return tag

    def fresh_retry(self, spent=None):
        """A fresh in-memory tag for an internal retry (no history scan)."""
        while True:
            self._retry += 1
            tag = "%sr%d" % (self.prefix, self._retry)
            if tag == spent or tag in self.handed_out:
                continue
            self.handed_out.add(tag)
            return tag


# The support gate is `native-call/target_gate.py` itself, path-loaded: the
# same file, the same table, the same rc, no wrapper to drift.
def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Done(Exception):
    """A campaign record has been written and the process must stop now.

    The legacy shell sweep did this with `exit`; a coroutine cannot, and returning the
    code would let the 12-roll loop keep rolling after a boot drift / gate /
    early stop, so the exit is carried as this exception up to `run()`.
    """

    def __init__(self, rc):
        Exception.__init__(self, "campaign done rc=%s" % rc)
        self.rc = int(rc)


class Driver(object):
    def __init__(self, cfg, sink, bk, server):
        self.cfg = cfg
        self.sink = sink
        self.bk = bk
        self.server = server
        self.bk.server = server
        self.lastcls = ""
        self.lastd = "none"
        self.lastdeath = ""
        self.lastcv = ""
        self.start_z = ""
        self.run_dir = ""          # the legacy sweep's $RUN ($RUN must not
                                    # shadow this class's run() coroutine)
        self.roll_task = None      # the GATED roll: still HOLDING the tab
        self.blocked = 0
        self.gates_mod = None
        # Automation is ON by default.  OFF means: no WebDriver/WebInspector
        # session (HID open), beacon-only watching, and the probe-less hold
        # policy.  W18_OPEN_SHORT composes the /r/<tag> alias for HID typing.
        self.automation = bool(getattr(cfg, "w18_automation", True))
        self.open_short = (_sup.truthy(os.environ.get("W18_OPEN_SHORT", "1"))
                           and not self.automation)
        # ---- supervisor state (pwn_supervisor.py) ----------------------
        self.sup = None            # Supervisor when W18_SUP is on
        self.lease = None          # one exclusive lane per device
        self.last_info = {}        # this attempt's facts, for the supervisor
        self.wedge_phase = None    # set by the phase watchdog
        self.fail_phase = None     # set by the terminal-failure fast path
        self.phase_clock = None    # PhaseClock of the last roll
        self._roll_n = None        # 1-based ordinal of the current roll
        # ---- RESEARCH.md §3.3.4: page liveness + crash classes (additive) --
        self._last_page_state = None     # last PageTracker.sample() dict
        self._last_crash_summary = None  # crashes_today {class: count}
        self._prev_crash_summary = None  # last logged CRASH-SUMMARY value
        # ---- A3 (RESEARCH.md §1.7.1, RESEARCH.md §1.7.2):
        # data/state/phase.json, one atomic snapshot of where the pwn is, so
        # a host-side page can show live status during the ?iso=1 blank
        # window.  The writer never raises and never touches the stream;
        # a cfg without state= (tests) disables it outright -- os.path.join
        # ("", "phase.json") would be a cwd-relative path, which must not
        # exist as a concept here.
        _state = getattr(cfg, "state", None) or ""
        self.phase = _phase.PhaseWriter(
            (os.path.join(_state, "phase.json") if _state else ""),
            meta={"pid": os.getpid(),
                  "udid": getattr(cfg, "udid", None),
                  "port": getattr(cfg, "port", None),
                  "target": getattr(cfg, "target", None),
                  "prefix": getattr(cfg, "prefix", None),
                  "rolls": getattr(cfg, "rolls", None)})

    # ------------------------------------------------------------- records
    def logline(self, text, kind=None, level=0):
        """One loop-log record + the same text on the stream (one clock)."""
        with open(self.cfg.log, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
        if kind:
            self.sink.emit(kind, text, level)

    def mile(self, text):
        """sweep-watch.sh's milestone trail, written when it happens."""
        try:
            with open(self.cfg.watch, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (_stream.stamp(), text))
        except OSError:
            pass

    def now(self):
        return _stream.stamp()

    # --------------------------------------------------------------- utils
    def _capture(self, fn):
        """Run `fn` and return (rc, stdout text) without stealing the server.

        `c8classify.main()` and `target_gate.cmd_check()` print their result;
        the HTTPS server thread prints its beacon rows on the same `sys.stdout`
        under `server._LOCK`, so the redirect is held under that lock: a
        concurrent beacon can be delayed by a few milliseconds, never diverted
        into the captured buffer and never dropped.
        """
        buf = io.StringIO()
        lock = getattr(self.server, "_LOCK", None)
        if lock is not None:
            lock.acquire()
        try:
            with contextlib.redirect_stdout(buf):
                rc = fn()
        finally:
            if lock is not None:
                lock.release()
        return rc, buf.getvalue()

    def _gate_module(self):
        if self.gates_mod is None:
            self.gates_mod = load_module(
                "w18_target_gate",
                os.path.join(self.cfg.root, "native-call", "target_gate.py"))
        return self.gates_mod

    def support_gate(self):
        """`target_gate.py check` in-process: (rc, DEVICE line or '')."""
        g = self._gate_module()
        ns = type("A", (), {})()
        ns.udid = self.cfg.udid
        ns.model = ns.version = ns.build = ns.name = None
        ns.default_udid = self.cfg.default_udid
        ns.json = None
        ns.pmd = self.cfg.pmd
        ns.force = bool(self.cfg.force)
        rc, out = self._capture(lambda: g.cmd_check(ns))
        line = ""
        for ln in out.splitlines():
            if ln.startswith("udid="):
                line = ln
        return rc, line

    def classify(self, run):
        """`c8classify.py <run>` in-process: (class.json text, rc)."""
        mod = load_module("w18_c8classify",
                          os.path.join(self.cfg.root, "c8classify.py"))
        rc, out = self._capture(lambda: mod.main(run))
        txt = out.strip()
        return txt, rc

    def ask_levers(self):
        """server.py:LEVERS -- the one spelling the page and this driver share."""
        return getattr(self.server, "LEVERS", "") or ""

    # ---------------------------------------------------------------- run
    async def run(self):
        """The sweep.  Returns the campaign's exit code (0/3/4/5/10/20)."""
        try:
            return await self._sweep()
        except _Done as d:
            return d.rc
        except asyncio.CancelledError:
            await self._interrupt()
            raise

    async def _interrupt(self):
        """SIGINT/SIGTERM: release, drop the claim, record the interruption."""
        if self.run_dir and os.path.isdir(self.run_dir):
            try:
                await self._crash_delta(
                    os.path.join(self.run_dir, ".crash-now.txt"), "",
                    "interrupt")
            except (Exception, asyncio.CancelledError):
                pass
        try:
            await asyncio.wait_for(self.bk.bk_release(), 10)
        except Exception:
            pass
        try:
            if self.sup is not None:
                self.sup.terminal(_sup.T_OPERATOR, self.run_dir and
                                  os.path.basename(self.run_dir) or "?",
                                  "interrupted")
        except Exception:
            pass
        try:
            os.unlink(self.cfg.claim)
        except OSError:
            pass
        if self.lease is not None:
            self.lease.release()
        self.logline("CAMPAIGN8-END rc=130 %s interrupted" % self.now(),
                     "END", 0)
        self.mile("CAMPAIGN8-END rc=130 interrupted")

    async def finish(self, rc, reason):
        """Legacy sweep finish(): release, drop the claim, record, exit."""
        # Last-chance crash receipt before the sweep ends: every abort path
        # (boot drift, budget, evidence, keep-rolling gate) funnels here, and
        # a death in the last phase must not lose its .ips to the 25-cap.
        if self.run_dir and os.path.isdir(self.run_dir):
            try:
                await self._crash_delta(
                    os.path.join(self.run_dir, ".crash-now.txt"), "", "finish")
            except (Exception, asyncio.CancelledError):
                pass
        try:
            await asyncio.wait_for(self.bk.bk_release(), 10)
        except Exception:
            pass
        try:
            os.unlink(self.cfg.claim)
        except OSError:
            pass
        if self.lease is not None:
            self.lease.release()
            self.lease = None
        # A3: the sweep is over -- a reader must not mistake a stale
        # running/staging snapshot for a live one
        self.phase.write(stage="idle", state="idle", rc=rc, next="",
                         verdict=reason)
        self.logline("CAMPAIGN8-END rc=%s %s %s" % (rc, self.now(), reason),
                     "END", 0)
        self.mile("CAMPAIGN8-END rc=%s %s" % (rc, reason))
        raise _Done(rc)

    async def _crash_abort(self, tag, reason):
        """Last-chance .ips archive for an abort with no usable run dir.

        The boot-mismatch abort happens before the claim, so there is no
        `data/runs/<tag>/` yet -- but the store may already hold a crash
        from the boot that just moved.  Pull it, keyed by the abort, instead
        of starting the sweep over the evidence.
        """
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        d = os.path.join(self.cfg.state, "crash-abort-%s-%s" % (reason, stamp))
        try:
            os.makedirs(d, exist_ok=True)
            await self.bk.bk_crash_ls(os.path.join(d, "crash-ls.txt"))
            pull_all = getattr(self.bk, "bk_crash_pull_all", None)
            ok = await pull_all(d) if pull_all is not None else None
            self.logline("CRASH-ABORT tag=%s reason=%s dir=%s pull=%s %s"
                         % (tag, reason, d, ok, self.now()), "SERVER", 0)
        except Exception as exc:
            self.logline("CRASH-ABORT-FAIL tag=%s reason=%s %r %s"
                         % (tag, reason, exc, self.now()), "SERVER", 0)

    async def _sweep(self):
        cfg = self.cfg
        os.makedirs(cfg.data, exist_ok=True)
        for d in (cfg.runs, cfg.state, os.path.join(cfg.data, "logs"),
                  os.path.join(cfg.data, "tls")):
            os.makedirs(d, exist_ok=True)

        # ---- one exclusive lane per device (flock; auto-released) ------
        self.lease = _sup.LaneLease(cfg.state, cfg.udid)
        if not self.lease.acquire():
            self.sink.emit("ERR", "LANE busy for udid=%s: %s -- one pwn per "
                           "device" % (cfg.udid, self.lease.note), 0)
            self.logline("LANE-BUSY udid=%s %s" % (cfg.udid, self.lease.note))
            return 5
        self.logline("LANE acquired udid=%s lock=%s"
                     % (cfg.udid, self.lease.path), "SERVER", 1)

        # Which device this instance drives is said FIRST: with two devices on
        # the bus the first question about any log is "which one?".
        self.sink.emit("SERVER", "device %s  transport=%s  data=%s  port=%s"
                       % (cfg.udid, cfg.target, cfg.data, cfg.port), 1)
        self.logline("INSTANCE udid=%s transport=%s data=%s port=%s pid=%d %s"
                     % (cfg.udid, cfg.target, cfg.data, cfg.port,
                        os.getpid(), self.now()), "SERVER", 1)

        # ---- support gate, BEFORE any device action --------------------
        tg_out = ""
        if cfg.target == "air":
            rc, tg_out = await asyncio.get_running_loop().run_in_executor(
                None, self.support_gate)
            if rc != 0:
                self.sink.emit("ERR", "target refused (rc=%s) before any page "
                               "load -- udid=%s" % (rc, cfg.udid), 0)
                self.sink.emit("ERR", "nothing was started; no Safari kill, "
                               "no roll, no beacon", 0)
                self.logline("GATE-REFUSED rc=%s udid=%s data=%s port=%s %s"
                             % (rc, cfg.udid, cfg.data, cfg.port, self.now()))
                self.mile("GATE-REFUSED rc=%s" % rc)
                return rc
            if cfg.force:
                self.logline("GATE-FORCED W18_FORCE=1 udid=%s -- support "
                             "refusal bypassed on purpose; offsets for this "
                             "build are UNVERIFIED %s" % (cfg.udid, self.now()),
                             "WARN", 0)
            self.sink.emit("GATE", tg_out or "udid=n/a", 1)

        # ---- levers + page + URL: one source of truth ------------------
        levers = self.ask_levers()
        if "cv=1" not in levers:
            self.sink.emit("ERR", "cannot read the page levers "
                           "(server.py:LEVERS) -- refusing to start", 0)
            return 1
        os_key = await self.bk.bk_os()
        common = "os=%s&%s" % (os_key, levers)
        page = cfg.page or self.bk.bk_default_page()
        if not page:
            self.sink.emit("ERR", "empty page (bad backend config?)", 0)
            return 1
        base = "%s/%s" % (self.bk.bk_base(), page)
        if base.startswith("/"):
            self.sink.emit("ERR", "empty base (bad backend config?)", 0)
            return 1

        self.logline("START %s" % self.now(), "SERVER", 0)
        # From here this instance HOLDS the device: the claim is what
        # run-pwn.sh reads (through the live driver's cwd) to refuse a second
        # instance on the same UDID.
        with open(cfg.claim, "w", encoding="utf-8") as fh:
            fh.write("udid=%s\nport=%s\ndata=%s\npid=%s\n" % (
                cfg.udid, cfg.port, cfg.data, os.getpid()))
        self.logline("DEVICE %s %s"
                     % (tg_out or "udid=n/a transport=vphone", self.now()),
                     "GATE", 0)
        self.logline("BACKEND target=%s base=%s page=%s %s"
                     % (cfg.target, base, page, self.now()), "SERVER", 1)
        with open(cfg.log, "a", encoding="utf-8") as fh:
            for name in (page, "chainframe.html"):
                fh.write(_sha_line(os.path.join(cfg.root, name)))
            if cfg.target == "vphone":
                fh.write(_sha_line(os.path.join(cfg.root, "prims-portable-15.js")))

        await self.bk.bk_crash_ls(cfg.crash_base)
        try:
            with open(cfg.crash_base, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        self.logline("CRASH-BASELINE file=%s lines=%d webcontent=%d %s"
                     % (cfg.crash_base, len(lines),
                        sum(1 for l in lines
                            if "com.apple.WebKit.WebContent" in l), self.now()),
                     "SERVER", 1)

        boot0 = await self.bk.bk_boot_id()
        with open(cfg.boot_file, "w", encoding="utf-8") as fh:
            fh.write(boot0 + "\n")
        # The crash baseline above was just re-taken from the device, so it
        # belongs to THIS boot: record the session next to it.  A baseline
        # inherited from an older boot (a previous process, a reboot between
        # preflight and roll) is rotated, not treated as a delta.
        old_boot = _sup.note_crash_boot(cfg.crash_base, boot0)
        if old_boot and old_boot != boot0:
            self.logline("CRASH-BASELINE boot rotated [%s] -> [%s] "
                         "(stale-boot entries are not 'new') %s"
                         % (old_boot, boot0, self.now()), "SERVER", 1)
        expect = cfg.boot_expect
        if cfg.target != "air" or cfg.udid != cfg.default_udid:
            if not os.environ.get("W18_BOOT_EXPECT"):
                expect = boot0
                self.logline("BOOT first-boot-pin [%s] udid=%s (a reboot under "
                             "the sweep fails the next check) %s"
                             % (boot0, cfg.udid, self.now()), "BOOT", 0)
        cfg.boot_expect = expect
        self.logline("BOOT before=[%s] expect=%s %s"
                     % (boot0, expect, self.now()), "BOOT", 0)
        if boot0 != expect:
            for msg in ("BOOT-MISMATCH refusing to run: udid=%s boot now=[%s] "
                        "expected=[%s]" % (cfg.udid, boot0, expect),
                        "BOOT-MISMATCH this gate proves device identity / boot "
                        "session, NOT build",
                        "BOOT-MISMATCH support (the support gate ran earlier "
                        "and names the real reason)"):
                self.logline(msg, "BOOT", 0)
                self.mile(msg)
            await self._crash_abort("boot", "mismatch")
            await self.finish(3, "boot-mismatch")

        await self.bk.bk_acquire()

        with open(cfg.ledger, "w", encoding="utf-8") as fh:
            fh.write("run\ttag\tstart_z\tend_z\tsafari_pre\tsafari_new\twc_pre"
                     "\twc_killed\twc_pids\tn_wc\tfresh\tcls\tD\tdeath\tnav_ms"
                     "\tblanknav_to\tsessfail_to\tgates\tboot\n")

        lands = wedges = gated = noland = other = broken = rolls = 0
        fresh_ok = fresh_bad = navto = 0
        wedge_stages = []
        self.logline("SETTING begin %s page=%s levers=%s n=%d fresh-per-roll=1 %s"
                     % (cfg.prefix, page, levers, cfg.rolls, self.now()),
                     "SERVER", 0)

        def url_for(t):
            extra = self._extra_query()
            return "%s?u=%s&%s%s" % (base, t, common,
                                      ("&" + extra) if extra else "")

        # One allocator per sweep: the planned a..l sequence, and the fresh
        # tags an internal retry mints (it must not reuse a spent tag).
        alloc = TagAlloc(cfg.prefix, cfg.rolls, cfg.runs,
                         os.path.join(cfg.data, "beacons.log"))
        # The supervisor (W18_SUP): on by default for the air transport, the
        # device whose per-attempt p is low enough that retries are the whole
        # game; other lanes keep the old one-roll-per-tag behaviour unless
        # they ask for it.
        _sup_env = os.environ.get("W18_SUP")
        _sup_on = (_sup.truthy(_sup_env) if _sup_env is not None
                   else (cfg.target == "air"))
        if _sup_on:
            self.sup = _sup.Supervisor(cfg, self)
            self.logline("SUP on udid=%s max_attempts=%d hold_target=%.0fs "
                         "deadlines=%s %s"
                         % (cfg.udid, self.sup.sc.max_attempts,
                            self.sup.hold_target, self.sup.sc.deadlines,
                            self.now()), "SUPERVISOR", 1)
        for _i in range(cfg.rolls):
            tag = alloc.next_planned()
            self._roll_n = _i + 1        # A3: phase.json's roll ordinal
            if self.sup is not None:
                it = self.sup.attempts(tag, url_for, alloc)
            else:
                it = self._single_attempt(tag, url_for, alloc)
            async for tag, rc, _outcome in it:
                end_z = self.now()
                rolls += 1
                self._stash_times(self.start_z, end_z)
                cls = self.lastcls
                if cls == "landed":
                    lands += 1
                elif cls == "gated":
                    gated += 1
                    lands += 1
                elif cls.startswith("wedge"):
                    wedges += 1
                    wedge_stages.append("%s@%s" % (cls, tag))
                elif cls in ("errfonts", "nofake"):
                    broken += 1
                    other += 1
                elif cls == "noland":
                    noland += 1
                else:
                    other += 1
                if self._class_has('"fresh": true'):
                    fresh_ok += 1
                else:
                    fresh_bad += 1
                if self._class_has(r'"blanknav_to": [1-9]') or \
                        self._class_has(r'"sessfail_to": [1-9]'):
                    navto += 1
                self.ledger_row(tag)
                self.logline("TALLY rolls=%d lands=%d wedges=%d gated=%d noland=%d "
                             "other=%d fresh_ok=%d fresh_bad=%d navto_timeouts=%d %s"
                             % (rolls, lands, wedges, gated, noland, other,
                                fresh_ok, fresh_bad, navto, self.now()),
                             "TALLY", 0)
                if cls == "gated" and self.sup is None:
                    if cfg.keep_rolling:
                        self.logline("GATE %s kept (keep-rolling, gate %d of %d) %s"
                                     % (tag, gated, rolls, self.now()), "READY", 0)
                    else:
                        self.logline("SETTING gates c8 after %d rolls %s"
                                     % (rolls, self.now()), "READY", 0)
                        await self.finish(10, "gates-c8")
            if self.sup is not None:
                st = self.sup.terminal_state
                if st == _sup.T_HOLD_SUSTAINED and not cfg.keep_rolling:
                    await self.finish(10, "gates-c8")
                if st == _sup.T_BUDGET:
                    await self.finish(20, "retry-budget")
                if st == _sup.T_EVIDENCE:
                    await self.finish(21, "evidence-lost")
                if cfg.keep_rolling:
                    self.logline("SUP %s -- keep-rolling, next planned roll"
                                 % st, "READY", 0)
                    continue
                await self.finish(10, "supervisor-%s" % st)

        self.logline("SETTING done c8 uc=130 btnpre=160 cv=1 rolls=%d lands=%d "
                     "wedges=%d gated=%d noland=%d other=%d broken=%d "
                     "fresh_ok=%d fresh_bad=%d navto_timeouts=%d %s"
                     % (rolls, lands, wedges, gated, noland, other, broken,
                        fresh_ok, fresh_bad, navto, self.now()),
                     "TALLY", 0)
        self.logline("WEDGE-STAGES %s" % " ".join(wedge_stages), "TALLY", 0)
        bootn = await self.bk.bk_boot_id()
        if bootn == expect:
            self.logline("BOOT after=[%s] UNCHANGED (no reboot; fresh-quit per "
                         "roll preserved the boot) %s" % (bootn, self.now()),
                         "BOOT", 0)
        else:
            self.logline("BOOT after=[%s] CHANGED vs [%s] -- INVESTIGATE %s"
                         % (bootn, expect, self.now()), "BOOT", 0)
        await self.finish(0, "complete")

    # ------------------------------------------------------------- one roll
    async def run_one(self, tag, url_for, alloc):
        """Legacy sweep run_one(): boot recheck, dir, fresh, roll, classify.

        Returns (tag, rc): `tag` is the one whose run dir was used -- a retry
        after rc=2 mints a fresh tag from `alloc`, so it is not `tag` in.
        """
        cfg = self.cfg
        self.lastcls = ""
        self.lastd = "none"
        self.lastdeath = ""
        self.lastcv = ""
        attempt = 0
        self.last_info = {}
        self.wedge_phase = None
        self.fail_phase = None
        while True:
            attempt += 1
            b = await self.bk.bk_boot_id()
            if b != cfg.boot_expect:
                self.logline("BOOT-DRIFT tag=%s boot=[%s] %s"
                             % (tag, b, self.now()), "BOOT", 0)
                self.mile("BOOT-DRIFT tag=%s" % tag)
                await self.finish(3, "boot-drift-%s" % tag)
            self.start_z = self.now()
            self.run_dir = os.path.join(cfg.runs, tag)
            # A3: the attempt boundary -- boot check + fresh Safari are next
            self.phase.write(tag=tag, stage="boot", state="running",
                             attempt=attempt, roll=self._roll_n,
                             dir=self.run_dir)
            try:
                os.makedirs(self.run_dir, exist_ok=True)
            except OSError:
                self.logline("RUN-DIR-FAIL tag=%s dir=%s" % (tag, self.run_dir),
                             "ERR", 0)
                await self.finish(4, "rundir")
            os.environ["W18_RUN_DIR"] = self.run_dir
            with open(os.path.join(self.run_dir, "boot.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(b + "\n")
            # Verified clean start is mandatory (W18_SKIP_FQ / legacy
            # unverified stubs are rejected, never treated as success).
            clean_res = None
            if hasattr(self.bk, "bk_clean_start"):
                clean_res = await self.bk.bk_clean_start(
                    tag, self.run_dir)
            if (not isinstance(clean_res, dict)
                    or not clean_res.get("verified")
                    or not clean_res.get("ok", True)):
                det = ((clean_res or {}).get("detail")
                       if isinstance(clean_res, dict)
                       else "backend has no verified clean-start contract")
                verd = ((clean_res or {}).get("verdict")
                        if isinstance(clean_res, dict) else "FQ_UNVERIFIED")
                self.logline("FQ-FAIL tag=%s verdict=%s detail=%s %s"
                             % (tag, verd or "FQ_UNVERIFIED", det or "?",
                                self.now()), "FQ", 0)
                self.lastcls = "fq-fail"
                self.last_info = {
                    "dir": self.run_dir, "rc": 2, "cls": "fq-fail",
                    "fq_fail": True, "fq_verdict": verd or "FQ_UNVERIFIED",
                    "detail": det or "verified clean start failed"}
                return tag, 2
            sp = clean_res.get("safari_pre") or ""
            sn = clean_res.get("safari_new") or ""
            wp = clean_res.get("wc_pre") or ""
            wk = clean_res.get("wc_new") or wp

            # crash receipts: only the DELTA is evidence, and the delta is a
            # NAME SET (the store keeps 25 per process and evicts the oldest;
            # a count or an md5 of a count summary cannot see a rollover).
            crash_now = os.path.join(self.run_dir, ".crash-now.txt")
            await self.bk.bk_crash_ls(crash_now)
            if _sup.crash_boot_moved(cfg.crash_base, b):
                # The device rebooted since the baseline was taken: adopt
                # this boot's store as the baseline (nothing in it can be a
                # new entry of this roll), then keep a copy for the hold.
                old = _sup.adopt_crash_baseline(cfg.crash_base, crash_now, b)
                self.logline("CRASH-BASELINE ROTATED [%s] -> [%s] tag=%s "
                             "(a reboot moved the store; stale entries are "
                             "not 'new') %s" % (old, b, tag, self.now()),
                             "SERVER", 1)
                self.mile("CRASH-BASELINE-ROTATED %s" % b)
                await self.bk.bk_crash_ls(crash_now)
                cref = _md5(cfg.crash_base)
            else:
                cref = _md5(cfg.crash_base)
                if _md5(crash_now) != cref:
                    os.replace(crash_now,
                               os.path.join(self.run_dir, "crash-pre.txt"))
                    cref = _md5(os.path.join(self.run_dir, "crash-pre.txt"))
                    self.logline("CRASH-PRE tag=%s dir=%s (differs from %s)"
                                 % (tag, self.run_dir, cfg.crash_base),
                                 "SERVER", 1)
            # The name baseline for this roll: the run's own crash-pre when it
            # exists, else the sweep baseline.  pull_crash persists it in
            # crash-receipt.json, so later samples survive a rollover.
            self._crash_base_names = _sup.crash_names(
                os.path.join(self.run_dir, "crash-pre.txt")
                if os.path.exists(os.path.join(self.run_dir, "crash-pre.txt"))
                else cfg.crash_base)
            self.logline("LAUNCH %s attempt=%d dir=%s %s safari_pre=[%s] "
                         "safari_new=[%s] wc_pre=[%s] boot=[%s]"
                         % (tag, attempt, self.run_dir, self.now(), sp, sn, wp, b),
                         "LAUNCH", 1)
            # A3: the page load starts from here (nav, pool, chain follow)
            self.phase.write(tag=tag, stage="launch", state="running",
                             attempt=attempt)

            rc, gated = await self._roll(
                tag, self._short_url(tag) if self.open_short else url_for(tag))
            if gated:
                # The gate is NOT the end of the roll's evidence: arroll is
                # still HOLDING the tab, and every recorded death (c16d/c17j
                # EXC_BAD_ACCESS @0x18 in SelectorDataList::execute, c20a
                # GUARD_EXC_MTE_SYNC_FAULT in JSObject::putByIndex) happens
                # AFTER READY.  So `crash_now` is kept, not unlinked -- the
                # hold samples the delta the way the not-gated path does at
                # its end, so a death DURING the hold lands as crash-post.txt.
                self.logline("GATES %s %s runner=inproc holding dir=%s"
                             % (tag, self.now(), self.run_dir), "READY", 0)
                self.mile("GATES %s" % tag)
                gev = _sup.gate_evidence_for_tag(
                    os.path.join(self.cfg.data, "beacons.log"), tag)
                self.logline("GATES-EVIDENCE tag=%s install=%s selftest=%s "
                             "phasec=%s all_ok=%s %s"
                             % (tag, gev.get("install_ok"),
                                gev.get("selftest_ok"), gev.get("phasec_ok"),
                                gev.get("all_ok"), self.now()), "READY", 0)
                try:
                    with open(os.path.join(self.run_dir, "gates.json"), "w",
                              encoding="utf-8") as fh:
                        json.dump(gev, fh, sort_keys=True)
                except OSError:
                    pass
                self.bk.bk_status(tag, os.path.join(self.run_dir, "status.json"))
                self.lastcls, self.lastd, self.lastdeath = "gated", "none", "/pl/phasec"
                self.logline("READY %s gate=GATES -> HOLDING tab, holding"
                             % tag, "READY", 0)
                # A3: the hold is now the story -- the per-tick write in
                # _hold_watch keeps this snapshot's heartbeat fresh
                self.phase.write(tag=tag, stage="hold", state="holding",
                                 verdict="gated", next=_phase.NEXT["gated"],
                                 ladder=list(getattr(self.phase_clock,
                                                     "marks", {}).keys()))
                if self.sup is not None:
                    self.sup.terminal(_sup.T_HOLDING, tag,
                                      "hold=indefinite (death/operator only)")
                hold_t0 = time.time()
                await self._hold_watch(crash_now, cref, tag)
                hold_s = self._hold_seconds(hold_t0)
                # A3: the hold ended (renderer death or operator stop)
                self.phase.write(tag=tag, stage="decided", state="decided",
                                 verdict="gated", hold_s=hold_s,
                                 rc=10)
                boot_after = await self.bk.bk_boot_id() if self.sup else None
                ps_end = getattr(self, "_last_page_state", None) or {}
                self.last_info = {
                    "dir": self.run_dir, "gated": True, "hold_s": hold_s,
                    "hold_alive": self._last_holdprobe_alive(),
                    "cls": "gated", "d": self.lastd, "death": self.lastdeath,
                    "wedge": bool(self.wedge_phase),
                    "wedge_phase": self.wedge_phase,
                    "crash_pre_md5": cref, "start": self.start_z,
                    "boot_at_start": b, "boot_after": boot_after,
                    "marks": dict(getattr(self.phase_clock, "marks", {}) or {}),
                    "phase": getattr(self.phase_clock, "phase", None),
                    # RESEARCH.md §3.3.4: the page verdict + crash summary the
                    # hold ended with (additive keys; capture() books them)
                    "page_state": ps_end.get("state"),
                    "page_reloads": ps_end.get("reloads"),
                    "page_opens": ps_end.get("opens"),
                    "page_epoch": ps_end.get("epoch"),
                    "page_violations": len(
                        ps_end.get("clean_start_violations") or []),
                    "crashes_today": getattr(self, "_last_crash_summary",
                                             None),
                    "gates_evidence": gev,
                }
                if cfg.keep_rolling:
                    # measurement mode: the gate is the RESULT, not the end
                    self.logline("GATE-RELEASED %s keep-rolling %s"
                                 % (tag, self.now()), "READY", 0)
                return tag, 10

            # ---- not gated: the roll ended by itself -------------------
            wc_post = await self.bk.bk_wc_dump()
            with open(os.path.join(self.run_dir, "wc-post.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(wc_post)
            wcpost = _pids_opt(wc_post)
            await self._crash_delta(crash_now, cref, tag)
            self.bk.bk_status(tag, os.path.join(self.run_dir, "status.json"))

            clsjson, _crc = self.classify(self.run_dir)
            with open(os.path.join(self.run_dir, "class.json"), "w",
                      encoding="utf-8") as fh:
                fh.write(clsjson + "\n")
            try:
                j = json.loads(clsjson or "{}")
            except ValueError:
                j = {}
            self.lastcls = j.get("cls", "?")
            d = j.get("D")
            self.lastd = "none" if not d else d
            self.lastdeath = j.get("death", "") or ""
            self.lastcv = ("cv_on=%s el=%s ct=%s ef=%s nf=%s"
                           % (j.get("cv_on"), j.get("cv_el"), j.get("cv_ct"),
                              j.get("err_fonts"), j.get("nofake")))
            self.logline("ROLL %s rc=%s cls=%s D=%s death=%s %s %s "
                         "wc-post=[%s]" % (tag, rc, self.lastcls, self.lastd,
                                           self.lastdeath, self.lastcv,
                                           self.now(), wcpost),
                         "ROLL", 0)
            self.mile("ROLL %s" % tag)
            # A3: one snapshot per verdict -- the NEXT hint is the one-line
            # answer to "what do I do now" (RESEARCH.md §1.7.2 blame table)
            self.phase.write(
                tag=tag, stage="decided", state="decided",
                verdict=self.lastcls, d=self.lastd, death=self.lastdeath,
                wedge_phase=self.wedge_phase, rc=rc,
                ladder=list(getattr(self.phase_clock, "marks", {}).keys()),
                next=(_phase.NEXT["wedge"] if self.lastcls.startswith("wedge")
                      else _phase.NEXT.get(self.lastcls, "")))

            if (self.automation and not self.blocked
                    and self._runlog_has("RemoteAutomationNotEnabledError")):
                self.blocked = 1
                self.logline(
                    "BLOCKED remote-automation tag=%s -- NO WebDriver session: "
                    "Remote Automation is OFF on this device, so the page is "
                    "never loaded and nothing can beacon.  Fix: on the device, "
                    "Settings > Apps > Safari > Advanced > Remote Automation -> "
                    "ON (iOS < 18: Settings > Safari > Advanced).  Not the cable "
                    "and not the network. %s" % (tag, self.now()),
                    "BLOCKED", 0)
            self.last_info = {
                "dir": self.run_dir, "gated": False, "hold_s": None,
                "hold_alive": None, "cls": self.lastcls, "d": self.lastd,
                "death": self.lastdeath, "wedge": bool(self.wedge_phase),
                "wedge_phase": self.wedge_phase, "crash_pre_md5": cref,
                "start": self.start_z, "boot_at_start": b,
                "marks": dict(getattr(self.phase_clock, "marks", {}) or {}),
                "phase": getattr(self.phase_clock, "phase", None),
                "gate_fail": self._runlog_has("ret=false"),
                "fail_fast": bool(self.fail_phase),
                "fail_phase": self.fail_phase,
                "in_row": bool(self.phase_clock
                               and self.phase_clock.marks.get("arr")
                               and not self.phase_clock.marks.get("rows")),
            }
            if rc == 2 and attempt < 2 and self.sup is None:
                # Old (unsupervised) behaviour: one fresh-tag retry on rc=2.
                # With the supervisor this policy lives in pwn_supervisor.py.
                spent = tag
                tag = alloc.fresh_retry(spent)
                self.logline("RETRY %s after rc=2 %s retry-tag=%s"
                             % (spent, self.now(), tag), "RETRY", 0)
                self.mile("RETRY %s retry-tag=%s" % (spent, tag))
                await asyncio.sleep(30)
                continue
            return tag, rc

    def _extra_query(self):
        """cfg.extra (W18_EXTRA) with any page-level retry key removed."""
        return _stream.strip_retry_param(self.cfg.extra or "")

    def _short_url(self, tag):
        """The /r/<tag> alias: levers stay on the server, HID types ~45 chars.

        The caller's own query (W18_EXTRA) is appended verbatim, exactly where
        the full URL puts it, so lever precedence is identical
        (server.chain_url).
        """
        extra = self._extra_query()
        return "%s/r/%s%s" % (self.bk.bk_base(), tag,
                             ("?" + extra) if extra else "")

    async def _roll(self, tag, url):
        """Start the roll, watch for the gate, return (rc, gated)."""
        task = asyncio.ensure_future(self.bk.bk_run_roll(tag, url, self.run_dir))
        watch = asyncio.ensure_future(self._wc_watch(task))
        wd = None
        self.phase_clock = None
        # A3: the roll itself starts now (NAV in PhaseClock's terms; the
        # 5 s watcher below refines landing/install/rows/restored)
        self.phase.write(tag=tag, stage="nav", state="running")
        if self.sup is not None:
            self.phase_clock = _sup.PhaseClock(
                self.run_dir, os.path.join(self.cfg.data, "beacons.log"),
                tag, self.sup.sc.deadlines)
            wd = asyncio.ensure_future(
                self._phase_watch(task, self.phase_clock, tag))
        gated = False
        handed = False
        try:
            gated = await self._gate_wait(task)
            if not gated:
                try:
                    rc = await task
                except asyncio.CancelledError:
                    cur = asyncio.current_task()
                    being_cancelled = bool(
                        cur is not None and getattr(cur, "cancelling", lambda: 0)())
                    if ((self.wedge_phase is None and self.fail_phase is None)
                            or being_cancelled):
                        raise
                    rc = 124          # the watchdog/fast-fail ended the attempt
                watch.cancel()
                await asyncio.gather(watch, return_exceptions=True)
                return rc, False
            watch.cancel()
            await asyncio.gather(watch, return_exceptions=True)
            # Do NOT cancel the roll at the gate any more: arroll is inside
            # its hold loop, and that hold is the only window in which the
            # post-READY death can be observed at all.  Hand the task to the
            # caller, which watches the hold and records the crash receipt.
            self.roll_task = task
            handed = True
            return 10, True
        finally:
            if wd is not None and not wd.done():
                wd.cancel()
                await asyncio.gather(wd, return_exceptions=True)
            if not handed:
                for t in (watch, task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(watch, task, return_exceptions=True)
            elif not watch.done():
                watch.cancel()
                await asyncio.gather(watch, return_exceptions=True)

    async def _phase_watch(self, task, clock, tag):
        """Per-phase watchdog: a deadline expiry is a WEDGE, not a crash.

        It cancels the roll task (arroll's own finally releases the WebDriver
        session) and leaves `wedge_phase` for run_one's bookkeeping.
        """
        while not task.done():
            await asyncio.sleep(5)
            if task.done():
                return
            phase, verdict, info = clock.poll()
            self._phase_note(tag, phase, verdict, info, clock)
            if verdict == "failed":
                self.fail_phase = phase
                self.logline("SUP FAIL-FAST phase=%s tag=%s %s"
                             % (phase, tag, json.dumps(info, sort_keys=True)),
                             "WATCHDOG", 0)
                self.mile("SUP-FAIL-FAST %s %s" % (phase, tag))
                task.cancel()
                return
            if verdict == "wedge":
                self.wedge_phase = phase
                self.logline("SUP WATCHDOG phase=%s tag=%s %s"
                             % (phase, tag, json.dumps(info, sort_keys=True)),
                             "WATCHDOG", 0)
                self.mile("SUP-WATCHDOG %s %s" % (phase, tag))
                task.cancel()
                return
            if phase == "HOLD":
                return

    def _phase_note(self, tag, phase, verdict, info, clock):
        """A3: one phase.json snapshot per watchdog poll (5 s; pwn_phase.py).

        Read-only bookkeeping of what the poll already returned: the clock's
        phase + deadlines (silence), the milestone ladder, and the newest
        beacon name of this poll as `last_beacon`.  The writer swallows its
        own errors, so this can never disturb the watchdog.
        """
        names = [k for k, v in info.items()
                 if isinstance(v, int) and v > 0
                 and k not in ("phase", "elapsed")]
        try:
            self.phase.write(
                tag=tag, stage=phase.lower(),
                state=("stalled" if verdict == "wedge" else "running"),
                phase_s=round(time.time() - clock.phase_t0, 1),
                silence_s=round(time.time() - clock.last_progress, 1),
                ladder=list(clock.marks.keys()),
                last_beacon=(names[-1] if names else None),
                wedge_phase=(phase if verdict == "wedge" else None))
        except Exception:
            pass

    async def _wc_watch(self, task):
        """The 3 s WebContent watcher the legacy sweep ran as a subshell."""
        path = os.path.join(self.run_dir, "wc-live.txt")
        with open(path, "a", encoding="utf-8") as fh:
            while not task.done():
                fh.write(await self.bk.bk_wc_dump())
                fh.flush()
                await asyncio.sleep(3)

    async def _gate_wait(self, task):
        """Poll run.log for 'GATES -> HOLDING' every 5 s while the roll runs."""
        path = os.path.join(self.run_dir, "run.log")
        while not task.done():
            if self._runlog_has("GATES -> HOLDING", path):
                return True
            await asyncio.sleep(5)
        return self._runlog_has("GATES -> HOLDING", path)

    async def _crash_delta(self, crash_now, cref, tag):
        """The receipt test, callable DURING a hold and at every roll end.

        Name-based through pwn_supervisor.pull_crash(): with the store's
        25-per-process cap a new receipt evicts the oldest, so a count/md5 can
        be identical while the one entry worth keeping is already gone.  Each
        sample pulls the NEW NAMES into <run>/ips/ immediately and merges the
        listing into crash-post.txt (a union, never a shrinking rewrite).

        The baseline is keyed by BootSessionID: after a reboot the store is
        rotated onto the new boot instead of being compared against the old
        one (which reported every stale .ips as 'new' every sample).  Returns
        (is_new, cref, classes) -- classes is {class: count} of THIS sample's
        pulled receipts (pwn_supervisor.classify_receipts), so a WebContent
        death reads as webcontent=1 instead of a bare crash=new.  Also
        refreshes self._last_crash_summary (crashes_today by process, from
        the store listing this sample saw).
        """
        base = getattr(self, "_crash_base_names", None)
        if base is None:
            base = _sup.crash_names(self.cfg.crash_base)
        try:
            ok, pulled, led = await _sup.pull_crash(
                self.bk, self.cfg, self.run_dir, tag=tag, now_path=crash_now,
                baseline=base)
        except Exception as exc:
            self.logline("CRASH-PULL-FAIL tag=%s %r %s"
                         % (tag, exc, self.now()), "SERVER", 0)
            return False, cref, {}
        self._last_crash_summary = _sup.crash_summary(
            led.seen if led is not None else [])
        if led is not None and led.lost:
            self.logline("CRASH-LOST tag=%s names=%s (evicted by the 25-cap "
                         "before the pull) %s"
                         % (tag, ",".join(led.lost), self.now()), "SERVER", 0)
            self.mile("CRASH-LOST %s" % tag)
        if pulled:
            classes = _sup.classify_receipts(pulled)
            self.logline("CRASH-POST tag=%s dir=%s new=%s classes=%s "
                          "(pulled immediately)"
                          % (tag, self.run_dir, ",".join(pulled),
                             _sup.crash_class_line(classes) or "?"),
                          "SERVER", 1)
            return True, cref, classes
        if not ok:
            self.logline("CRASH-PULL-PENDING tag=%s store kept for the next "
                         "sample %s" % (tag, self.now()), "SERVER", 0)
        return False, cref, {}

    async def _cap_watch(self, tag, max_s=120.0):
        """drv/cap early capture on READY: the live-proof beacon, as booked.

        arroll books drv/cap in the first hold tick (el >= 30 s).  The shell
        harness polled beacons.log for it; keep that here so the proof is a
        file in the run dir even if the hold dies right after.
        """
        path = os.path.join(self.cfg.data, "beacons.log")
        try:
            off = os.path.getsize(path)
        except OSError:
            off = 0
        pat = re.compile(r"/beacon/%s(?:%%2F|/)drv(?:%%2F|/)cap(?:[? ])"
                         % re.escape(tag))
        t0 = time.time()
        while time.time() - t0 < max_s:
            await asyncio.sleep(5)
            chunk = ""
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(off)
                    chunk = fh.read()
                    off = fh.tell()
            except OSError:
                pass
            for ln in chunk.splitlines():
                if not pat.search(ln):
                    continue
                text = urllib.parse.unquote(ln)
                i = text.find("cap?")
                payload = text[i + 4:].strip() if i >= 0 else text
                out = os.path.join(self.run_dir, "cap.txt")
                try:
                    with open(out, "w", encoding="utf-8") as fh:
                        fh.write(payload + "\n")
                except OSError:
                    return False
                self.logline("CAP-BEACON tag=%s saved=%s %s"
                             % (tag, out, self.now()), "READY", 0)
                self.mile("CAP-BEACON %s" % tag)
                return True
        self.logline("CAP-BEACON tag=%s none within %.0fs %s"
                     % (tag, max_s, self.now()), "READY", 1)
        return False

    async def _hold_watch(self, crash_now, cref, tag):
        """Hold-probe: watch arroll's HOLD and record a death inside it.

        Automation ON: arroll beacons `drv/holdprobe {alive,t,err}` every
        tick; here the crash receipts are sampled on the same idea, so a
        WebContent that dies ~1 s after READY leaves crash-post.txt instead
        of nothing.  Under the supervisor this is also the EARLY-DEATH
        detector: arroll's own DEAD_GRACE is 600 s, so two consecutive
        alive=False probes plus a new crash receipt (or WebContent gone) end
        the attempt now instead of ten minutes from now.

        Automation OFF: there is no JS probe.  The same 30 s sample feeds
        `hold_should_end_no_probe`: a new crash receipt WITH zero WebContent,
        or zero WebContent for two consecutive samples.  A crash alone never
        ends a hold, and a hung renderer is not detected -- the documented
        tradeoff of dropping the probe (RESEARCH.md).

        Corpse policy (the nc68.sh patch): a crash/corpse line is NEVER a
        reason to stop a hold by itself.
        """
        task = self.roll_task
        n = 0
        alive_false = 0
        zero_samples = 0
        cap_task = (asyncio.ensure_future(self._cap_watch(tag))
                    if self.automation else None)
        # RESEARCH.md §3.3.4: page-level liveness/reload verdict (read-only,
        # additive).  W18_PAGESTATE_END opts the page verdict into the death
        # policy; without it the HOLD line / phase.json only GAIN fields and
        # the hold semantics are exactly the 2026-12-19 ones.
        pt = _page.PageTracker(self.cfg.data, tag)
        page_end = _sup.truthy(os.environ.get("W18_PAGESTATE_END", ""))
        try:
            page_stale_need = int(os.environ.get("W18_PAGESTATE_STALE_NEED")
                                  or 2)
        except ValueError:
            page_stale_need = 2
        end_classes = set(
            x.strip() for x in
            (os.environ.get("W18_CRASH_END_CLASS") or "").split(",")
            if x.strip())
        page_stale_samples = 0
        page_errors = 0
        try:
            while task is not None and not task.done():
                await asyncio.sleep(HOLD_SAMPLE_S)
                n += 1
                new, cref, classes = await self._crash_delta(crash_now,
                                                             cref, tag)
                wc = await self.bk.bk_wc_dump()
                npids = wc.count('"pid"')
                try:
                    ps = pt.sample()
                except Exception as exc:
                    # diagnostics must never take a healthy hold down: the
                    # verdict degrades to unknown and the hold goes on
                    ps = _page.unknown_sample()
                    if not page_errors:
                        self.logline(
                            "HOLD-PAGESTATE-ERROR tag=%s %r %s"
                            % (tag, exc, self.now()), "READY", 0)
                    page_errors += 1
                self._last_page_state = ps
                viol = list(ps.get("clean_start_violations") or [])
                if viol:
                    # Restored/full-URL loads are violations, never ignored.
                    ps = dict(ps)
                    if ps.get("state") == "alive":
                        ps["state"] = "reloaded"
                    self.logline(
                        "HOLD-PAGESTATE-VIOLATION tag=%s n=%d kinds=%s %s"
                        % (tag, len(viol),
                           ",".join(sorted(set(str(v.get("kind") or "?")
                                               for v in viol))),
                           self.now()), "READY", 0)
                if ps["state"] == "stale":
                    page_stale_samples += 1
                else:
                    page_stale_samples = 0
                if self._last_crash_summary != self._prev_crash_summary:
                    self._prev_crash_summary = self._last_crash_summary
                    self.logline("CRASH-SUMMARY tag=%s crashes_today=%s %s"
                                 % (tag,
                                    _sup.crash_class_line(
                                        self._last_crash_summary or {})
                                    or "none", self.now()), "SERVER", 1)
                if self.automation:
                    lp = self._last_holdprobe_alive()
                    if lp is False:
                        alive_false += 1
                    else:
                        alive_false = 0
                else:
                    lp = None
                    zero_samples = zero_samples + 1 if npids == 0 else 0
                crash_s = "none"
                if new:
                    crash_s = ("new:" + _sup.crash_class_line(classes)
                               if classes else "new")
                self.logline("HOLD tag=%s +%ds roll=%s wc_pids=%d crash=%s "
                             "alive=%s streak=%d%s %s %s"
                             % (tag, n * HOLD_SAMPLE_S,
                                "done" if task.done() else "holding",
                                npids, crash_s,
                                lp, alive_false,
                                "" if self.automation
                                else " zero=%d" % zero_samples,
                                _page.describe(ps), self.now()),
                             "READY", 0)
                # A3: keep the phase.json heartbeat fresh during a long hold
                # (the 5 s watcher retires at HOLD; without this the file
                # would claim "holding" forever with a stale heartbeat)
                self.phase.write(tag=tag, stage="hold", state="holding",
                                 hold_s=n * HOLD_SAMPLE_S,
                                 page_state=ps["state"],
                                 page_reloads=ps["reloads"],
                                 page_opens=ps.get("opens", 0),
                                 page_epoch=ps.get("epoch"),
                                 page_violations=len(
                                     ps.get("clean_start_violations") or []))
                if self.automation and new and lp is not False:
                    self.logline("HOLD-CORPSE tag=%s crash receipt new but "
                                 "HOLD-PROBE alive=%s -- NOT stopping (the "
                                 "hold probe is authoritative) %s"
                                 % (tag, lp, self.now()), "READY", 0)
                if self.sup is not None:
                    if self.automation:
                        end = _sup.hold_should_end(alive_false, new, npids)
                    else:
                        end = _sup.hold_should_end_no_probe(
                            new, npids, zero_samples,
                            page_state=(ps["state"] if page_end else None),
                            page_stale_samples=page_stale_samples,
                            page_stale_need=page_stale_need,
                            crash_classes=classes, end_classes=end_classes)
                    if end:
                        self.logline("SUP EARLY-DEATH tag=%s mode=%s "
                                     "alive_false=%d crash=%s wc_pids=%d "
                                     "zero_samples=%d page=%s %s"
                                     % (tag, "probe" if self.automation
                                        else "no-probe", alive_false, new,
                                        npids, zero_samples, ps["state"],
                                        self.now()),
                                     "SUPERVISOR", 0)
                        self.mile("SUP-EARLY-DEATH %s" % tag)
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                        break
        except asyncio.CancelledError:
            # interrupted mid-hold: stop the hold so arroll's finally can
            # release the automation session (or its power assertion) cleanly
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            raise
        finally:
            if cap_task is not None:
                cap_task.cancel()
                await asyncio.gather(cap_task, return_exceptions=True)
        # the hold is over and the roll returned: final receipt
        await self._crash_delta(crash_now, cref, tag)
        self.logline("HOLD-END tag=%s ticks=%d crashes_today=%s %s %s"
                     % (tag, n,
                        _sup.crash_class_line(
                            self._last_crash_summary or {}) or "none",
                        _page.describe(self._last_page_state)
                        if self._last_page_state else "page=unknown",
                        self.now()), "READY", 0)
        return n

    def _last_holdprobe_alive(self):
        """Last HOLD-PROBE alive value in run.log (None when none yet)."""
        try:
            with open(os.path.join(self.run_dir, "run.log"), "r",
                      encoding="utf-8", errors="replace") as fh:
                last = None
                for ln in fh:
                    m = re.search(r"HOLD-PROBE .*alive=(\w+)", ln)
                    if m:
                        last = (m.group(1) == "True")
                return last
        except OSError:
            return None

    def _hold_seconds(self, hold_t0):
        """HOLD-END's own number when arroll printed it, else wall time."""
        try:
            with open(os.path.join(self.run_dir, "run.log"), "r",
                      encoding="utf-8", errors="replace") as fh:
                ms = re.findall(r"HOLD-END held=(\d+)s", fh.read())
            if ms:
                return int(ms[-1])
        except OSError:
            pass
        return round(time.time() - hold_t0, 1)

    async def _single_attempt(self, tag, url_for, alloc):
        """The no-supervisor path as the same async iterator shape."""
        tag, rc = await self.run_one(tag, url_for, alloc)
        yield tag, rc, None

    # ------------------------------------------------------------ helpers
    def tags(self):
        """This sweep's PLANNED tags: prefix + a..l, capped at 12 letters
        (a sweep past 12 rolls mints r<N> tags via TagAlloc, never letters)."""
        n = min(max(self.cfg.rolls, 1), len(LETTERS))
        return [self.cfg.prefix + LETTERS[i - 1] for i in range(1, n + 1)]

    def _runlog_has(self, needle, path=None):
        try:
            with open(path or os.path.join(self.run_dir, "run.log"),
                      "r", encoding="utf-8", errors="replace") as fh:
                return needle in fh.read()
        except OSError:
            return False

    def _class_has(self, pattern):
        try:
            with open(os.path.join(self.run_dir, "class.json"), "r",
                      encoding="utf-8", errors="replace") as fh:
                return re.search(pattern, fh.read()) is not None
        except OSError:
            return False

    def _tag_in_beacons(self, tag):
        pat = re.compile(r"/beacon/%s(%%2F|/)" % re.escape(tag))
        try:
            with open(os.path.join(self.cfg.data, "beacons.log"), "r",
                      encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if pat.search(line):
                        return True
        except OSError:
            pass
        return False

    def _stash_times(self, start_z, end_z):
        """class.json `_start`/`_end`: same json.dump shape as the legacy sweep."""
        path = os.path.join(self.run_dir, "class.json")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                j = json.load(fh)
        except (OSError, ValueError):
            return
        j["_start"] = start_z
        j["_end"] = end_z
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(j, fh)

    def ledger_row(self, tag):
        """18 columns, tab separated, one row per roll (byte-identical)."""
        path = os.path.join(self.run_dir, "class.json")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                j = json.load(fh)
        except (OSError, ValueError):
            return
        row = [self.run_dir, tag, j.get("_start") or "", j.get("_end") or "",
               str(j.get("safari_pre")), str(j.get("safari_new")),
               ",".join(j.get("wc_pre") or []), ",".join(j.get("wc_pre") or []),
               ",".join(j.get("wc_pids") or []), str(j.get("wc_n")),
               "yes" if j.get("fresh") else "no", j.get("cls", "?"),
               str(j.get("D")), j.get("death", ""), str(j.get("nav_ms")),
               str(j.get("blanknav_to")), str(j.get("sessfail_to")),
               str(j.get("gates")), j.get("boot") or ""]
        with open(self.cfg.ledger, "a", encoding="utf-8") as fh:
            fh.write("\t".join(row) + "\n")


def _md5(path):
    import hashlib
    try:
        with open(path, "rb") as fh:
            return hashlib.md5(fh.read()).hexdigest()
    except OSError:
        return ""


def _sha_line(path):
    """`shasum -a 256 <path>` output: `<hex>  <path>`."""
    import hashlib
    try:
        with open(path, "rb") as fh:
            return "%s  %s\n" % (hashlib.sha256(fh.read()).hexdigest(), path)
    except OSError as exc:
        return "shasum: %s: %s\n" % (path, getattr(exc, "strerror", exc))


def _pids_opt(text):
    return "".join(m + "," for m in re.findall(r'"pid"\s*:\s*"?(\d+)', text or ""))
