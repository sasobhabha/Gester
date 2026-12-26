# The roll ends; the reason survives it.
"""pwn_supervisor.py -- retry / watchdog / evidence / lane supervision.

The reliability plan (RESEARCH.md §3.3.3) reduced the
orchestration gap to five things the pwn did not do:

  * retry a renderer CRASH (the old driver retried rc=2 exactly once and
    nothing else);
  * detect death EARLY (arroll's own DEAD_GRACE is 600 s -- ten minutes of a
    hold that is already dead);
  * bound a hang (no per-phase deadline existed: a wedged row ran until the
    harness gave up);
  * capture the evidence of a failed attempt before the next attempt's
    crash-store rotation;
  * keep ONE lane per device (the target.env claim was advisory: a second
    pwn on the same UDID could still start).

This module owns those.  It is deliberately stdlib-only and device-free:
everything device-shaped goes through the driver's backend (`bk_*`), so the
same supervisor runs on the Air backend and on a vphone transport.

The policy table (OUTCOMES below) is RESEARCH.md §3.3.3:
every attempt ends in a named outcome, an outcome maps to (retry, backoff,
cap), and the caps are per sweep.  Reads of the environment happen once in
`SupConfig.from_env()` so a test can build one without touching os.environ.
"""
import asyncio
import errno
import fcntl
import hashlib
import json
import os
import re
import time
import urllib.parse

# ---- outcome classes (plan 1.1) -------------------------------------------
INFRA = "INFRA-FAIL"
PRE_INSTALL = "PRE-INSTALL-DEATH"
GATE_FAIL = "GATE-FAIL"
ROW_WEDGE = "ROW-WEDGE"
IN_ROW = "IN-ROW-CRASH"
TAIL_DEATH = "TAIL-DEATH"
HOLD_SUSTAINED = "HOLD-SUSTAINED"
OPERATOR = "OPERATOR"
EVIDENCE_LOST = "EVIDENCE-LOST"

# (retry, backoff s, cap per sweep); None cap = unbounded by this table
OUTCOMES = {
    INFRA:        (True, 30.0, 10),
    PRE_INSTALL:  (True, 10.0, 20),
    GATE_FAIL:    (True, 15.0, 10),
    IN_ROW:       (True, 15.0, 10),
    TAIL_DEATH:   (True, 15.0, 10),
    ROW_WEDGE:    (True, 60.0, 5),
    HOLD_SUSTAINED: (False, 0.0, None),
    OPERATOR:     (False, 0.0, None),
    EVIDENCE_LOST: (False, 0.0, None),
}

# terminal states, one word each, for the ledger / the operator
T_HOLDING = "HOLDING"
T_HOLD_SUSTAINED = "HOLD-SUSTAINED"
T_BUDGET = "BUDGET-EXHAUSTED"
T_OPERATOR = "OPERATOR"
T_INFRA = "INFRA-CIRCUIT-BREAK"
T_EVIDENCE = "EVIDENCE-LOST"
T_STOP = "STOP"

# per-phase watchdog defaults (s).  Deliberately generous: a false kill
# costs a whole roll, a slow true kill costs HOLD_SAMPLE_S.
PHASE_DEADLINES = {
    "NAV": 300.0,        # roll start -> page loaded (run.log 'nav ok')
    "LANDING": 600.0,    # nav ok -> /D (the warm batches are in here)
    "INSTALL": 240.0,    # /D -> /pl/install
    "ROWS": 300.0,       # /pl/arr or /pl/install -> /nc/done
    "RESTORED": 150.0,   # /nc/done -> /pl/restored + /budget
    "HOLD": None,       # indefinite by policy; death is the only exit
}


def truthy(v):
    if isinstance(v, bool):
        return v
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _md5(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.md5(fh.read()).hexdigest()
    except OSError:
        return ""


# ---- crash-store baseline, keyed by BootSessionID -------------------------
# A reboot moves the crash store: entries that predate the hold can look like
# a fresh delta against a baseline taken on the OLD boot, which used to make
# the supervisor log CRASH-POST every sample forever.  The baseline therefore
# remembers WHICH boot it belongs to (a sidecar next to the listing), and a
# boot change adopts the current listing as the new baseline instead of
# calling its entries "new".
CRASH_BOOT_SUFFIX = ".boot"


def crash_boot_path(crash_base):
    return crash_base + CRASH_BOOT_SUFFIX


def read_crash_boot(crash_base):
    try:
        with open(crash_boot_path(crash_base), "r", encoding="utf-8",
                  errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def write_crash_boot(crash_base, boot):
    path = crash_boot_path(crash_base)
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write((boot or "") + "\n")
        os.replace(tmp, path)
    except OSError:
        pass


def crash_boot_moved(crash_base, boot_now):
    """True when the baseline was taken on a different boot session."""
    old = read_crash_boot(crash_base)
    return bool(boot_now and old and old != boot_now)


def note_crash_boot(crash_base, boot_now):
    """Bind a just-taken baseline to this boot.  Returns the old boot ('')."""
    old = read_crash_boot(crash_base)
    if boot_now and old != boot_now:
        write_crash_boot(crash_base, boot_now)
    return old


def adopt_crash_baseline(crash_base, crash_now, boot_now):
    """Make the fresh listing the baseline for `boot_now`.  Returns old boot.

    The listing is MOVED onto the baseline path (the caller's temporary file
    is consumed).  Called only after a reboot, so nothing in it can be a new
    entry of the current attempt by definition.
    """
    old = read_crash_boot(crash_base)
    try:
        if crash_now and os.path.exists(crash_now):
            os.replace(crash_now, crash_base)
    except OSError:
        return old
    write_crash_boot(crash_base, boot_now or "")
    return old


# ---- crash-store names, not counts ----------------------------------------
# The VM keeps 25 .ips PER PROCESS and silently drops the oldest; the Air
# store has the same shape (README:118-121, RESEARCH.md §3.4.4).  A
# COUNT -- or an md5 of a summary that only carries counts -- is identical
# before and after a rollover (one new receipt, one evicted), so a late pull
# loses exactly the entry it was meant to keep.  The baseline is therefore a
# SET OF NAMES: every sample diffs it, new names are pulled immediately, and a
# name that disappears before it could be pulled is booked LOST instead of
# vanishing silently.
CRASH_LS_RE = re.compile(r"(\S+\.ips)\b")
# retry ladders (tests shorten them; they are the only sleeps in the receipt path)
CRASH_LS_RETRY_S = (0, 5, 15)
CRASH_PULL_RETRY_S = (1, 2, 3)


def crash_entries(path):
    """[(basename, original line)] for every .ips mention in a listing."""
    out, seen = [], set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.rstrip("\n")
                m = CRASH_LS_RE.search(ln)
                if not m:
                    continue
                nm = os.path.basename(m.group(1))
                if nm in seen:
                    continue
                seen.add(nm)
                out.append((nm, ln))
    except OSError:
        pass
    return out


def crash_names(path):
    """The .ips NAMES in one listing (the only stable identity)."""
    return [nm for nm, _ln in crash_entries(path)]


def crash_name_diff(before, now):
    """(new, gone) -- set diff on NAMES, order-preserving.

    `gone` is the rollover half: with a 25-entry store a new receipt evicts
    the oldest, so "now" can be exactly as long as "before" while one name in
    each direction changed.
    """
    b, n = set(before), set(now)
    return ([x for x in now if x not in b], [x for x in before if x not in n])


# ---- crash receipt classes (RESEARCH.md §2.4.3) ---------------------
# The hold reported ONE `crash=new` for every receipt, so a WebContent death
# was indistinguishable from a dtscreencaptured noise receipt -- and a
# WebContent death under a second renderer (wc_pids staying 2) was invisible
# in the verdict.  Classify by process/bundle instead; the classes are the
# ones the crash report ranked: WebContent (hold relevant), GPU, Networking,
# Safari UI, dtscreencaptured (noise), JetsamEvent (memory pressure), and
# `other` for whatever the store holds next.
CRASH_CLASS_ORDER = ("webcontent", "gpu", "networking", "safariui",
                     "jetsam", "dtscreencaptured", "other")


def classify_receipt(name):
    """One .ips BASENAME -> its process class (never raises)."""
    n = (name or "").lower()
    if n.startswith("jetsamevent"):
        return "jetsam"
    if n.startswith("dtscreencaptured"):
        return "dtscreencaptured"
    if "webcontent" in n:
        # also catches com.apple.WebKit.WebContent.cpu_resource-*.ips (the
        # CPU-budget watchdog kill) and WebContentExtension receipts
        return "webcontent"
    if "webkit.gpu" in n or n.startswith("com.apple.webkit.gpu"):
        return "gpu"
    if "networking" in n:
        return "networking"
    if "mobilesafari" in n or n.startswith("com.apple.safari"):
        return "safariui"
    return "other"


def classify_receipts(names):
    """{class: count} over .ips basenames -- only non-zero, in CRASH_CLASS_ORDER."""
    out = {}
    for nm in names or []:
        c = classify_receipt(nm)
        out[c] = out.get(c, 0) + 1
    return {c: out[c] for c in CRASH_CLASS_ORDER if c in out}


def crash_class_line(classes):
    """{"webcontent":1,"gpu":2} -> "webcontent=1,gpu=2" ('' when empty)."""
    return ",".join("%s=%d" % (k, v)
                    for k, v in (classes or {}).items())


# ---- gated HOLD evidence (install/selftest/phasec) -------------------------
GATE_KEYS = (("install", "ret"), ("selftest", "ok"), ("phasec", "ok"))


def gate_evidence(lines):
    """Parse pl/install ret:true, pl/selftest ok:true, pl/phasec ok:true.

    Presence keys keep the original attempt-record shape; the `_ok` keys
    record the actual true values so a hold summary can distinguish a gate
    that ran from a gate that passed.  This is evidence storage only: the
    hold is not blocked on live eval or any post-hold page probe.
    """
    out = {"install": False, "selftest": False, "phasec": False,
           "install_ok": False, "selftest_ok": False, "phasec_ok": False}
    for raw in lines or []:
        line = urllib.parse.unquote(str(raw))
        for name, key in GATE_KEYS:
            if ("/pl/" + name) not in line:
                continue
            out[name] = True
            if re.search(r'"%s"\s*:\s*true\b' % re.escape(key), line):
                out[name + "_ok"] = True
    out["all_ok"] = bool(out["install_ok"] and out["selftest_ok"]
                         and out["phasec_ok"])
    return out


def gate_evidence_for_tag(beacons_path, tag):
    """Read one tag's beacon rows from beacons.log and return gate_evidence."""
    pat = re.compile(r"/beacon/%s(?:%%2F|/)" % re.escape(tag))
    rows = []
    try:
        with open(beacons_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if pat.search(line):
                    rows.append(line.rstrip("\n"))
    except OSError:
        pass
    return gate_evidence(rows)


# .ips names embed the DEVICE-LOCAL capture time: <Proc>-YYYY-MM-DD-HHMMSS.ips
CRASH_DATE_RE = re.compile(r"-(\d{4}-\d{2}-\d{2})-\d{6}\.ips$")


def crash_date(name):
    """The device-local day of one receipt ('' when the name carries none)."""
    m = CRASH_DATE_RE.search(name or "")
    return m.group(1) if m else ""


def device_day(now=None):
    """The device-local calendar day ('YYYY-MM-DD') behind crashes_today.

    Receipts are named in DEVICE-local time.  With the pwn host and the
    device in one room that is the host's local zone, which is the default;
    set W18_DEVICE_UTC_OFFSET (hours, e.g. '3' or '-5.5') when the host runs
    in another zone.  Host UTC is never assumed (it would misattribute an
    EAT device near midnight), and neither is the newest receipt's date:
    right after device midnight the store still holds only yesterday's
    receipts, and those are not today's crashes.
    """
    now = time.time() if now is None else now
    try:
        off = float(os.environ.get("W18_DEVICE_UTC_OFFSET", ""))
    except ValueError:
        off = None
    if off is not None:
        return time.strftime("%Y-%m-%d", time.gmtime(now + off * 3600.0))
    return time.strftime("%Y-%m-%d", time.localtime(now))


def crash_summary(names, day=None):
    """`crashes_today` by process: {class: count} for ONE device-local day.

    day=None means the device's today (device_day()).  Names with no parsable
    date are always counted.  This is a SUMMARY of the store, not the death
    policy: it never ends a hold by itself.
    """
    if day is None:
        day = device_day()
    out = {}
    for nm in names or []:
        d = crash_date(nm)
        if day and d and d != day:
            continue
        c = classify_receipt(nm)
        out[c] = out.get(c, 0) + 1
    return {c: out[c] for c in CRASH_CLASS_ORDER if c in out}



def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _write_json(path, obj):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        pass


class CrashLedger(object):
    """The per-run crash receipt (persisted as crash-receipt.json).

    It is the name baseline plus everything that happened to it: which names
    were pulled into <run>/ips/, which are still pending, and which rolled
    off the 25-cap before a pull could happen (lost, never silent).
    """

    NAME = "crash-receipt.json"

    def __init__(self, run_dir, baseline=None, tag=""):
        self.run_dir = run_dir
        self.tag = tag
        self.path = os.path.join(run_dir, self.NAME)
        self.baseline = list(dict.fromkeys(baseline or []))
        self.seen = list(self.baseline)
        self.new = []          # names that appeared after the baseline
        self.pulled = []       # names archived under <run>/ips/
        self.pending = []      # new, still in the store, pull not yet ok
        self.lost = []         # new, evicted before a pull could happen
        self.samples = 0
        self.pulls = []        # [{"names": [...], "ok": n}]
        self.errors = []
        self.updated = ""

    @classmethod
    def load(cls, run_dir, baseline=None, tag=""):
        obj = _read_json(os.path.join(run_dir, cls.NAME))
        led = cls(run_dir, baseline, tag)
        if isinstance(obj, dict):
            for k in ("baseline", "seen", "new", "pulled", "pending", "lost"):
                v = obj.get(k)
                if isinstance(v, list):
                    setattr(led, k, [str(x) for x in v])
            try:
                led.samples = int(obj.get("samples") or 0)
            except (TypeError, ValueError):
                led.samples = 0
            if isinstance(obj.get("pulls"), list):
                led.pulls = obj["pulls"]
            if isinstance(obj.get("errors"), list):
                led.errors = [str(x) for x in obj["errors"]]
            if not led.baseline and baseline:
                led.baseline = list(dict.fromkeys(baseline))
                led.seen = list(led.baseline)
        return led

    def ingest(self, names):
        """Book one fresh listing; returns the NEW names since the last one."""
        new, gone = crash_name_diff(self.seen, names)
        for nm in gone:
            # only a name that APPEARED after the baseline is this roll's
            # evidence; a baseline entry rolling off is not a loss
            if nm in self.pending and nm not in self.pulled and nm not in self.lost:
                self.lost.append(nm)
        self.pending = [n for n in self.pending if n in names]
        for nm in new:
            if nm not in self.new:
                self.new.append(nm)
            if nm not in self.pending and nm not in self.pulled:
                self.pending.append(nm)
        self.seen = list(names)
        self.samples += 1
        return new

    def mark_pulled(self, names):
        for nm in names:
            if nm not in self.pulled:
                self.pulled.append(nm)
        self.pending = [n for n in self.pending if n not in names]

    def note(self, err):
        self.errors = (self.errors + [str(err)[:200]])[-20:]

    def save(self):
        self.updated = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _write_json(self.path, {
            "tag": self.tag, "updated": self.updated,
            "baseline": self.baseline, "seen": self.seen,
            "new": self.new, "pulled": self.pulled,
            "pending": self.pending, "lost": self.lost,
            "samples": self.samples, "pulls": self.pulls,
            "errors": self.errors})

    def all_names(self):
        out = []
        for group in (self.baseline, self.seen, self.new, self.pulled, self.lost):
            for nm in group:
                if nm not in out:
                    out.append(nm)
        return out


async def pull_crash(bk, cfg, run_dir, tag="", now_path=None, baseline=None):
    """Immediately archive new crash-store entries into <run>/ips/.

    Called on EVERY death path -- hold sample, gate/hold end, row/install
    failure, watchdog cancel, supervisor capture, infra abort -- so an .ips
    is copied before the next receipt can evict it.  Returns
    (ok, pulled_now, ledger); ok is False only while a new name is still
    un-pulled (the supervisor turns that into EVIDENCE-LOST).
    """
    if not run_dir:
        return False, [], None
    try:
        os.makedirs(run_dir, exist_ok=True)
    except OSError:
        pass
    now_path = now_path or os.path.join(run_dir, ".crash-now.txt")
    if baseline is None:
        baseline = crash_names(getattr(cfg, "crash_base", "") or "")
    led = CrashLedger.load(run_dir, baseline, tag)
    last = None
    for t in CRASH_LS_RETRY_S:
        if t:
            await asyncio.sleep(t)
        try:
            await bk.bk_crash_ls(now_path)
            last = None
            break
        except Exception as exc:            # the listing itself is retried
            last = exc
    if last is not None:
        led.note("crash ls: %r" % (last,))
        led.save()
        return False, [], led
    boot_now = ""
    try:
        boot_now = await bk.bk_boot_id()
    except Exception:
        boot_now = ""
    if crash_boot_moved(getattr(cfg, "crash_base", ""), boot_now):
        # a reboot moved the store: keep the post-reboot listing as evidence
        # before it becomes the baseline (nothing in it can be new for this
        # attempt by definition)
        try:
            with open(now_path, "r", encoding="utf-8", errors="replace") as fh:
                kept = fh.read()
            with open(os.path.join(run_dir, "crash-post-rotate.txt"),
                      "w", encoding="utf-8") as fh:
                fh.write(kept)
        except OSError:
            pass
        adopt_crash_baseline(getattr(cfg, "crash_base", ""), now_path, boot_now)
        led = CrashLedger(run_dir, crash_names(getattr(cfg, "crash_base", "")),
                          tag)
        led.save()
        return True, [], led
    names = crash_names(now_path)
    led.ingest(names)
    pulled_now = []
    if led.pending:
        ips_dir = os.path.join(run_dir, "ips")
        try:
            os.makedirs(ips_dir, exist_ok=True)
        except OSError:
            pass
        pull = getattr(bk, "bk_crash_pull", None)
        if pull is None:
            led.note("backend has no bk_crash_pull")
        else:
            for nm in list(led.pending):
                ok = False
                for t in CRASH_PULL_RETRY_S:
                    try:
                        ok = bool(await pull(ips_dir, "^%s$" % re.escape(nm)))
                    except Exception as exc:
                        ok = False
                        led.note("pull %s: %r" % (nm, exc))
                    if ok:
                        break
                    await asyncio.sleep(2 * t)
                if ok:
                    led.mark_pulled([nm])
                    pulled_now.append(nm)
        if pulled_now:
            led.pulls.append({"names": pulled_now, "ok": len(pulled_now),
                              # RESEARCH.md §2.4.3 which PROCESS died, not just
                              # that something did (additive key; load() keeps
                              # old pulls entries untouched)
                              "classes": classify_receipts(pulled_now)})
    # Merge the listing (paths preserved) into crash-post.txt: a union, so a
    # later rollover can never shrink the receipt an earlier sample wrote.
    if led.new or led.pulled or led.lost:
        try:
            merged = {}
            post = os.path.join(run_dir, "crash-post.txt")
            for nm, ln in crash_entries(post):
                merged[nm] = ln
            for nm, ln in crash_entries(now_path):
                merged[nm] = ln
            with open(post, "w", encoding="utf-8") as fh:
                for nm in merged:
                    fh.write(merged[nm] + "\n")
        except OSError:
            pass
    led.save()
    try:
        os.unlink(now_path)
    except OSError:
        pass
    return (not led.pending), pulled_now, led


# ---- hold death policy ----------------------------------------------------
def hold_should_end(alive_false, crash_new, wc_pids, need=2):
    """The HOLD-PROBE is authoritative; a crash/corpse alone never ends a hold.

    That is the nc68.sh corpse-detector patch in one line: an unrelated
    WebContent corpse in syslog (or a stale crash-store entry) must never
    SIGINT a live hold.  Only two consecutive dead hold probes plus either a
    new crash receipt or no WebContent left is the early-death verdict.
    """
    return int(alive_false) >= int(need) and bool(crash_new or wc_pids == 0)


def hold_should_end_no_probe(crash_new, wc_pids, zero_samples, need=2,
                             page_state=None, page_stale_samples=0,
                             page_stale_need=2,
                             crash_classes=(), end_classes=()):
    """The probe-less death policy (W18_AUTOMATION=off; RESEARCH.md).

    There is no JS liveness probe to trust, so the verdict is built from what
    is visible OUTSIDE the renderer:

      * (crash_new and wc_pids == 0)  -- unambiguous death: a new crash
        receipt AND no WebContent process left;
      * wc_pids == 0 for `need` consecutive samples -- the app/renderer is
        gone even if the crash store has not rolled a receipt yet.

    A crash receipt ALONE never ends a hold (the corpse policy: an unrelated
    or stale receipt must not stop a live hold), and a hung renderer is NOT
    detected -- process checks see death, not a wedge.  That blind spot is
    the documented price of dropping the probe.

    Two ADDITIVE opt-ins (the default arguments keep the 2026-12-19 policy
    byte for byte -- pwn_pagestate.py / RESEARCH.md §3.3.4):

      * page_state / page_stale_*: the PageTracker verdict.  When the driver
        passes a page_state (W18_PAGESTATE_END on), `stale` for
        page_stale_need samples ends the hold -- a reloaded page whose
        re-run never reached a terminal beacon, under wc_pids=2.  The
        default page_state=None means the page verdict can never end
        anything (diagnostics only).
      * crash_classes / end_classes: W18_CRASH_END_CLASS.  A new receipt
        whose class is in end_classes ends the hold even with WebContent
        alive -- a WebContent death must not be masked by a second renderer
        keeping the pid count up.  Default end_classes=() => corpse policy
        unchanged.
    """
    if bool(crash_new) and int(wc_pids) == 0:
        return True
    if int(zero_samples) >= int(need):
        return True
    if (page_state == "stale"
            and int(page_stale_samples) >= int(page_stale_need)):
        return True
    if end_classes and crash_classes:
        if set(crash_classes) & set(end_classes):
            return True
    return False



class SupConfig(object):
    """The knobs, read once.  `from_env()` is the only os.environ reader."""

    def __init__(self, enabled=True, max_attempts=30, hold_target=600.0,
                 deadlines=None, attempt_dir=None, state_dir=None,
                 beacons=None, crash_baseline=None):
        self.enabled = enabled
        self.max_attempts = max(1, int(max_attempts))
        self.hold_target = max(0.0, float(hold_target))
        self.deadlines = dict(PHASE_DEADLINES)
        if deadlines:
            self.deadlines.update(deadlines)
        self.attempt_dir = attempt_dir
        self.state_dir = state_dir
        self.beacons = beacons
        self.crash_baseline = crash_baseline

    @classmethod
    def from_env(cls, env, state_dir, runs_dir, beacons, crash_baseline):
        d = {}
        raw = (env.get("W18_SUP_DEADLINES") or "").strip()
        for part in raw.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                try:
                    d[k.strip().upper()] = float(v)
                except ValueError:
                    pass
        try:
            maxa = int(env.get("W18_SUP_MAX_ATTEMPTS") or 30)
        except ValueError:
            maxa = 30
        try:
            ht = float(env.get("W18_SUP_HOLD_TARGET_S") or 600)
        except ValueError:
            ht = 600.0
        return cls(
            enabled=truthy(env.get("W18_SUP", "1")),
            max_attempts=maxa, hold_target=ht, deadlines=d,
            attempt_dir=runs_dir, state_dir=state_dir,
            beacons=beacons, crash_baseline=crash_baseline)


class LaneLease(object):
    """One exclusive lane per device: flock(2) on state/lane-<udid>.lock.

    flock is released by the kernel when the holder exits (even SIGKILL), so
    there is no stale-lock heuristic and no pid guessing.  The file content
    is only a note for the operator.
    """

    def __init__(self, state_dir, udid):
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", udid or "nodevice")
        self.path = os.path.join(state_dir, "lane-%s.lock" % safe)
        self.udid = udid
        self.fh = None
        self.note = ""

    def acquire(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            fh = open(self.path, "a+", encoding="utf-8")
        except OSError as exc:
            self.note = "open failed: %r" % (exc,)
            return False
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.seek(0)
            held = fh.read().strip()
            fh.close()
            self.note = ("busy: %s" % held) if held else (
                "busy (errno %s)" % errno.errorcode.get(exc.errno, exc.errno))
            return False
        fh.seek(0)
        fh.truncate()
        fh.write("pid=%d udid=%s start=%s\n" % (
            os.getpid(), self.udid, time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                 time.gmtime())))
        fh.flush()
        self.fh = fh
        return True

    def release(self):
        if self.fh is not None:
            # Remove the lease note while still holding the lock, but only if
            # the path still names our inode (never unlink a replacement).
            try:
                if os.stat(self.path).st_ino == os.fstat(
                        self.fh.fileno()).st_ino:
                    os.unlink(self.path)
            except OSError:
                pass
            try:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None


class PhaseClock(object):
    """Where one attempt is, from run.log + its own beacons, with deadlines.

    read-only: it only remembers file offsets and timestamps.  `poll()`
    returns (phase, verdict, info) with verdict "ok" or "wedge".
    """

    ORDER = ["NAV", "LANDING", "INSTALL", "ROWS", "RESTORED", "HOLD"]

    def __init__(self, run_dir, beacons, tag, deadlines=None, now=None):
        self.run_log = os.path.join(run_dir, "run.log")
        self.beacons = beacons
        self.tag = tag
        self.deadlines = dict(PHASE_DEADLINES)
        if deadlines:
            self.deadlines.update(deadlines)
        self.t0 = now if now is not None else time.time()
        self.phase = "NAV"
        self.phase_t0 = self.t0
        self.last_progress = self.t0
        self.marks = {}
        self._off_run = 0
        # a unique tag means old beacon lines can never match: start near the
        # end instead of re-reading a possibly huge beacons.log every attempt
        try:
            self._off_bcn = max(0, os.path.getsize(beacons) - 65536)
        except OSError:
            self._off_bcn = 0
        self._tag_re = re.compile(r"/beacon/%s(?:%%2F|/)"
                                  % re.escape(tag))
        self._run_re = re.compile(r"/beacon/%s(?:%%2F|/)" % re.escape(tag))

    # -- one incremental read of a growing file ---------------------------
    def _tail(self, path, off, tag_re, own_prefix):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(off)
                data = fh.read()
                new_off = fh.tell()
        except OSError:
            return off, []
        out = []
        for line in data.splitlines():
            if tag_re and not tag_re.search(line):
                continue
            if own_prefix:
                out.append(line)
            else:
                out.append(line)
        return new_off, out

    def _bcn_names(self, line):
        """['pl/install']-style names carried by one beacon line for our tag."""
        i = line.find("/beacon/")
        if i < 0:
            return []
        body = urllib.parse.unquote(line[i + 8:]).strip()
        if not body.startswith(self.tag):
            return []
        rest = body[len(self.tag):].lstrip("/")
        rest = rest.split("?")[0].split(" ")[0]
        return [rest] if rest else []

    def poll(self):
        self._off_run, run_lines = self._tail(
            self.run_log, self._off_run, None, True)
        self._off_bcn, bcn_lines = self._tail(
            self.beacons, self._off_bcn, self._tag_re, False)
        progressed = False
        info = {}
        for ln in run_lines:
            if "nav ok" in ln and "nav" not in self.marks:
                self.marks["nav"] = True
                progressed = True
            if "GATES -> HOLDING" in ln:
                self.marks["hold"] = True
                progressed = True
            if "HOLD-END" in ln:
                self.marks["holdend"] = True
        for ln in bcn_lines:
            for nm in self._bcn_names(ln):
                info[nm] = info.get(nm, 0) + 1
                progressed = True
                if nm == "D":
                    self.marks["D"] = True
                elif nm.startswith("pl/install"):
                    self.marks["install"] = True
                elif nm.startswith("pl/arr"):
                    self.marks["arr"] = True
                elif nm.startswith("nc/done"):
                    self.marks["rows"] = True
                elif nm.startswith("pl/restored") or nm == "budget":
                    self.marks["restored"] = True
                elif nm == "hold":
                    self.marks["hold"] = True
                elif nm == "holdend":
                    self.marks["holdend"] = True
                elif nm == "nofake":
                    self.marks["nofake"] = True
                elif nm == "done":
                    self.marks["done"] = True
        m = self.marks
        idx = 0
        if m.get("hold"):
            idx = 5
        elif m.get("restored"):
            idx = 4
        elif m.get("rows"):
            idx = 4          # waiting for /pl/restored
        elif m.get("arr") or m.get("install"):
            idx = 3
        elif m.get("D"):
            idx = 2
        elif m.get("nav"):
            idx = 1
        new_phase = self.ORDER[idx]
        if new_phase != self.phase:
            self.phase = new_phase
            self.phase_t0 = time.time()
            self.last_progress = self.phase_t0
        elif progressed:
            self.last_progress = time.time()
        dl = self.deadlines.get(self.phase)
        info["phase"] = self.phase
        info["elapsed"] = round(time.time() - self.phase_t0, 1)
        if m.get("nofake") or m.get("done"):
            info["fail_fast"] = "nofake" if m.get("nofake") else "done"
            return self.phase, "failed", info
        if dl is not None and (time.time() - self.phase_t0) > dl:
            return self.phase, "wedge", info
        return self.phase, "ok", info


class Supervisor(object):
    """Attempt policy + evidence for one sweep.

    The driver keeps the mechanics (`run_one`); this class decides whether a
    finished attempt is retried, bounded, and what evidence is kept.
    """

    def __init__(self, cfg, driver, supcfg=None, env=None):
        self.cfg = cfg
        self.drv = driver
        self.env = env if env is not None else os.environ
        self.sc = supcfg or SupConfig.from_env(
            self.env, cfg.state, cfg.runs, os.path.join(cfg.data, "beacons.log"),
            cfg.crash_base)
        self.n_attempts = 0
        self.retry_index = 0
        self.counts = {}
        self.consec_infra = 0
        self.terminal_state = None
        self.terminal_tag = None
        self.hold_target = self.sc.hold_target
        self.attempts_path = os.path.join(cfg.state, "attempts.jsonl")
        self.state_path = os.path.join(cfg.state, "supervisor.json")

    # ------------------------------------------------------------- policy
    def policy(self, outcome):
        retry, backoff, cap = OUTCOMES.get(outcome, (False, 0.0, None))
        n = self.counts.get(outcome, 0)
        if retry and cap is not None and n >= cap:
            return {"retry": False, "backoff": 0.0, "capped": True,
                    "terminal": T_STOP}
        return {"retry": retry, "backoff": backoff, "capped": False,
                "terminal": (T_HOLD_SUSTAINED if outcome == HOLD_SUSTAINED
                             else T_STOP)}

    def classify(self, info):
        """One attempt -> one outcome (plan 1.1 / 2.4)."""
        hold_s = info.get("hold_s")
        cls = (info.get("cls") or "").lower()
        if cls in ("errfonts", "nofake", "done") or info.get("no_fake") \
                or info.get("done_err") == "no-fake":
            return PRE_INSTALL
        if info.get("wedge"):
            wp = (info.get("wedge_phase") or "").upper()
            marks = info.get("marks") or {}
            if "nav" in cls or wp == "NAV":
                return INFRA
            if cls.startswith("wedge:"):
                if "pool" in cls or not marks.get("D"):
                    return PRE_INSTALL
                return ROW_WEDGE
            if wp in ("LANDING",):
                return PRE_INSTALL
            return ROW_WEDGE
        if info.get("gated"):
            if hold_s is not None and hold_s >= self.hold_target:
                return HOLD_SUSTAINED
            return TAIL_DEATH
        marks = info.get("marks") or {}
        if marks.get("arr") and not marks.get("rows"):
            return IN_ROW
        if marks.get("install") and not marks.get("restored"):
            return GATE_FAIL
        cls = (info.get("cls") or "").lower()
        rc = info.get("rc")
        if cls.startswith("wedge"):
            # wedge:nav is the network; a wedge that never reached /D is the
            # landing lottery (pool/spawn/warm) = pre-install; only a wedge
            # after D can be a row wedge
            if "nav" in cls:
                return INFRA
            if not marks.get("D"):
                return PRE_INSTALL
            if "pool" in cls:
                return PRE_INSTALL
            return ROW_WEDGE
        if cls == "noland" or (info.get("d") in (None, "", "none", "0x0")
                               and cls not in ("wedge", "gated")):
            return PRE_INSTALL
        if cls in ("errfonts", "nofake"):
            return PRE_INSTALL
        if info.get("gate_fail"):
            return GATE_FAIL
        if rc in (4,):
            return INFRA
        if info.get("in_row"):
            return IN_ROW
        if cls == "landed":
            return PRE_INSTALL
        return PRE_INSTALL

    # ------------------------------------------------------------ evidence
    def _beacon_slice(self, tag):
        """Every beacon row for this tag seen since the last slice.

        Tags are unique, so an offset that only moves forward loses nothing;
        the first call starts 4 MiB before EOF to bound the scan on a
        months-old beacons.log.
        """
        path = os.path.join(self.cfg.data, "beacons.log")
        if not hasattr(self, "_slice_off"):
            try:
                self._slice_off = max(0, os.path.getsize(path) - 4 * 1024 * 1024)
            except OSError:
                self._slice_off = 0
        out = []
        pat = re.compile(r"/beacon/%s(?:%%2F|/)" % re.escape(tag))
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._slice_off)
                for line in fh:
                    if pat.search(line):
                        out.append(line.rstrip("\n"))
                self._slice_off = fh.tell()
        except OSError:
            pass
        return out

    def _served(self):
        out = {}
        for name in ("w18-gcquiet4-gck-quiet2-pq.html", "chainframe.html",
                     "prims-portable-15.js", "nc-native.js"):
            p = os.path.join(self.cfg.root, name)
            if os.path.exists(p):
                out[name] = _md5(p)
        return out

    async def _pull_crash(self, tag, run_dir, pre_md5=None):
        """New crash-store entries -> run_dir/ips/.  Returns (ok, names).

        Name-based through pull_crash(): a 25-cap rollover (one new receipt,
        one evicted) can leave a count/md5 unchanged, but never the NAME set.
        """
        ok, pulled, led = await pull_crash(
            self.drv.bk, self.cfg, run_dir, tag=tag,
            baseline=crash_names(getattr(self.cfg, "crash_base", "") or ""))
        if led is not None and led.lost:
            self.drv.logline("CRASH-LOST tag=%s names=%s (rolled off the "
                             "25-cap before the pull) %s"
                             % (tag, ",".join(led.lost),
                                time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                              time.gmtime())),
                             "SUPERVISOR", 0)
        self._last_crash_ledger = led
        return ok, pulled

    async def capture(self, tag, outcome, info):
        """Write attempt.json + the evidence the next rotation would erase."""
        run_dir = info.get("dir") or self.drv.run_dir
        rec = {
            "attempt": self.n_attempts,
            "retry_index": self.retry_index,
            "tag": tag,
            "outcome": outcome,
            "rc": info.get("rc"),
            "cls": info.get("cls"),
            "D": info.get("d"),
            "death": info.get("death"),
            "wedge": bool(info.get("wedge")),
            "wedge_phase": info.get("wedge_phase"),
            "gated": bool(info.get("gated")),
            "hold_s": info.get("hold_s"),
            "hold_alive_end": info.get("hold_alive"),
            "phase": info.get("phase"),
            "device": self.cfg.target,
            "udid": self.cfg.udid,
            "boot_expect": self.cfg.boot_expect,
            "boot_after": info.get("boot_after"),
            "start": info.get("start"),
            "end": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_dir": run_dir,
            "served": self._served(),
            # RESEARCH.md §3.3.4: page liveness + crash-by-process summary the
            # attempt ended with (None when the attempt never held)
            "page_state": info.get("page_state"),
            "page_reloads": info.get("page_reloads"),
            "crashes_today": info.get("crashes_today"),
        }
        ev_ok = True
        notes = []
        try:
            slice_lines = self._beacon_slice(tag)
            p = os.path.join(run_dir, "beacons-slice.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(slice_lines) + ("\n" if slice_lines else ""))
            rec["beacons"] = len(slice_lines)
            # the phase/gate facts the slice already carries (decoded: the
            # beacon path and payload are percent-encoded on the wire)
            joined = urllib.parse.unquote("\n".join(slice_lines))
            gates = gate_evidence(slice_lines)
            gates.update({
                "arr": "pl/arr" in joined,
                "nc_done": "nc/done" in joined,
                "restored": "pl/restored" in joined,
            })
            rec["gates"] = gates
            rec["gates_ok"] = bool(gates.get("all_ok"))
            m = re.search(r'"ret32"\s*:\s*"?(\d+)', joined)
            rec["euid_ret32"] = m.group(1) if m else None
        except Exception as exc:
            notes.append("slice:%r" % (exc,))
        try:
            pre = info.get("crash_pre_md5")
            ok, names = await self._pull_crash(tag, run_dir, pre)
            rec["ips"] = names
            led = getattr(self, "_last_crash_ledger", None)
            if led is not None:
                rec["ips_lost"] = led.lost
                rec["ips_pending"] = led.pending
                rec["ips_baseline_n"] = len(led.baseline)
                rec["ips_samples"] = led.samples
            ev_ok = ev_ok and ok
        except Exception as exc:
            notes.append("crash:%r" % (exc,))
            ev_ok = False
        rec["evidence_ok"] = bool(ev_ok)
        if notes:
            rec["evidence_notes"] = notes
        try:
            with open(self.attempts_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass
        try:
            with open(os.path.join(run_dir, "attempt.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(rec, fh, sort_keys=True)
        except OSError:
            pass
        self._save_state()
        return rec

    def _save_state(self):
        st = {"attempts": self.n_attempts, "counts": self.counts,
              "retry_index": self.retry_index,
              "terminal": self.terminal_state, "terminal_tag": self.terminal_tag,
              "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(st, fh, sort_keys=True)
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    # ------------------------------------------------------------ terminal
    def terminal(self, state, tag, note=""):
        self.terminal_state = state
        self.terminal_tag = tag
        self.drv.logline("SUP TERMINAL %s tag=%s %s" % (state, tag, note),
                         "SUPERVISOR", 0)
        self.drv.mile("SUP-TERMINAL %s %s" % (state, tag))
        self._save_state()

    # ------------------------------------------------------------- the loop
    async def attempts(self, planned_tag, url_for, alloc):
        """Yield (tag_used, rc, outcome) per attempt until a terminal state.

        Never returns on a live HOLD: the hold is inside run_one and by
        policy runs until the renderer dies or the operator stops the pwn.
        """
        tag = planned_tag
        self.retry_index = 0
        while True:
            self.n_attempts += 1
            tag_used, rc = await self.drv.run_one(tag, url_for, alloc)
            if self.terminal_state == T_HOLDING:
                self.terminal_state = None       # the hold is over
            info = dict(self.drv.last_info)
            info["rc"] = rc
            outcome = self.classify(info)
            self.counts[outcome] = self.counts.get(outcome, 0) + 1
            if outcome == INFRA:
                self.consec_infra += 1
            else:
                self.consec_infra = 0
            rec = await self.capture(tag_used, outcome, info)
            if not rec.get("evidence_ok", True):
                self.terminal(T_EVIDENCE, tag_used,
                              "crash/beacon evidence could not be captured")
                yield tag_used, rc, outcome
                return
            dec = self.policy(outcome)
            yield tag_used, rc, outcome
            if outcome == HOLD_SUSTAINED and not self.cfg.keep_rolling:
                self.terminal(T_HOLD_SUSTAINED, tag_used,
                              "hold_s=%s target=%s" % (info.get("hold_s"),
                                                       self.hold_target))
                return
            if not dec["retry"]:
                self.terminal(dec["terminal"], tag_used,
                              "outcome=%s capped=%s" % (outcome, dec["capped"]))
                return
            if self.n_attempts >= self.sc.max_attempts:
                self.terminal(T_BUDGET, tag_used,
                              "attempts=%d max=%d" % (self.n_attempts,
                                                      self.sc.max_attempts))
                return
            backoff = dec["backoff"]
            if self.consec_infra >= 10:
                self.drv.logline("SUP CIRCUIT-BREAK 10 consecutive %s -- "
                                 "10 min pause" % INFRA, "SUPERVISOR", 0)
                backoff = max(backoff, 600.0)
                self.consec_infra = 0
            self.drv.logline("SUP RETRY after %s tag=%s backoff=%.0fs "
                             "attempt=%d" % (outcome, tag_used, backoff,
                                             self.n_attempts),
                             "SUPERVISOR", 0)
            self.drv.mile("SUP-RETRY %s after %s" % (tag_used, outcome))
            await asyncio.sleep(backoff)
            tag = alloc.fresh_retry(tag_used)
            self.retry_index += 1
