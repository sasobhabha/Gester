# New boot, same phone; the Mac keeps its clock.
"""pwn_reroll.py -- reboot the iPhone (never the host), wait, lock the good boot.

The draw that decides whether the chain can reclaim is a pure function of
`kern.boottime` + process name (RESEARCH.md §1.1.1), so a bad draw is
fixed by a reboot -- of the PHONE.  This module is the device half of the
preflight gate:

  * `reboot_iphone` runs `pymobiledevice3 diagnostics restart --udid <iphone>`.
    There is deliberately no host command anywhere in this file: the Mac is
    never addressed, so it can never be rebooted by this path.
  * `wait_new_boot` waits for the BootSessionID to disappear and come back
    DIFFERENT, then for it to settle (three reads, 10 s apart), like
    reboot-device.sh did.
  * `backup_crash` pulls the whole crash store to
    data/state/bootgate/crash-before-<old-boot>/ BEFORE the reboot: the
    store survives a reboot but not a later clear, and the record is keyed
    by the boot it came from.
  * `BootLock` records a GOOD draw (session + D + evidence tags).  While the
    lock matches the current boot, nothing may reboot it: the good draw is
    the asset, and a reboot is the one way to lose it.
  * `BootLedger` appends the probe/reboot tally (data/state/bootgate/*.tsv)
    and renders the RESEARCH.md §3.3.1-style markdown table.

Nothing here decides GOOD/BAD -- that is pwn_preflight.py's probe.  This
module only moves the boot and guards it.
"""
import asyncio
import json
import os
import time

import pwn_stream as _stream

BOOTGATE = "bootgate"
LOCK_NAME = "boot-lock.json"
BOOT_TIMEOUT_S = 300.0          # reboot-device.sh: 60 x 5 s
BOOT_SETTLE_READS = 3           # ... then the same id across reads 10 s apart
BOOT_POLL_S = 5.0


def stamp():
    return _stream.stamp()


def bootgate_dir(cfg):
    return os.path.join(cfg.state, BOOTGATE)


def lock_path(cfg):
    return os.path.join(cfg.state, LOCK_NAME)


def _safe(name):
    out = "".join(c if (c.isalnum() or c in "._-") else "_"
                 for c in (name or "unknown"))
    return out.strip("_") or "unknown"


class BootLock(object):
    """The GOOD-draw lock: one JSON file, scoped to one BootSessionID."""

    def __init__(self, path):
        self.path = path

    def read(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                j = json.load(fh)
            return j if isinstance(j, dict) else {}
        except (OSError, ValueError):
            return {}

    def write(self, session, draw="", evidence=None, mode="good",
              reason=""):
        j = {"udid": "", "session": session or "", "mode": mode,
             "draw": draw or "", "evidence": list(evidence or []),
             "locked_at": stamp()}
        if reason:
            j["reason"] = str(reason)
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(j, fh, sort_keys=True)
            os.replace(tmp, self.path)
        except OSError:
            return False
        return True

    def invalidate(self, session, draw="", evidence=None, reason=""):
        """Mark a previously-GOOD boot degraded after fresh BAD-DRAW evidence."""
        return self.write(session=session, draw=draw, evidence=evidence,
                          mode="degraded", reason=reason)

    def forget(self):
        try:
            os.unlink(self.path)
            return True
        except OSError:
            return False

    def blocks(self, session):
        """(blocked, reason).  A lock for another boot is stale, not invalid."""
        j = self.read()
        if not j or j.get("mode") != "good" or not j.get("session"):
            return False, ""
        locked = j["session"]
        if not session:
            return True, ("a GOOD boot is locked (%s) and the current boot is "
                          "unreadable -- refusing to reboot blind" % locked)
        if session == locked:
            return True, ("boot %s is locked GOOD (draw=%s at %s) -- no reboot"
                          % (locked, j.get("draw") or "?", j.get("locked_at")))
        return False, ("BOOT-UNLOCKED stale: lock %s != current %s"
                       % (locked, session))


def boot_lock_state(cfg, boot):
    """Describe the boot lock; it never replaces empirical probeD evidence.

    Recovery always probes the current boot empirically even when the lock
    matches GOOD.  The lock is still the reboot guard (a matching GOOD boot
    must never be rebooted) and records the last confirmed draw.

    Returns {state, matched, blocked, session, lock, reason}.  A matching
    GOOD lock is the asset: never reboot it (recovery still probes).  A lock
    for another boot
    is stale (not invalid); an unreadable boot under a GOOD lock blocks any
    reboot blind.  A lock invalidated by fresh BAD-DRAW evidence has
    mode="degraded" and never blocks a reboot nor claims a good draw.
    """
    lock = BootLock(lock_path(cfg))
    j = lock.read()
    session = str(j.get("session") or "") if isinstance(j, dict) else ""
    mode = str(j.get("mode") or "") if isinstance(j, dict) else ""
    boot = str(boot or "")
    if not j or not mode:
        return {"state": "none", "matched": False, "blocked": False,
                "session": session, "boot": boot, "lock": j or {},
                "reason": ""}
    if mode == "degraded":
        matched = bool(boot and session and boot == session)
        return {"state": "degraded" if matched else "stale", "matched": matched,
                "blocked": False, "session": session, "boot": boot,
                "lock": j, "reason": ("boot %s empirically degraded: %s"
                                      % (session, j.get("reason") or
                                         "probeD BAD-DRAW"))}
    if mode != "good" or not session:
        return {"state": "none", "matched": False, "blocked": False,
                "session": session, "boot": boot, "lock": j or {},
                "reason": ""}
    if not boot:
        blocked, why = lock.blocks("")
        return {"state": "locked-unreadable", "matched": False,
                "blocked": True, "session": session, "boot": "",
                "lock": j, "reason": why}
    if boot == session:
        blocked, why = lock.blocks(boot)
        return {"state": "locked-good", "matched": True, "blocked": True,
                "session": session, "boot": boot, "lock": j, "reason": why}
    blocked, why = lock.blocks(boot)
    return {"state": "stale", "matched": False, "blocked": False,
            "session": session, "boot": boot, "lock": j, "reason": why}


class BootLedger(object):
    """Append-only tally: one row per probe and per reboot, RESEARCH.md §3.3.1 shape."""

    def __init__(self, state_dir):
        self.dir = os.path.join(state_dir, BOOTGATE)
        self.probes_path = os.path.join(self.dir, "probes.tsv")
        self.boots_path = os.path.join(self.dir, "boots.tsv")

    def _append(self, path, fields):
        try:
            os.makedirs(self.dir, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write("\t".join(str(f).replace("\t", " ")
                                  for f in fields) + "\n")
            return True
        except OSError:
            return False

    def append_probe(self, tag, boot, draw, verdict):
        return self._append(self.probes_path,
                            (stamp(), tag, boot or "?", draw or "none",
                             verdict))

    def append_boot(self, old, new):
        return self._append(self.boots_path, (stamp(), old or "?", new or "?"))

    @staticmethod
    def _rows(path):
        rows = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    f = ln.rstrip("\n").split("\t")
                    if len(f) >= 2:
                        rows.append(f)
        except OSError:
            pass
        return rows

    def probes(self):
        return self._rows(self.probes_path)

    def boots(self):
        return self._rows(self.boots_path)

    def render(self):
        """The RESEARCH.md §3.3.1 tally tables, as markdown (empty tables included)."""
        out = ["| at (Z) | tag | boot | probeD | verdict |",
               "|---|---|---|---|---|"]
        for r in self.probes():
            r = (r + ["?"] * 5)[:5]
            out.append("| %s | %s | %s | %s | %s |" % tuple(r))
        out += ["", "| at (Z) | old boot | new boot |", "|---|---|---|"]
        for r in self.boots():
            r = (r + ["?"] * 3)[:3]
            out.append("| %s | %s | %s |" % tuple(r))
        return "\n".join(out)


def reboot_plan(cfg):
    """The exact argv of the reboot: one device, named, no host command."""
    argv = getattr(cfg, "pmd_argv", None)
    base = list(argv) if argv else [cfg.pmd]
    return base + ["diagnostics", "restart", "--udid", cfg.udid]


async def _boot_id(bk):
    try:
        return await bk.bk_boot_id()
    except Exception:
        return ""


async def wait_new_boot(bk, old, timeout=BOOT_TIMEOUT_S, poll=BOOT_POLL_S,
                        settle_reads=BOOT_SETTLE_READS, sleep=asyncio.sleep,
                        log=None):
    """Wait for a DIFFERENT, settled BootSessionID.  Returns (boot, note)."""
    t0 = time.time()
    new = ""
    last = ""
    while time.time() - t0 < timeout:
        await sleep(poll)
        cur = await _boot_id(bk)
        if cur:
            last = cur
        if cur and cur != old:
            new = cur
            break
    if not new:
        return "", ("BOOT-WAIT timeout after %ss (old=%s last=%s)"
                    % (int(timeout), old or "?", last or "none"))
    for _i in range(max(0, settle_reads - 1)):
        await sleep(10)
        cur = await _boot_id(bk)
        if not cur or cur == new:
            break
        new = cur
    if log:
        log("BOOT new=[%s] old=[%s] settled" % (new, old or "?"))
    return new, ""


async def backup_crash(cfg, sink, bk, old_boot):
    """Pull the whole crash store, keyed by the boot it belongs to."""
    d = bootgate_dir(cfg)
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return False
    out_dir = os.path.join(d, "crash-before-%s" % _safe(old_boot))
    ls_path = os.path.join(d, "crash-ls-%s.txt" % _safe(old_boot))
    try:
        await bk.bk_crash_ls(ls_path)
    except Exception as exc:
        sink.emit("WARN", "crash ls failed before reboot: %r" % (exc,), 0)
    try:
        ok = await bk.bk_crash_pull_all(out_dir)
    except Exception as exc:
        sink.emit("WARN", "crash pull failed before reboot: %r" % (exc,), 0)
        ok = False
    sink.emit("BOOT", "CRASH-BACKUP boot=%s dir=%s ok=%s"
              % (old_boot or "?", out_dir, ok), 0)
    return ok


async def _exec(argv, timeout=60):
    try:
        p = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
    except OSError as exc:
        return 127, "", repr(exc)
    try:
        out, err = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        try:
            p.kill()
        except ProcessLookupError:
            pass
        try:
            await p.wait()
        except Exception:
            pass
        return 124, "", "timeout"
    return (p.returncode, out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"))


async def unlock_best_effort(cfg, sink, want=False):
    """HID swipe on the lock screen, only when asked and only on the phone.

    The shell harness OCR'd a screenshot to decide swipe-up vs passcode.
    No OCR ships in this repo, so: with --unlock we always try one swipe-up
    (the common lock screen), and a passcode screen is reported by the next
    probe failing -- never by guessing at the code.  Without --unlock we
    only say what to do by hand.
    """
    if not want:
        sink.emit("BOOT", "unlock: skipped (pass --unlock to HID swipe-up; "
                  "a passcode still has to be typed by hand)", 0)
        return "skipped"
    pmd_base = (list(getattr(cfg, "pmd_argv", None) or [])
                or [getattr(cfg, "pmd", "pymobiledevice3")])
    argv = (pmd_base + ["developer", "core-device", "hid", "drag",
                        "0.5", "0.92", "0.5", "0.35",
                        "--steps", "10", "--duration", "0.3",
                        "--udid", str(cfg.udid)])
    rc, _out, err = await _exec(argv, 60)
    sink.emit("BOOT" if rc == 0 else "WARN",
              "unlock: hid swipe-up rc=%s%s"
              % (rc, (" " + (err or "").strip()[:120]) if err else ""), 0)
    return "swiped" if rc == 0 else "failed"


def wifi_hint(sink):
    sink.emit("BOOT", "wifi: if the probe cannot navigate, rejoin the Mac's "
              "hotspot on the phone (Settings > Wi-Fi) -- the reboot may "
              "have dropped it", 0)


async def reroll_once(cfg, sink, bk=None, unlock=False, boot_timeout=BOOT_TIMEOUT_S,
                      dry_run=False):
    """Reboot the iPhone once, wait for the new boot, back up, report.

    Returns a dict: {ok, old, new, reason}.  Never touches the host.
    """
    if bk is None:
        import pwn_backend_air
        bk = pwn_backend_air.AirBackend(cfg, sink)
    lock = BootLock(lock_path(cfg))
    plan = reboot_plan(cfg)
    if dry_run:
        j = lock.read()
        return {"ok": True, "dry_run": True, "cmd": plan,
                "lock": j, "reason": ""}
    old = await _boot_id(bk)
    blocked, why = lock.blocks(old)
    if blocked:
        sink.emit("WARN", "REROLL REFUSED %s" % why, 0)
        return {"ok": False, "old": old, "new": "", "reason": why}
    if why:
        sink.emit("BOOT", why, 0)
    sink.emit("BOOT", "REROLL iPhone only udid=%s old-boot=%s cmd=%s"
              % (cfg.udid, old or "?", " ".join(plan)), 0)
    await backup_crash(cfg, sink, bk, old)
    rc, _out, err = await bk.bk_reboot()
    if rc != 0:
        reason = "reboot rc=%s %s" % (rc, (err or "").strip()[:160])
        sink.emit("ERR", "REROLL failed: %s" % reason, 0)
        return {"ok": False, "old": old, "new": "", "reason": reason}
    new, note = await wait_new_boot(bk, old, timeout=boot_timeout,
                                    log=lambda t: sink.emit("BOOT", t, 0))
    if not new:
        sink.emit("ERR", "REROLL %s" % note, 0)
        return {"ok": False, "old": old, "new": "", "reason": note}
    BootLedger(cfg.state).append_boot(old, new)
    await unlock_best_effort(cfg, sink, want=unlock)
    wifi_hint(sink)
    return {"ok": True, "old": old, "new": new, "reason": ""}
