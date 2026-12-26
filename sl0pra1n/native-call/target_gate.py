#!/usr/bin/env python3
"""target_gate.py -- the device inventory + support pre-flight the sweep lacked.

Why this exists (2026-12-14).  The legacy shell sweep pinned the Air's UDID in two
literals and *nothing* in the roll path ever asked what the target device was:

  * `native-call/offsets.py` can judge support (`require_supported=True`), but
    only `native-call/pwn.py` (the Lemon transport) imports it; the Air path
    (the legacy shell sweep -> backend -> arroll.py) never resolves anything,
  * the page's `os=` key is a literal `27.0` handed to whichever device answers
    the launch, so a 26.6.1 device would be served 27.0 primitives *silently*,
  * `iPhone18,5` on 26.6.1/23G83 does have a measured table (A19|23G83), so
    there is no missing-row crash to trip over either -- `resolve()` returns it
    happily with `support == "reference-unreachable"`,
  * the first thing that actually stops such a sweep is the BOOT-MISMATCH gate
    (the Air's BootSessionID constant), i.e. a device-*identity* check whose
    message blames a reboot.

So the real reason was never surfaced.  `check` surfaces it, before anything
loads a page: it reads (UDID -> ProductType / ProductVersion / BuildVersion)
from the usbmux inventory, resolves that pair through offsets.py with
`require_supported=True`, and refuses a build outside the support surface with
exit 3.  It is allocation-free with respect to the device: no WebInspector, no
Safari launch/kill, no beacon POST, no log write -- one `usbmux list`.

`devices` is the inventory the pwn never had: every connected device with
model / OS / build, its support verdict, and which one is the default (the Air,
the device every sweep so far targeted) and which one is selected
(`W18_UDID`).

  target_gate.py devices [--udid UDID] [--default-udid UDID] [--json FILE]
  target_gate.py check   --udid UDID | --model M --version V --build B [--name N]
                         [--force]
  target_gate.py automation --udid UDID [--timeout S]
  target_gate.py inspector  --udid UDID [--timeout S]

Exit codes: 0 = supported (usable as a roll target), 2 = device/inventory
error, 3 = refused (not on the support surface).  `--json FILE` reads a saved
`pymobiledevice3 usbmux list` document so the formatter and the gate can be
tested offline.

`automation` is the OTHER thing that stops a roll before the page exists.  A
device with Safari's Remote Automation switched off accepts WebInspector but
never opens a WebDriver session, so every roll burns a force-quit, a relaunch
and 40 s of `session wait N: RemoteAutomationNotEnabledError` and reports
`cls=other:no-beacon` -- indistinguishable from a network fault, and the first
17e run (26.6.1) died exactly that way.  The switch itself is reported by
webinspectord on connect (`WIRAutomationAvailabilityKey`, the same field
pymobiledevice3 checks before it tries a session), so ONE connect answers it:
no app launch, no Safari, no session, no page.  Exit 0 available, 3 off, 2
cannot tell (and 2 must never block a roll).

`inspector` is the second setup switch, and it is the one with NO flag to read.
Measured on 2026-12-15 with every XPC message on the connect logged, on BOTH
attached devices (17e 26.6.1/23G83 and Air 27.0/24A437): `_rpc_reportCurrentState:`
carries exactly one key, `WIRAutomationAvailabilityKey`.  WebKit does not report
Safari's Web Inspector toggle over webinspectord at all, and the toggle lives in
`com.apple.mobilesafari` preferences, which has no unprivileged reader (AFC is
media-only, the DDI is not mounted on the 17e, and no lockdown domain exposes
it).  So this check is EFFECT-based, not flag-based, and it says so out loud:

  * Safari reported a `WIRTypeWeb`/`WIRTypeWebPage` page -> Web Inspector is ON
    (a page can only be listed through an enabled inspector).  Exit 0.
  * Safari is listed and FOREGROUND with zero pages -> it has no inspectable
    page, which is what the toggle OFF looks like.  Exit 3, with the tap path.
  * anything else (Safari not running, Safari backgrounded with no tabs) ->
    cannot tell.  Exit 2, and the tap path is printed anyway, because a
    `cls=other:no-beacon` roll with `D=none` and no interstitial is exactly
    what a missing Web Inspector looks like.  Exit 2 never blocks a roll.

`--force` (or W18_FORCE=1 in the environment) turns the support verdict from a
refusal into an ANNOTATION: the same pair is resolved again with
`require_supported=False` and the roll proceeds on a table whose `supported` is
False.  It exists to go and LOOK at how an unsupported build actually fails --
never to make one a target.  It cannot invent a table: a build with no measured
row at all is still refused (rc 3), because there is nothing to run with.
"""

FORCE_ENV = ("1", "yes", "true")
import argparse
import json
import os
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import offsets  # noqa: E402  (same directory; no package here)
import pwn_pmd  # noqa: E402  (shared resolver in the repo root)

# The Air: iOS 27.0 / 24A437, the device every sweep to date targeted, and the
# default the pwn must keep when nothing overrides it.
DEFAULT_UDID = "00008150-001C64E234D2401C"

SUPPORTED_TXT = "/".join(offsets.SUPPORTED) if offsets.SUPPORTED else "27.0/27.0.1"

OK, E_DEVICE, E_REFUSED = 0, 2, 3


# ------------------------------------------------------------------ colour
def _tty():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def dim(s):
    return f"\033[2m{s}\033[0m" if _tty() else s


def bold(s):
    return f"\033[1m{s}\033[0m" if _tty() else s


# --------------------------------------------------------------- inventory
def _pmd_argv(pmd=None):
    """The pymobiledevice3 invocation to use for `usbmux list`.

    Shared precedence: explicit --pmd/W18_PMD (must be executable), then
    pymobiledevice3 on PATH, then this Python as `-m pymobiledevice3`.
    """
    if isinstance(pmd, (list, tuple)):
        return list(pmd)
    try:
        return pwn_pmd.resolve(explicit=pmd, env=os.environ,
                               python=sys.executable)[0]
    except pwn_pmd.PmdError as exc:
        raise SystemExit("target-gate: %s" % (exc,))


def inventory(pmd=None, json_file=None, timeout=20):
    """[(udid, name, model, version, build)] from usbmux (or a saved dump).

    Read-only by construction: `usbmux list` asks the usbmuxd daemon for its
    attached-device table.  It opens no lockdown session and touches no app.
    """
    if json_file:
        with open(json_file) as f:
            doc = json.load(f)
    else:
        argv = _pmd_argv(pmd) + ["usbmux", "list"]
        try:
            out = subprocess.run(argv, capture_output=True, text=True,
                                 timeout=timeout, stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            raise SystemExit(
                f"target-gate: cannot run {argv[0]!r} "
                f"(pymobiledevice3 not found; {pwn_pmd.INSTALL_HINT})")
        except subprocess.TimeoutExpired:
            raise SystemExit(f"target-gate: `usbmux list` timed out after {timeout}s")
        if out.returncode != 0:
            raise SystemExit("target-gate: `usbmux list` failed "
                             f"(rc={out.returncode}): {out.stderr.strip()[:300]}")
        try:
            doc = json.loads(out.stdout or "[]")
        except json.JSONDecodeError:
            raise SystemExit("target-gate: `usbmux list` did not return JSON: "
                             f"{out.stdout.strip()[:200]}")
    devs = []
    for d in doc if isinstance(doc, list) else []:
        udid = d.get("UniqueDeviceID") or d.get("Identifier") or ""
        devs.append((udid,
                     d.get("DeviceName") or "?",
                     d.get("ProductType") or "?",
                     d.get("ProductVersion") or "?",
                     d.get("BuildVersion") or "?"))
    return devs


def find(devs, udid):
    for d in devs:
        if d[0] == udid:
            return d
    return None


# ------------------------------------------------------------------- judge
def judge(model, version, build, require_supported=True):
    """(support, detail) for one device, without ever raising.

    `support` is offsets.py's flag when the build is in its map, else one of
    "no-measured-table" (supported series, no row for this body+build) or
    "unmapped-build" / "unmapped-model" (offsets.py cannot even judge it).
    `detail` is offsets.py's own refusal text when we have one.  With
    `require_supported=False` a table outside the support surface comes back
    with its real flag (`reference-unreachable`/`candidate`) instead of being
    refused -- that is the `--force` path, and `table.supported` is False.
    """
    detail = ""
    try:
        table = offsets.resolve(model, build or version,
                                require_supported=require_supported)
        return table.support, f"table {table.key} ({len(table)} slots)"
    except offsets.OffsetError as exc:
        detail = str(exc)
    if not require_supported:
        # The forced resolve failed too, so this is not a policy question: there
        # is no measured row for this body+build at all.
        if "unknown model" in detail:
            return "unmapped-model", detail
        return "unmapped-build", detail
    try:
        support = offsets.support_of(model, build or version)
    except offsets.OffsetError as exc:
        detail = str(exc)
        if "unknown model" in detail:
            return "unmapped-model", detail
        return "unmapped-build", detail
    # The version is supported but resolve() still refused: there is no row
    # measured for THIS body+build (e.g. iPhone18,5 on 24A437 reuses the A19 Pro
    # chip but was measured on another body).  Not a target either way.
    # RESEARCH.md: support_of now answers "candidate" for exactly
    # these pairs (a promoted version whose table does not list the body) --
    # the refusal label stays the GATE's own, more precise one.
    return ("no-measured-table" if support in ("supported", "candidate")
            else support), detail


def verdict_line(name, version, build, support, forced=False):
    """The one human sentence a refused (or a forced) roll prints.

    `forced=True` keeps the same verdict and swaps the refusal tail for
    "proceeding FORCED": the reason, verbatim, and then what we are doing about
    it -- the operator asked for this build.
    """
    where = f"{name} on {version}" + (f" ({build})" if build and build != "?" else "")
    tail = (f"proceeding FORCED (supported: {SUPPORTED_TXT})" if forced
            else f"supported: {SUPPORTED_TXT}")
    if support == "reference-unreachable":
        return f"{where} is reference-unreachable; {tail}"
    if support == "candidate":
        return (f"{where} is candidate (measured but not promoted to a roll "
                f"target); {tail}")
    if support == "no-measured-table":
        if forced:
            return (f"{where} is on a supported series but has no measured "
                    f"native-call table for that body+build; proceeding FORCED")
        return (f"{where} is on a supported series but has no measured "
                f"native-call table for that body+build; refusing")
    if support == "unmapped-model":
        return f"{where} is not a model native-call knows; {tail}"
    return f"{where} is not in the support build map; {tail}"


def _forced(a):
    """--force on the command line, or W18_FORCE in the environment.

    The launcher exports W18_FORCE=1 so the sweep's own gate call makes the
    same decision as the one the launcher gate printed -- one flag, one
    decision, whatever invokes the gate.
    """
    return bool(getattr(a, "force", False)) or \
        str(os.environ.get("W18_FORCE", "")).strip().lower() in FORCE_ENV


def _mark(support):
    return {"supported": "supported",
            "candidate": "candidate (not a target)",
            "reference-unreachable": "reference-unreachable (not a target)",
            "no-measured-table": "no measured table (not a target)",
            "unmapped-model": "unknown model (not a target)",
            "unmapped-build": "unknown build (not a target)"}.get(support, support)


# ----------------------------------------------------------------- devices
def cmd_devices(a):
    devs = inventory(a.pmd, a.json)
    default = a.default_udid or DEFAULT_UDID
    if not devs:
        print("target-gate: no devices attached (usbmux list is empty)")
        return E_DEVICE
    rows = []
    for udid, name, model, version, build in devs:
        support, _ = judge(model, version, build)
        tags = []
        if udid == default:
            tags.append("default")
        if a.udid and udid == a.udid:
            tags.append("selected")
        rows.append((udid, name, model, version, build, support, tags))

    # an explicitly selected UDID must be attached -- that is the guard
    if a.udid and not find(devs, a.udid):
        print(f"target-gate: W18_UDID={a.udid} is NOT in the usbmux inventory "
              f"({len(devs)} device{'s' if len(devs) != 1 else ''} attached: "
              f"{', '.join(d[0] for d in devs)})")
        print("target-gate: plug the device in (or unset W18_UDID) -- see "
              "`python3 native-call/target_gate.py devices`")
        return E_DEVICE

    wn = max(4, max(len(r[1]) for r in rows))
    wm = max(5, max(len(r[2]) for r in rows))
    wv = max(7, max(len(r[3]) for r in rows))
    wb = max(5, max(len(r[4]) for r in rows))
    print(bold(f"devices -- {len(devs)} attached (pymobiledevice3 usbmux list), "
               f"default {default}"))
    for udid, name, model, version, build, support, tags in rows:
        star = "*" if udid == default else " "
        note = "  ".join(tags)
        line = (f" {star} {udid}  {name:<{wn}}  {model:<{wm}}  "
                f"{version:<{wv}}  {build:<{wb}}  {_mark(support)}")
        if note:
            line += f"  [{note}]"
        print(line if support == "supported" else dim(line))
    if not find(devs, default):
        print(dim(f"   (the default device {default} is not attached; "
                  f"W18_UDID=... picks another)"))
    print(dim("   supported: " + SUPPORTED_TXT + "  --  a sweep refuses any other "
              "build before it loads a page"))
    return OK


# ------------------------------------------------------------------- check
def cmd_check(a):
    if a.model:
        row = (a.udid or "?", a.name or a.model, a.model, a.version or "?",
               a.build or "?")
    else:
        if not a.udid:
            print("target-gate: check needs --udid (or --model/--version/--build)")
            return E_DEVICE
        devs = inventory(a.pmd, a.json)
        row = find(devs, a.udid)
        if row is None:
            print(f"target-gate: UDID {a.udid} is NOT in the usbmux inventory "
                  f"({len(devs)} device{'s' if len(devs) != 1 else ''} attached: "
                  f"{', '.join(d[0] for d in devs) or 'none'})")
            print("target-gate: refusing -- the pwn cannot target a device it "
                  "cannot see (check the cable, or "
                  "`python3 native-call/target_gate.py devices`)")
            return E_DEVICE

    udid, name, model, version, build = row
    forced = _forced(a)
    # the flag IS the resolution: --force resolves with require_supported=False
    support, detail = judge(model, version, build, require_supported=not forced)
    default = a.default_udid or DEFAULT_UDID
    if support != "supported":
        # a verdict FORCED cannot honour (no table at all) is printed as the
        # refusal it is, not as "proceeding FORCED" and then a refusal
        annot = forced and support not in ("unmapped-model", "unmapped-build")
        print("target-gate: " + verdict_line(name, version, build, support, annot),
              file=sys.stderr)
        if detail:
            print(f"target-gate: offsets.py says: {detail}", file=sys.stderr)
        if not forced:
            print("target-gate: refusing BEFORE a page load -- no roll, no beacon, "
                  "nothing on the device touched", file=sys.stderr)
            return E_REFUSED
        if support in ("unmapped-model", "unmapped-build"):
            # nothing to force: no measured row exists for this body+build
            print("target-gate: --force cannot proceed -- there is no measured "
                  "native-call table to run on (only the support VERDICT is "
                  "bypassable, not the data)", file=sys.stderr)
            return E_REFUSED
        print("target-gate: FORCED -- the page is served os="
              f"{os.environ.get('W18_OS', version)} and these offsets are "
              "UNVERIFIED for this build; the roll is a look, not a target",
              file=sys.stderr)
    # one machine-readable line: the sweep logs it verbatim as the DEVICE line
    print(f"udid={udid} name={name} model={model} os={version} build={build} "
          f"support={support} default={'yes' if udid == default else 'no'}"
          + (" forced=yes" if forced and support != "supported" else ""))
    if udid != default:
        print(f"target-gate: note -- this is NOT the default device ({default}); "
              f"the beacon stream data/beacons.log is shared, so its /status and "
              f"any beacon tail mix both devices.  Point W18_BEACONS at a fresh "
              f"file, and do not run two sweeps against one stream.",
              file=sys.stderr)
    return OK


# ------------------------------------------------------------------ automation
# The device reports automation availability itself: `_rpc_reportCurrentState:`
# arrives on connect and carries WIRAutomationAvailabilityKey, which is exactly
# what pymobiledevice3's automation_session() refuses on.  Reading it is one
# handshake -- no application is launched and no session is requested, so this
# is safe next to a running sweep and costs about a second.
AUTOMATION_ON = "WIRAutomationAvailabilityAvailable"
AUTOMATION_OFF = "WIRAutomationAvailabilityNotAvailable"

AUTOMATION_HELP = """\
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
🚨  REMOTE AUTOMATION IS OFF  --  NO PAGE WILL EVER LOAD  🚨
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
  Remote Automation is OFF on this device: a WebDriver session cannot be
  opened, so the page is never loaded and nothing can beacon.  A roll that
  reports cls=other:no-beacon with D=none IS this -- not the cable, not the
  network, not the page.

  On the device, tap:
    Settings > Apps > Safari > Advanced > Remote Automation  -> ON
    (iOS < 18 it lives at: Settings > Safari > Advanced > Remote Automation)
  That is the SEPARATE automation switch, not Safari's Web Inspector toggle.
  It stays on once set, so this costs one tap per device.

  🚨 Fix: on the device tap, Settings > Apps > Safari > Advanced >
  🚨 Remote Automation -> ON, then re-run this same command.
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨"""


# Web Inspector: WebKit does NOT report it (see the docstring).  What it does
# report is the app list plus each app's page listing, and those two are what
# the toggle actually gates -- so the toggle is read through its EFFECT.
SAFARI = "com.apple.mobilesafari"
INSPECTABLE_TYPES = ("WIRTypeWeb", "WIRTypeWebPage")

INSPECTOR_HELP = """\
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
🚨  SAFARI'S WEB INSPECTOR TOGGLE IS NOT EVIDENTLY ON   🚨
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
  No inspectable Safari page is exposed.  iOS reports NO flag for this switch
  (webinspectord sends only WIRAutomationAvailabilityKey), so it can only be
  read through this effect and never proven OFF -- that is why this is a
  warning and not always a refusal.  It IS the difference between a roll that
  beacons and a roll that dies `cls=other:no-beacon D=none` with no
  interstitial: the page renders, nothing in it can be driven.

  On the device, tap:
    Settings > Apps > Safari > Advanced > Web Inspector  -> ON
    (iOS < 18: Settings > Safari > Advanced > Web Inspector -> ON)
  This is a DIFFERENT switch from Remote Automation.  Both must be ON, and
  both stay on once set: one tap per device, once.

  🚨 Fix: tap Settings > Apps > Safari > Advanced > Web Inspector -> ON,
  🚨 then either open a tab in Safari or re-run this same command.
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨"""


def _probe(udid, timeout=4.0):
    """One WebInspector handshake -> {"state", "apps", "error"}.

    No application is launched, no session is requested, no page is loaded, so
    this is safe next to a running sweep (about a second).  `apps` is what the
    device volunteered: one dict per application with its page listing.
    """
    import asyncio
    try:
        from pymobiledevice3.lockdown import create_using_usbmux
        from pymobiledevice3.services.webinspector import WebinspectorService
    except ImportError as exc:
        return {"state": None, "apps": [],
                "error": "pymobiledevice3 import failed (%s); %s"
                         % (exc, pwn_pmd.INSTALL_HINT)}

    async def probe():
        svc = WebinspectorService(lockdown=await create_using_usbmux(serial=udid))
        try:
            await svc.connect()
            steps = max(4, int(timeout * 4))
            for _ in range(steps):
                if svc.state:
                    break
                await svc.flush_input(0.25)
            # The app list arrives separately from the state report, and each
            # app is asked for its listing on arrival: drain a little more so
            # Safari's pages (the Web Inspector evidence) are in.
            for _ in range(max(2, int(timeout))):
                await svc.flush_input(0.25)
            apps = []
            for app_id, app in svc.connected_application.items():
                pages = sorted(
                    f"{p.type_.value}|{p.web_url}" if p.web_url else p.type_.value
                    for p in svc.application_pages.get(app_id, {}).values())
                apps.append({"bundle": app.bundle, "name": app.name,
                             "active": bool(app.active),
                             "ready": bool(app.ready),
                             "automation": app.availability.value,
                             "pages": pages})
            why = "" if svc.state else "no WIRAutomationAvailabilityKey was reported"
            return {"state": svc.state, "apps": apps, "error": why}
        finally:
            try:
                await svc.close()
            except Exception:
                pass

    try:
        return asyncio.run(probe())
    except Exception as exc:                      # no device, no inspector, ...
        return {"state": None, "apps": [],
                "error": f"{type(exc).__name__}: {exc}"}


def _automation_state(udid, timeout=4.0):
    """(state, detail) -- the automation half of one handshake."""
    pr = _probe(udid, timeout)
    return pr["state"], pr["error"]


def _inspector_verdict(pr):
    """(verdict, detail) from the app/page lists; on | off | unknown."""
    safari = [x for x in pr.get("apps") or [] if x["bundle"] == SAFARI]
    if not safari:
        return "unknown", ("Safari is not registered with webinspectord at "
                           "all, so there is nothing to read")
    app = safari[0]
    live = [p for p in app["pages"] if p.split("|")[0] in INSPECTABLE_TYPES]
    if live:
        return "on", "%d inspectable page(s), e.g. %s" % (len(live), live[0])
    if app["active"]:
        return "off", ("Safari is FOREGROUND and exposes no page -- the "
                       "toggle-OFF signature")
    if not app["ready"]:
        return "unknown", "Safari is listed but not ready"
    return "unknown", ("Safari is listed and backgrounded with no open page; "
                        "open a tab or check the toggle by hand")


def cmd_inspector(a):
    if not a.udid:
        print("target-gate: inspector needs --udid")
        return E_DEVICE
    devs = inventory(a.pmd, a.json)
    row = find(devs, a.udid)
    name = row[1] if row else a.udid
    pr = _probe(a.udid, a.timeout)
    verdict, detail = _inspector_verdict(pr)
    auto_ok = pr["state"] == AUTOMATION_ON
    auto_note = ("" if auto_ok else
                 "  NOTE: Remote Automation is not confirmed ON either -- see "
                 "`target_gate.py automation`.")
    if verdict == "on":
        print(f"target-gate: web inspector ON (inferred) on {name} ({a.udid}) "
              f"-- {detail}")
        return OK
    if verdict == "off":
        print(f"🚨🚨🚨 target-gate: web inspector OFF (inferred) on {name} "
              f"({a.udid}) -- {detail} 🚨🚨🚨", file=sys.stderr)
        print(INSPECTOR_HELP, file=sys.stderr)
        return E_REFUSED
    print(f"target-gate: web inspector UNPROVEN on {name} ({a.udid}): "
          f"{detail} -- not blocking (iOS reports no flag for this switch)")
    print(INSPECTOR_HELP, file=sys.stderr)
    if auto_note:
        print(auto_note, file=sys.stderr)
    return E_DEVICE


def _report_inspector(pr, name, udid):
    """The second half of `automation`: the OTHER switch, same surface.

    Returns an rc the caller composes with its own: ON/OFF are definitive and
    become 0/3, UNPROVEN returns 0 because it must never block a roll
    (`cmd_inspector` is where "cannot tell" is worth saying as rc 2).
    """
    verdict, detail = _inspector_verdict(pr)
    if verdict == "on":
        print(f"target-gate: web inspector ON (inferred) on {name} ({udid}) "
              f"-- {detail}")
        return OK
    if verdict == "off":
        print(f"🚨🚨🚨 target-gate: web inspector OFF (inferred) on {name} "
              f"({udid}) -- {detail} 🚨🚨🚨", file=sys.stderr)
        print(INSPECTOR_HELP, file=sys.stderr)
        return E_REFUSED
    print(f"target-gate: web inspector UNPROVEN on {name} ({udid}): {detail} "
          f"-- warning only, the tap path is below", file=sys.stderr)
    print(INSPECTOR_HELP, file=sys.stderr)
    return OK


def cmd_automation(a):
    if not a.udid:
        print("target-gate: automation needs --udid")
        return E_DEVICE
    devs = inventory(a.pmd, a.json)
    row = find(devs, a.udid)
    name = row[1] if row else a.udid
    pr = _probe(a.udid, a.timeout)
    state, why = pr["state"], pr["error"]
    if state == AUTOMATION_ON:
        print(f"target-gate: automation AVAILABLE on {name} ({a.udid}) -- a "
              f"WebDriver session can be opened")
        # Both switches, one handshake: automation being ON says nothing about
        # the Web Inspector toggle, and the roll needs both.
        return _report_inspector(pr, name, a.udid)
    if state == AUTOMATION_OFF:
        print(f"🚨🚨🚨 target-gate: automation UNAVAILABLE on {name} "
              f"({a.udid}) -- Remote Automation is disabled 🚨🚨🚨",
              file=sys.stderr)
        print(AUTOMATION_HELP, file=sys.stderr)
        return E_REFUSED
    # Unknown is NOT a refusal: an older build that reports nothing must not be
    # locked out of the pwn by a probe that cannot see.
    print(f"target-gate: automation state unknown on {name} ({a.udid}): "
          f"{state or 'no report'}{' -- ' + why if why else ''} -- not blocking")
    return E_DEVICE


# -------------------------------------------------------------------- main
def main(argv):
    p = argparse.ArgumentParser(prog="target_gate.py", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("devices", help="list attached devices + support verdict")
    d.add_argument("--udid", help="mark this UDID as selected (refuses if absent)")
    d.add_argument("--default-udid", default=DEFAULT_UDID)
    d.add_argument("--json", help="read a saved `usbmux list` document instead")
    d.add_argument("--pmd", help="pymobiledevice3 executable to use")
    d.set_defaults(fn=cmd_devices)

    c = sub.add_parser("check", help="support pre-flight for one target")
    c.add_argument("--udid")
    c.add_argument("--model")
    c.add_argument("--version")
    c.add_argument("--build")
    c.add_argument("--name")
    c.add_argument("--default-udid", default=DEFAULT_UDID)
    c.add_argument("--json", help="read a saved `usbmux list` document instead")
    c.add_argument("--pmd", help="pymobiledevice3 executable to use")
    c.add_argument("--force", action="store_true",
                   help="bypass the support refusal (resolve with "
                        "require_supported=False) and annotate the verdict "
                        "FORCED; W18_FORCE=1 does the same")
    c.set_defaults(fn=cmd_check)

    m = sub.add_parser("automation",
                       help="are Safari's Remote Automation AND Web Inspector "
                            "switches ON? (one handshake)")
    m.add_argument("--udid")
    m.add_argument("--json", help="read a saved `usbmux list` document instead")
    m.add_argument("--pmd", help="pymobiledevice3 executable to use")
    m.add_argument("--timeout", type=float, default=4.0)
    m.set_defaults(fn=cmd_automation)

    i = sub.add_parser("inspector",
                       help="is Safari's Web Inspector toggle ON? "
                            "(effect-based: iOS reports no flag)")
    i.add_argument("--udid")
    i.add_argument("--json", help="read a saved `usbmux list` document instead")
    i.add_argument("--pmd", help="pymobiledevice3 executable to use")
    i.add_argument("--timeout", type=float, default=4.0)
    i.set_defaults(fn=cmd_inspector)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
