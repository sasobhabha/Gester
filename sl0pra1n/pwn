#!/bin/sh
# One process, one port, one long night's flight;
# the beacon still answers with a quiet 204.
# ./pwn -- bare invocation is Air recovery (same as `./pwn recover`); the
# legacy foreground campaign requires explicit flags (RESEARCH.md §3.1.1).
#
#   ./pwn                                   # Air recovery = ./pwn recover
#   ./pwn --udid <UDID> --foreground         # data/, :8443 (or next free), c8a..c8l
#                                            (or the next free c<N>: c30 today)
#   ./pwn --foreground                       # legacy sweep: with more than one
#                                            device attached and no --udid/
#                                            W18_UDID, list the devices and exit 2
#                                            (nothing started, nothing touched --
#                                            rerun with --udid or W18_UDID=...).
#                                            One device attached is used as it is.
#   ./pwn --visualize --udid <UDID> ...      # same run, live beacon TUI in
#                                            # this terminal (q stops the run;
#                                            # alias --visualized / --viz)
#   ./pwn --check                            # offline pre-flight, then exit
#   ./pwn --rolls 0 --port 9443 --data tmp/datafg       # serve-only smoke
#   ./pwn serve [--guide] [--port N]         # serve-only manual guided mode:
#                                            # no device driven; prints
#                                            # MANUAL guide: https://<ip>:<port>/g
#   ./pwn --background                       # same run, detached, stream ->
#                                            data/logs/pwn-air.log, pid in
#                                            data/state/pwn.pid
#
# Subcommands (the rest of the workflow, all in this one entry point):
#   ./pwn go                                 # preflight draw probe ->
#                                            # reboot iPhone on BAD-DRAW only ->
#                                            # full roll -> indefinite hold
#   ./pwn go --no-automation --confirm-probes 2 --settle 20
#                                            # overnight no-automation form
#                                            # (defaults are already 2 / 20 s)
#   ./pwn preflight [--reroll] [--max N]     # fast TZone draw gate only
#   ./pwn reroll [--max N] [--dry-run]       # reboot iPhone until GOOD
#   ./pwn reboot [--dry-run]                 # reboot the iPhone once
#   ./pwn serve                              # driverless guide (/g) + QR
#   ./pwn eval '<js body>' [--sock PATH]     # eval socket one-shot
#   ./pwn defuse [--prefix P]                # read all-clear from beacons
#   ./pwn hold | ./pwn status [--json]       # local campaign status
#   ./pwn recover                            # self-contained recovery+server:
#                                            # starts its own in-process HTTPS
#                                            # boringfail listener, then runs
#                                            # recovery against it (no external
#                                            # server/screen); boot gate, same-tag
#                                            # FQ restore, fail-fast, hold proof;
#                                            # HOLD_OK keeps serving until Ctrl-C;
#                                            # --dry-run/--verify-only read-only;
#                                            # --clear-hold removes a valid
#                                            # HOLD-OK marker only with explicit
#                                            # operator approval, then continues;
#                                            # --no-probe skips boot-gate probeD
#                                            # (testing/known-good-boot override);
#                                            # --attach-server URL keeps external
#                                            # attach mode (no local listener)
#   ./pwn holdcheck --data DIR [--tag TAG]   # read-only post-HOLD proof
#   ./pwn deploy-check                       # Air read-only hash check
#                                            # (source deploy is git-only;
#                                            # --deploy legacy copy deprecated)
#   ./pwn <cmd> --attach-server URL          # also accepted by preflight/go/
#                                            # reroll (W18_BASE_URL); never
#                                            # binds a competing listener
#
# The stream (and the raw stderr lines) is appended to data/logs/pwn-<target>.log
# BY DEFAULT -- `--no-log` for terminal only, `--log PATH` / `--tee` to move it.
# data/logs/server.out is only the launch journal: banner + one `pwn start` line.
#
# Without --port/W18_PORT the listener starts at 8443 and takes the next free
# port (up to 8443+32) when it is busy; an explicit port never moves.
#
# The code behind this launcher is the `pwn_*.py` top-level modules (a `pwn/` DIRECTORY
# cannot coexist with this `pwn` FILE on one filesystem; the flattened modules are the same
# five modules the plan names, unchanged otherwise).
#
# Bytecode-free (`-B`), so importing server.py can never leave a __pycache__/
# in the tree.  PY is honoured; otherwise use python3 from PATH.  An explicit
# PY that does not exist fails loudly (no silent fallback to another Python,
# which would silently lose pymobiledevice3 from that interpreter).
set -u
ROOT=$(cd "$(dirname "$0")" && pwd) || exit 1
if [ -n "${PY:-}" ]; then
  if ! command -v "$PY" >/dev/null 2>&1; then
    echo "pwn: PY=$PY not found or not executable (unset PY to use python3)" >&2
    exit 127
  fi
else
  PY=python3
  if ! command -v "$PY" >/dev/null 2>&1; then
    echo "pwn: python3 not found on PATH (install Python 3.10+ or set PY=/path/to/python)" >&2
    exit 127
  fi
fi
cd "$ROOT" || exit 1
exec "$PY" -u -B -m pwn_foreground "$@"
