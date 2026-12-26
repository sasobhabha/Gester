#!/bin/bash
# A profile is not a promise, and a root is not trusted
# until the toggle says so.
# trust-ca.sh -- put the w18 Air Test CA on ONE iPhone and make it FULLY TRUSTED,
# reproducibly, from the Mac. Idempotent: a device that already trusts the root
# costs one HTTP GET and no taps.
#
# WHY THIS EXISTS
# The bootstrap was done by hand once (RESEARCH.md §3.4.2), and the two
# steps that actually matter are the two nobody can guess:
#
#   1. the profile has to be served with  Content-Type: application/x-apple-aspen-config
#      (stock http.server sends octet-stream, iOS dumps the file into Files and never
#      shows the install sheet) -- that is why serve-ca-profile.py exists;
#   2. installing the profile is NOT trusting it.  Full trust is a per-root UI toggle
#      under Settings -> General -> About -> Certificate Trust Settings, there is no
#      API for it, and without it every leaf signed by the CA still hard-fails.
#
# This script drives the whole chain (serve -> download -> install -> full trust ->
# verify), and it is deliberately separate from ./pwn: the pwn consumes a trusted
# device, it does not provision one.
#
# THE FIVE STAGES
#   1 serve     ./serve-ca-profile.py on <port> (default 8077), plain HTTP, one MIME
#   2 download  drive the phone's Safari at http://<mac-ip>:<port>/ and wait for the
#               "Profile Downloaded" sheet.  Primary path is WebInspector automation
#               (`pymobiledevice3 webinspector launch <url>`), which needs NO Developer
#               Mode; the command can hang, so it is timeout-wrapped.  Fallback is a
#               real tap on the URL bar + typed URL through pymobiledevice3 CoreDevice HID.
#   3 install   Settings -> VPN & Device Management -> 'w18 Air Test CA' -> Install
#               -> Install -> Done            (OCR-guided taps)
#   4 trust     Settings -> General -> About -> Certificate Trust Settings
#               -> 'w18 Air Test CA' toggle ON -> Continue       (OCR-guided taps)
#   5 verify    (a) `pymobiledevice3 profile list` shows local.w18.airtest
#               (b) FUNCTIONAL: a TLS probe signed by the CA gets a real GET from the
#                   phone -- Safari cannot reach that server at all unless the root is
#                   fully trusted, so the GET *is* the proof
#               (c) when a screen is drivable: OCR + green-pixel check that the
#                   Certificate Trust Settings switch is ON
#
# WHAT A SCREEN NEEDS (and why stage 3/4 can be blocked)
# Screenshots and taps go through CoreDevice, which needs Developer Mode + the DDI
# mounted. On a device without it, `developer dvt screenshot` answers "Apple removed
# this service", CoreDevice HID answers "xpc error" and `accessibility-audit` answers
# "operation error". Then this script still does 1, 2, 5(b) and prints exactly what a
# human must do -- and it NEVER enables Developer Mode itself, because that RESTARTS
# the device (hard rule: no device may be restarted/slept by automation).
#
# USAGE (on the Mac, phone on the same LAN as this host)
#   tools/trust-ca.sh --udid <UDID>
#   tools/trust-ca.sh --udid <u> --check          # verify only, no serve/no taps
#   tools/trust-ca.sh --udid <u> --serve-ca       # explicit: run the sidecar yourself
#   tools/trust-ca.sh --udid <u> --serve-ca=8099 --port 8099
#   tools/trust-ca.sh --udid <u> --no-serve       # a listener is already up
#   tools/trust-ca.sh --udid <u> --no-probe       # skip the functional TLS check
#   tools/trust-ca.sh --udid <u> --force-download # prove stages 1-2 on an already
#                                                 # provisioned device (no re-install,
#                                                 # so an existing full trust survives)
#   tools/trust-ca.sh --selftest shot.png         # OFFLINE: OCR the frame and print
#                                                 # what the UI stages would read/tap
#                                                 # (no device is touched)
#
# EXIT CODES
#   0   fully trusted (proven)  -- includes the "was already trusted" fast path
#   10  BLOCKED: the device needs UI work this host cannot do (no Developer Mode/DDI),
#       or a tap/installed-state step did not converge.  The message says what is left.
#   1   hard error (missing tool/profile, device not attached, serve failed, ...)
#
# Every line that is evidence for the report starts with "EVIDENCE:".
#
# Calibration on the 17e (iPhone18,5, iOS 26.6.1, 1260x2736):
#   * every OCR box is divided by the PNG size, so taps are resolution independent;
#   * the Certificate Trust Settings switch for a root sits at x ~= 0.843 of the width
#     (969..1155 px of 1260) and the row's label box gives its y. That x is used only
#     as a fallback; the state is read from green pixels, never from a guess.
set -uo pipefail

# ------------------------------------------------------------------ defaults
UDID=""
PORT=8077
PROBE_PORT=8447
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PROFILE="${W18_CA_PROFILE:-$REPO/data/ca.mobileconfig}"
CA_CERT="${W18_CA_CERT:-$REPO/data/ca.pem}"
CA_KEY="${W18_CA_KEY:-$REPO/data/ca.key}"
PROFILE_ID="local.w18.airtest"
PROFILE_NAME="w18 Air Test CA"
PMD="${PMD:-${W18_PMD:-$(command -v pymobiledevice3 || true)}}"
PROBE_PY="$(cd "$(dirname "$0")" && pwd)/probe-ca-trust.py"
SERVE_PY="$REPO/serve-ca-profile.py"
WORK="${W18_WORK:-${TMPDIR:-/tmp}/w18-trust-ca}"
SHOT="$WORK/shot.png"
BUDGET=30                                     # max screenshots for the whole UI run
CHECK_ONLY=0
SELFTEST=""
DO_SERVE=1
FORCE_DOWNLOAD=0
DO_PROBE=1
CERT=""
KEY=""
# Devices that must never be touched by an automated run. The Air is on an
# irreplaceable good boot (README/GOOD-BOOT-PLAN), so it is protected by default.
PROTECTED="${W18_PROTECTED_UDIDS:-00008150-001C64E234D2401C}"
ALLOW_PROTECTED=0
SHOTS=0

# ------------------------------------------------------------------ plumbing
log()  { printf '%s\n' "$*"; }
ev()   { printf 'EVIDENCE: %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
blocked() { printf 'BLOCKED: %s\n' "$*" >&2; exit 10; }

usage() { sed -n '1,80p' "$0" | sed -n '/^# /p' | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --udid)         UDID="${2:-}"; shift 2;;
    --port)         PORT="$2"; shift 2;;
    --probe-port)   PROBE_PORT="$2"; shift 2;;
    --profile)      PROFILE="$2"; shift 2;;
    --profile-id)   PROFILE_ID="$2"; shift 2;;
    --profile-name) PROFILE_NAME="$2"; shift 2;;
    --cert)         CERT="$2"; shift 2;;
    --key)          KEY="$2"; shift 2;;
    --check)        CHECK_ONLY=1; shift;;
    --selftest)     SELFTEST="${2:-}"; shift 2;;
    --force-download) FORCE_DOWNLOAD=1; shift;;
    --no-serve)     DO_SERVE=0; shift;;
    --no-probe)     DO_PROBE=0; shift;;
    --serve-ca)     DO_SERVE=1; shift;;
    --serve-ca=*)   DO_SERVE=1; PORT="${1#*=}"; shift;;
    --allow-protected) ALLOW_PROTECTED=1; shift;;
    -h|--help)      usage 0;;
    *) die "unknown argument: $1 (try --help)";;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  die "tools/trust-ca.sh drives a macOS host (swiftc/CoreDevice); on Linux create the profile with ./serve-ca-profile.py --create and install data/ca.mobileconfig manually"
fi
if [ -z "$SELFTEST" ]; then
  [ -n "$UDID" ] || die "--udid is required (there are two iPhones on this host; never guess)"
fi
for p in $PROTECTED; do
  if [ "$UDID" = "$p" ] && [ "$ALLOW_PROTECTED" != 1 ]; then
    die "$UDID is on the protected list (irreplaceable boot); pass --allow-protected if that is really what you want"
  fi
done
[ -x "$PMD" ] || die "no pymobiledevice3 at $PMD (set PMD=...)"
[ -f "$PROFILE" ] || die "no CA profile at $PROFILE (run ./serve-ca-profile.py --create, or set W18_CA_PROFILE=...)"
mkdir -p "$WORK" || die "cannot create $WORK"

pmd() { "$PMD" "$@" --udid "$UDID"; }

# image size straight from the PNG's IHDR, so nothing here assumes 1260x2736
img_size() { # -> "W H"
  local png="$1"
  python3 - "$png" <<'PY' 2>/dev/null || echo "1260 2736"
import struct, sys
d = open(sys.argv[1], 'rb').read(33)
w, h = struct.unpack('>II', d[16:24])
print(w, h)
PY
}

# ------------------------------------------------------------------ OCR + taps
ocr_bin() {
  local bin="$WORK/bin/ocr-boxes"
  if [ ! -x "$bin" ]; then
    mkdir -p "$WORK/bin"
    command -v swiftc >/dev/null 2>&1 || die "no swiftc (Xcode CLT) for the OCR helper"
    swiftc -O "$(dirname "$0")/ocr-boxes.swift" -o "$bin" >/dev/null 2>&1 \
      || die "swiftc failed on tools/ocr-boxes.swift"
  fi
  printf '%s' "$bin"
}

pixels_bin() {
  local bin="$WORK/bin/pixels"
  if [ ! -x "$bin" ]; then
    mkdir -p "$WORK/bin"
    command -v swiftc >/dev/null 2>&1 || die "no swiftc for the pixel helper"
    swiftc -O "$(dirname "$0")/pixels.swift" -o "$bin" >/dev/null 2>&1 \
      || die "swiftc failed on tools/pixels.swift"
  fi
  printf '%s' "$bin"
}

ddi_mounted() {
  pmd mounter list 2>/dev/null | grep -q '"IsMounted": *true'
}

# screenshot or explain why not. The 17e's failure mode is a pymobiledevice3 bug
# report plus NO file, so a stale file must never be mistaken for a frame.
shot() {
  [ "$SHOTS" -ge "$BUDGET" ] && blocked "screenshot budget ($BUDGET) exhausted"
  rm -f "$SHOT"
  pmd developer dvt screenshot "$SHOT" >/dev/null 2>&1
  if [ ! -s "$SHOT" ]; then
    return 1
  fi
  SHOTS=$((SHOTS + 1))
  return 0
}

# OCR the current frame: "text<TAB>left top width height conf"
ocr() { "$(ocr_bin)" "$SHOT"; }

# ocr_find <ERE> [max_x] -> "x y text" (normalized center) of the first match, rc=1
# if there is none. max_x (0..1) keeps a tap on a row LABEL: Settings puts the
# previous page's title in the top-left as a back button ("< General"), so without
# a bound a tap meant for the "General" ROW can hit the back button instead.
ocr_find() {
  local re="$1" maxx="${2:-1}" size w h out
  size="$(img_size "$SHOT")"; w="${size%% *}"; h="${size##* }"
  out="$(ocr | awk -F'\t' -v re="$re" -v W="$w" -v H="$h" -v MAXX="$maxx" '
    {
      cx = ($2 + $4/2) / W
      if (cx > MAXX) next
    }
    tolower($1) ~ tolower(re) {
      printf "%.4f %.4f %s\n", cx, ($3 + $5/2) / H, $1
      exit
    }')"
  # awk exits 0 whether or not it matched, so the rc has to come from the text.
  [ -n "$out" ] || return 1
  printf '%s\n' "$out"
}

tap_xy() {
  pmd developer core-device hid tap "$1" "$2" >/dev/null 2>&1 \
    || die "tap failed at ($1,$2) -- HID needs Developer Mode + DDI (CoreDevice HID says 'xpc error' without them)"
  sleep 0.6
}

# tap_text <ERE> [label] -> taps the first OCR match, echoes what it tapped
tap_text() {
  local re="$1" label="${2:-$1}" maxx="${3:-1}" hit x y
  hit="$(ocr_find "$re" "$maxx")" || { warn "not on screen: $label"; return 1; }
  x="${hit%% *}"; y="$(printf '%s' "$hit" | awk '{print $2}')"
  log "tap: $label -> $(printf '%s' "$hit" | cut -d' ' -f3-)  (x=$x y=$y)"
  tap_xy "$x" "$y"
}

# wait_text <ERE> [tries] [interval] -> 0 as soon as the text is on screen
wait_text() {
  local re="$1" tries="${2:-10}" iv="${3:-0.8}" i
  for i in $(seq 1 "$tries"); do
    shot || return 2
    if ocr_find "$re" >/dev/null 2>&1; then return 0; fi
    sleep "$iv"
  done
  return 1
}

# tap_one_of <ERE>  -- one tap for whatever variant iOS rendered this build
tap_one_of() {
  local re="$1"
  tap_text "$re" "$re" && return 0
  return 1
}

# iOS restores Settings to the page it was last left on, so a run that starts on
# Certificate Trust Settings must walk back to the root before any row tap. The
# root is the only page with the app titles (Airplane Mode, Wi-Fi, ...).
settings_root() {
  local i
  for i in 1 2 3 4; do
    shot || return 2
    ocr_find '^Airplane Mode$' 0.6 >/dev/null 2>&1 && return 0
    log "not on Settings root; tapping back (0.06,0.055)"
    tap_xy 0.06 0.055
    sleep 0.8
  done
  return 1
}

open_app() { # bundle id; DDI path is the only one that can launch natively
  local bid="$1"
  pmd developer dvt launch "$bid" >/dev/null 2>&1 || return 1
  sleep 1.2
  return 0
}

swipe_up() {
  pmd developer core-device hid drag 0.5 0.75 0.5 0.35 --steps 10 --duration 0.3 >/dev/null 2>&1 \
    || die "swipe failed -- HID needs Developer Mode + DDI"
  sleep 0.8
}

# Press Return via the universal-hid-service virtual keyboard (opens the media
# stream dtuhidd requires automatically).
press_return() {
  if pmd developer core-device universal-hid-service key enter >/dev/null 2>&1; then
    log "key: 'enter' accepted"
    return 0
  fi
  return 1
}

mac_ip() {
  local ip
  ip="$(ipconfig getifaddr en0 2>/dev/null)"
  [ -n "$ip" ] || ip="$(ipconfig getifaddr en1 2>/dev/null)"
  printf '%s' "$ip"
}

# ------------------------------------------------------------------ 0 preflight
preflight() {
  log "== preflight"
  pmd usbmux list 2>/dev/null | grep -q "$UDID" \
    || die "$UDID is not attached over USB (pymobiledevice3 usbmux list)"
  local info
  info="$(pmd lockdown info 2>/dev/null)"
  ev "device $(printf '%s' "$info" | grep -o '"DeviceName": *"[^"]*"' | head -1)"
  ev "os $(printf '%s' "$info" | grep -o '"HumanReadableProductVersionString": *"[^"]*"' | head -1)"
  if printf '%s' "$info" | grep -q '"PasswordProtected": *true'; then
    warn "device has a passcode: the install confirmation may ask for it, and this script cannot type it"
  fi
  DDI=0; ddi_mounted && DDI=1
  ev "ddi_mounted=$DDI$( [ "$DDI" = 0 ] && printf ' (no screenshots, no HID, no accessibility)' )"
  ev "host_ip=$(mac_ip) profile=$PROFILE"
}

# ------------------------------------------------------------------ 1 serve
SERVE_PID=""
cleanup() {
  [ -n "${SERVE_PID:-}" ] && kill "$SERVE_PID" 2>/dev/null
  [ -n "${PROBE_PID:-}" ] && kill "$PROBE_PID" 2>/dev/null
  return 0
}
trap cleanup EXIT INT TERM

stage_serve() {
  log "== 1 serve (Content-Type application/x-apple-aspen-config)"
  [ -f "$SERVE_PY" ] || die "no serve-ca-profile.py at $SERVE_PY"
  SERVE_LOG="$WORK/serve-ca.log"
  : >"$SERVE_LOG"
  python3 "$SERVE_PY" --port "$PORT" --profile "$PROFILE" >>"$SERVE_LOG" 2>&1 &
  SERVE_PID=$!
  local i
  for i in $(seq 1 25); do
    if curl -sfI "http://127.0.0.1:$PORT/ca.mobileconfig" >"$WORK/head.txt" 2>/dev/null; then
      grep -qi '^Content-Type: *application/x-apple-aspen-config' "$WORK/head.txt" \
        || die "listener up but wrong Content-Type: $(grep -i content-type "$WORK/head.txt")"
      ev "serve: http://$(mac_ip):$PORT/ca.mobileconfig 200 + application/x-apple-aspen-config"
      return 0
    fi
    sleep 0.4
  done
  die "serve-ca-profile.py did not come up on :$PORT (see $SERVE_LOG)"
}

# phone GET in the sidecar log = the profile was really downloaded by the device
served_by_phone() {
  grep -q 'GET /' "$SERVE_LOG" 2>/dev/null
}

# ------------------------------------------------------------------ 2 download
stage_download() {
  log "== 2 download (Safari -> plain-HTTP sidecar)"
  local url="http://$(mac_ip):$PORT/" pid=""
  # Primary: WebInspector automation needs Remote Automation ON but NOT Developer Mode.
  # `pymobiledevice3 webinspector launch` can hang, so this is timeout-wrapped.
  log "launch: pymobiledevice3 webinspector launch $url (timeout 25s)"
  timeout 25 "$PMD" webinspector launch "$url" --udid "$UDID" >"$WORK/launch.json" 2>&1 &
  local lp=$! tries=0
  # the phone's own GET is the success condition, not the command's exit code
  while [ "$tries" -lt 30 ]; do
    served_by_phone && break
    sleep 0.5; tries=$((tries + 1))
  done
  wait "$lp" 2>/dev/null || true

  if ! served_by_phone; then
    warn "webinspector path did not produce a phone GET; falling back to URL-bar taps"
    ddi_mounted || blocked "Safari did not fetch the profile and the HID fallback needs Developer Mode+DDI"
    shot || die "cannot screenshot"
    # iOS 26 Safari puts the URL bar at the BOTTOM; tap it, type, return.
    tap_xy 0.5 0.94
    sleep 0.6
    pmd developer core-device universal-hid-service type "$url" >/dev/null 2>&1 || die "typing the URL failed"
    sleep 0.4
    press_return || die "no accepted HID usage for Return (tried 40, return, Return)"
    local i
    for i in $(seq 1 20); do served_by_phone && break; sleep 0.5; done
  fi

  served_by_phone || blocked "the phone never requested the profile: is it on the same LAN as $(mac_ip) ($(grep -c . "$SERVE_LOG" 2>/dev/null) sidecar lines, $SERVE_LOG)"
  ev "download: the phone fetched the profile ($(grep 'GET /' "$SERVE_LOG" 2>/dev/null | tail -1 | sed 's/^\[serve-ca-profile\] //'))"
  sleep 1.5   # let Safari finish the download before anything else drives it
  ev "download: iOS deleted an uninstalled profile after ~8 min -- install now, not later"
}

# ------------------------------------------------------------------ 3 install
stage_install() {
  log "== 3 install (Settings -> General -> VPN & Device Management)"
  shot || blocked "no screenshot: Developer Mode/DDI is off, so the install cannot be driven"
  # The download usually lands the user straight on the install page; if so, use it.
  if ocr_find 'Install' >/dev/null 2>&1; then
    log "install page already on screen"
  else
    open_app com.apple.Preferences || blocked "cannot launch Settings (needs DDI)"
    settings_root || blocked "could not get Settings back to its root page"
    # 'Profile Downloaded' is offered at the top of Settings right after a download
    tap_one_of 'Profile Downloaded' || {
      tap_text '^General$' 'General' 0.6 || blocked "could not tap General"
      wait_text 'VPN & Device Management|Device Management' 15 || {
        swipe_up; wait_text 'VPN & Device Management|Device Management' 10 || blocked "no VPN & Device Management row"
      }
      tap_text 'VPN & Device Management|Device Management' 'VPN & Device Management' 0.6 || blocked "could not open VPN & Device Management"
      wait_text "$PROFILE_NAME" 15 || blocked "profile $PROFILE_NAME not listed"
      tap_text "$PROFILE_NAME" "$PROFILE_NAME (profile detail)" 0.6 || blocked "could not open the profile"
    }
  fi
  wait_text 'Install' 15 || blocked "no Install button (already installed? then only full trust is missing)"
  tap_text '^Install$' 'Install' || blocked "could not tap Install"
  sleep 1.0
  # confirmation sheet: a second Install, then Done
  shot || blocked "no screenshot mid-install"
  if ocr_find '^Install$' >/dev/null 2>&1; then tap_text '^Install$' 'Install (confirm)'; sleep 1.2; fi
  wait_text 'Done' 15 || warn "no Done screen; checking installed state directly"
  ocr_find 'Done' >/dev/null 2>&1 && tap_text '^Done$' 'Done' >/dev/null 2>&1
  profile_installed || blocked "profile still not installed after the UI run"
  ev "install: profile $PROFILE_ID is installed (pymobiledevice3 profile list)"
}

# ------------------------------------------------------------------ 4 full trust
# Read the ON/OFF state of the row's switch from pixels, not from a guess.
trust_switch_state() { # -> "on" | "off" | ""
  local size w h box st x0 y0 x1 y1
  size="$(img_size "$SHOT")"; w="${size%% *}"; h="${size##* }"
  box="$(ocr | awk -F'\t' -v name="$PROFILE_NAME" '
    index(tolower($1), tolower(name)) { printf "%d %d %d %d\n", $2, $3, $4, $5; exit }')"
  if [ -n "$box" ]; then
    set -- $box
    y0=$(( $2 - 40 )); [ "$y0" -lt 0 ] && y0=0
    y1=$(( $2 + $4 + 40 )); [ "$y1" -gt "$h" ] && y1="$h"
    x0=$(( w * 72 / 100 )); x1="$w"
  else
    # row label not found: use the calibrated band anyway (switch x ~= 0.843 * w)
    y0=$(( h * 30 / 100 )); y1=$(( h * 48 / 100 ))
    x0=$(( w * 72 / 100 )); x1="$w"
  fi
  st="$("$(pixels_bin)" "$SHOT" "$x0" "$y0" "$x1" "$y1" 2>/dev/null)"
  log "switch band x $x0..$x1 y $y0..$y1 -> $st"
  case "$st" in
    green=*) awk -v s="${st#green=}" 'BEGIN{ v=s+0; exit !(v >= 0.10) }' && echo on || echo off;;
    *) echo "";;
  esac
}

stage_trust() {
  log "== 4 full trust (Settings -> General -> About -> Certificate Trust Settings)"
  shot || blocked "no screenshot: Developer Mode/DDI is off, so the trust toggle cannot be driven"
  open_app com.apple.Preferences || blocked "cannot launch Settings (needs DDI)"
  settings_root || blocked "could not get Settings back to its root page"
  tap_text '^General$' 'General' 0.6 || blocked "could not tap General"
  wait_text 'About' 15 || blocked "no About row in General"
  tap_text '^About$' 'About' 0.6 || blocked "could not tap About"
  # Certificate Trust Settings lives at the very bottom of About
  if ! wait_text 'Certificate Trust Settings' 6; then
    local i
    for i in 1 2 3; do swipe_up; wait_text 'Certificate Trust Settings' 4 && break; done
  fi
  wait_text 'Certificate Trust Settings' 4 || blocked "never found Certificate Trust Settings"
  tap_text 'Certificate Trust Settings' 'Certificate Trust Settings' 0.6 || blocked "could not open trust settings"
  sleep 1.0
  shot || blocked "no screenshot on trust settings"
  ocr_find "$PROFILE_NAME" >/dev/null 2>&1 || blocked "$PROFILE_NAME is not listed under Certificate Trust Settings"
  local state hit rowy
  rowy="$(ocr_find "$PROFILE_NAME" 0.6 | awk '{print $2}')"
  state="$(trust_switch_state)"
  log "trust switch: ${state:-unknown} (row y=$rowy)"
  if [ "$state" != "on" ]; then
    log "tap: $PROFILE_NAME toggle at x=0.843 y=$rowy"
    tap_xy 0.843 "$rowy"   # x calibrated on the 17e (switch spans 969..1155 of 1260)
    sleep 1.0
    shot || blocked "no screenshot after the toggle"
    if ocr_find 'Continue' >/dev/null 2>&1; then
      tap_text '^Continue$' 'Continue (trust warning)' || warn "could not tap Continue"
      sleep 1.0
    fi
    shot || blocked "no screenshot to confirm the toggle"
    state="$(trust_switch_state)"
    if [ "$state" != "on" ] && [ -n "$rowy" ]; then
      # one retry, nudged up: the injected tap can land on the row's edge
      tap_xy 0.843 "$(awk -v y="$rowy" 'BEGIN{printf "%.4f", y - 0.012}')"
      sleep 1.0; shot && state="$(trust_switch_state)"
    fi
    [ "$state" = "on" ] || blocked "the $PROFILE_NAME toggle is still not ON (OCR/pixels say '${state:-unknown}')"
  fi
  ev "trust: Certificate Trust Settings shows '$PROFILE_NAME' ON (OCR + green-pixel check)"
}

# ------------------------------------------------------------------ 5 verify
profile_installed() {
  pmd profile list 2>/dev/null | grep -q "\"$PROFILE_ID\""
}

# Functional proof: start a TLS listener with a CA-signed leaf and make the phone
# request it. Safari cannot emit that request unless the root is fully trusted.
stage_probe() {
  log "== 5b functional trust probe (TLS with a w18 Air Test CA leaf)"
  local ip; ip="$(mac_ip)"
  [ -n "$ip" ] || { warn "no LAN IP; skipping probe"; return 2; }
  if [ -z "$CERT" ] || [ -z "$KEY" ]; then
    CERT="$WORK/probe-$ip.pem"; KEY="$WORK/probe-$ip.key"
    if [ ! -s "$CERT" ]; then
      [ -f "$CA_KEY" ] || { warn "no CA key at $CA_KEY; skipping probe"; return 2; }
      printf 'subjectAltName=IP:%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$ip" >"$WORK/ext.cnf"
      openssl req -new -newkey rsa:2048 -nodes -keyout "$KEY" -subj "/CN=$ip" -out "$WORK/probe.csr" >/dev/null 2>&1 \
        || { warn "keygen failed; skipping probe"; return 2; }
      # 825 days: iOS hard-rejects leaves longer than 825 (see 91188ca)
      openssl x509 -req -in "$WORK/probe.csr" -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
        -days 825 -sha256 -extfile "$WORK/ext.cnf" -out "$CERT" >/dev/null 2>&1 \
        || { warn "signing failed; skipping probe"; return 2; }
    fi
  fi
  local log="$WORK/probe.log"
  : >"$log"
  python3 "$PROBE_PY" --cert "$CERT" --key "$KEY" --port "$PROBE_PORT" >>"$log" 2>&1 &
  PROBE_PID=$!
  local i
  # readiness must not be a GET: a local curl would otherwise be the "proof".
  for i in $(seq 1 20); do nc -z 127.0.0.1 "$PROBE_PORT" 2>/dev/null && break; sleep 0.3; done
  # A per-run path makes the log line unambiguous evidence: only the phone was
  # ever told this URL, so the GET's source address is the phone.
  local token="w18probe-$$-$RANDOM"
  log "probe: https://$ip:$PROBE_PORT/$token (cert $CERT)"
  local url="https://$ip:$PROBE_PORT/$token"
  local hit attempt
  for attempt in 0 1 2; do
    [ "$attempt" -gt 0 ] && sleep 2
    timeout 25 "$PMD" webinspector launch "$url" --udid "$UDID" >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
      # A GET from the loopback or from this host is not the phone: never accept it.
      hit="$(grep "^\\[probe\\] GET /$token " "$log" 2>/dev/null | grep -v ' from 127\.' | grep -v " from $ip\$" | tail -1)"
      if [ -n "$hit" ]; then
        kill "$PROBE_PID" 2>/dev/null; PROBE_PID=""
        ev "trust-probe: the phone completed a TLS request to a CA-signed leaf -> root fully trusted (${hit#\[probe\] })"
        return 0
      fi
      sleep 0.5
    done
  done
  kill "$PROBE_PID" 2>/dev/null; PROBE_PID=""
  warn "the phone never requested the probe page (untrusted root, or the phone is off this LAN)"
  return 1
}

# ------------------------------------------------------------------ main
# Offline check of the two things that cannot be read by eye from a shell: what
# OCR sees, and what the trust switch state is. Feed it a saved screenshot from
# `dvt screenshot`; it prints exactly the taps stage 3/4 would make, and taps
# nothing.
if [ -n "$SELFTEST" ]; then
  SHOT="$SELFTEST"
  [ -s "$SHOT" ] || die "no such screenshot: $SHOT"
  log "== selftest on $SHOT ($(img_size "$SHOT"))"
  ocr
  hit="$(ocr_find "$PROFILE_NAME")" && log "row: $hit" || warn "profile name not on this frame"
  log "trust_switch_state=$(trust_switch_state)"
  for k in 'Install' 'Continue' 'Done' 'General' 'About' 'Certificate Trust Settings' 'Profile Downloaded'; do
    if hit="$(ocr_find "$k")"; then log "would tap '$k' at $(printf '%s' "$hit" | awk '{print $1","$2}')"; fi
  done
  exit 0
fi

preflight

if [ "$CHECK_ONLY" = 1 ]; then
  log "== check only (no serve, no taps)"
else
  installed=0; profile_installed && installed=1
  ev "profile_installed=$installed ($PROFILE_ID)"
  if [ "$installed" = 0 ]; then
    [ "$DO_SERVE" = 1 ] && stage_serve
    stage_download
    stage_install
  elif [ "$FORCE_DOWNLOAD" = 1 ]; then
    log "== profile already installed; re-running serve+download only (no re-install,"
    log "   so an existing full trust is NOT reset)"
    [ "$DO_SERVE" = 1 ] && stage_serve
    stage_download
  else
    log "== profile already installed; skipping serve/download/install"
  fi
  if [ "$DDI" = 1 ]; then
    stage_trust
  else
    ev "trust-toggle: SKIPPED (ddi_mounted=0 -> no screen). Trust is decided by the TLS probe below."
  fi
fi

log "== 5a verify: profile list"
if profile_installed; then
  ev "profile list: $PROFILE_ID -> $(pmd profile list 2>/dev/null | tr -d ' \n' | grep -o "\"$PROFILE_ID\":{[^}]*}" | head -1)"
else
  die "profile $PROFILE_ID is NOT installed"
fi

# 2 = "not probed at all", 1 = "probed and no request arrived", 0 = trusted.
probe_rc=2
if [ "$DO_PROBE" = 1 ]; then
  stage_probe
  probe_rc=$?
fi

if [ "$probe_rc" = 0 ]; then
  ev "RESULT: $UDID fully trusts '$PROFILE_NAME' (profile installed + TLS probe answered)"
  exit 0
fi
if [ "$probe_rc" = 2 ]; then
  warn "probe unavailable; falling back to the UI proof only"
  [ "$DDI" = 1 ] && exit 0
  blocked "cannot prove trust: no probe (no CA key) and no screen (Developer Mode is off)"
fi
if [ "$DDI" = 0 ]; then
  blocked "profile is installed but trust is NOT proven, and this host cannot drive the screen
  (Developer Mode is off on $UDID: no DDI -> no screenshot, no HID taps).
  To finish by hand, one restart is needed first -- automation must not do it:
      $PMD amfi enable-developer-mode --udid $UDID      # restarts the device
  ...then re-run:  tools/trust-ca.sh --udid $UDID
  Or toggle it by hand: Settings > General > About > Certificate Trust Settings >
  '$PROFILE_NAME' ON > Continue"
fi
die "trust not proven and the UI stages did not converge"
