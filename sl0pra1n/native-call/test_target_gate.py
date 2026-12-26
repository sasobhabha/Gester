#!/usr/bin/env python3
"""test_target_gate.py -- offline unit tests for target_gate.py.

No device, no page, no network: every case feeds the gate either the
(--model/--version/--build) triple or a saved `usbmux list` document, so the
support verdict, the exit codes and the human message are all checked without
touching the two phones on the bus.

    python3 -B native-call/test_target_gate.py

The values are the real ones from the bus on 2026-12-14: the Air is
iPhone18,4 / 27.0 / 24A437 (supported) and the 17e is iPhone18,5 / 26.6.1 /
23G83 (reference-unreachable).  Prints PASS/FAIL per case; exit 1 on failure.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import offsets  # noqa: E402
import target_gate  # noqa: E402

FAILS = []

AIR = ("00008150-001C64E234D2401C", "iPhoneAir", "iPhone18,4", "27.0", "24A437")
E17 = ("00008150-001170D63483C01C", "iPhone17e", "iPhone18,5", "26.6.1", "23G83")


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}"
          + (f"   [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)
    return cond


def usbmux_doc(devs):
    return [{"UniqueDeviceID": u, "Identifier": u, "DeviceName": n,
             "ProductType": m, "ProductVersion": v, "BuildVersion": b}
            for (u, n, m, v, b) in devs]


def run(argv):
    """(rc, stdout, stderr) for one gate invocation."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = target_gate.main(argv)
    return rc, out.getvalue(), err.getvalue()


def fixture(*devs):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(usbmux_doc(devs), f)
    f.close()
    return f.name


def triple(name, model, version, build):
    return ["check", "--model", model, "--version", version, "--build", build,
            "--name", name]


def run_tests():
    # ---- the Air: the default, and a usable target ----------------------
    rc, out, err = run(triple(*AIR[1:]))
    check("Air (iPhone18,4 / 27.0 / 24A437) is accepted", rc == target_gate.OK,
          f"rc={rc} {err.strip()}")
    check("an accepted target prints the machine line the sweep logs",
          "model=iPhone18,4" in out and "build=24A437" in out
          and "support=supported" in out, out.strip())
    check("the machine line says default=no when no UDID was given (default is "
          "judged by UDID, never by name)", "default=no" in out, out.strip())

    # ---- the 17e: the exact refusal this task is about ------------------
    rc, out, err = run(triple(*E17[1:]))
    want = ("iPhone17e on 26.6.1 (23G83) is reference-unreachable; "
            "supported: 27.0/27.0.1")
    check("17e (iPhone18,5 / 26.6.1 / 23G83) is REFUSED", rc == target_gate.E_REFUSED,
          f"rc={rc}")
    check("the refusal is the one human sentence", want in err, err.strip())
    check("the refusal names offsets.py's own reason",
          "A19|23G83 is reference-unreachable" in err, err.strip())
    check("the refusal promises nothing was touched",
          "BEFORE a page load" in err, err.strip())
    check("a refused target prints no machine line", out.strip() == "", out.strip())
    check("17e on 26.6.1 resolves the measured table but is still not a target",
          target_gate.judge("iPhone18,5", "26.6.1", "23G83")[0]
          == "reference-unreachable")

    # ---- the other rows the support surface has to keep straight --------
    check("iPhone18,5 on 24A437 is a target now (its own measured "
          "A19|24A437 table, SUBQ-IPSW-PULL 5.5)",
          target_gate.judge("iPhone18,5", "27.0", "24A437")[0] == "supported"
          and run(triple("iPhone17e", "iPhone18,5", "27.0", "24A437"))[0]
          == target_gate.OK)
    check("iPhone19,7 on 24A437 is supported by version but has no row for "
          "that body, so it is still refused as no-measured-table (the alias "
          "is expected, not measured)",
          target_gate.judge("iPhone19,7", "27.0", "24A437")[0] == "no-measured-table"
          and run(triple("iPhone18 Pro", "iPhone19,7", "27.0", "24A437"))[0]
          == target_gate.E_REFUSED)
    rc, _, err = run(triple("Duo", "iPhone19,4", "27.1", "24A94425"))
    check("the 27.1 row (Duo) is refused", rc == target_gate.E_REFUSED,
          f"rc={rc}")
    if getattr(offsets, "CANDIDATES", ()):
        # only meaningful once the measured-but-unpromoted 27.1 row is in
        # offsets.json; the gate must call it candidate, not reference
        check("27.1 is refused as candidate, not as reference-unreachable",
              "is candidate" in err and "reference-unreachable" not in err,
              err.strip())
    rc, _, err = run(triple("x", "iPhone18,5", "27.0.2", "24A999"))
    check("an unmapped build is refused", rc == target_gate.E_REFUSED,
          f"rc={rc} {err.strip()}")
    rc, _, err = run(triple("x", "iPhone99,9", "27.0", "24A437"))
    check("an unmapped model is refused", rc == target_gate.E_REFUSED,
          f"rc={rc} {err.strip()}")
    check("check without a UDID and without a model is a usage error",
          run(["check"])[0] == target_gate.E_DEVICE)

    # ---- devices: the inventory, the marks, the guard -------------------
    doc = fixture(AIR, E17)
    try:
        rc, out, err = run(["devices", "--json", doc])
        check("devices lists both attached devices", rc == target_gate.OK
              and AIR[0] in out and E17[0] in out, f"rc={rc}")
        check("devices carries name / model / OS / build",
              all(s in out for s in AIR[1:] + E17[1:]), out.strip())
        check("devices marks the default device", "[default]" in out, out.strip())
        check("devices annotates the unsupported build",
              "reference-unreachable (not a target)" in out, out.strip())

        rc, out, err = run(["devices", "--json", doc, "--udid", E17[0]])
        check("devices marks an explicitly selected unsupported device",
              "[selected]" in out and rc == target_gate.OK, out.strip())

        rc, out, err = run(["devices", "--json", doc,
                            "--udid", "00008150-DEADBEEFDEADBEEF"])
        check("devices REFUSES a selected UDID that is not attached",
              rc == target_gate.E_DEVICE and "NOT in the usbmux inventory" in out,
              f"rc={rc}")
        check("...and names what IS attached, so the error is actionable",
              AIR[0] in out and E17[0] in out, out.strip())

        rc, out, err = run(["check", "--json", doc, "--udid", AIR[0]])
        check("check by UDID accepts the Air and marks it default",
              rc == target_gate.OK and "default=yes" in out, f"rc={rc} {out.strip()}")
        rc, out, err = run(["check", "--json", doc, "--udid", E17[0]])
        check("check by UDID refuses the 17e", rc == target_gate.E_REFUSED,
              f"rc={rc}")
        # a SECOND supported phone must be allowed, but warned: the beacon
        # stream is shared with the default device's sweeps
        other = fixture(AIR, ("00008150-00000000AAAAAAAA", "iPhoneAir2",
                              "iPhone18,4", "27.0", "24A437"))
        try:
            rc, out, err = run(["check", "--json", other,
                                "--udid", "00008150-00000000AAAAAAAA"])
            check("a second supported device is accepted, marked non-default",
                  rc == target_gate.OK and "default=no" in out, f"rc={rc}")
            check("...and warns that data/beacons.log is a shared stream",
                  "NOT the default device" in err and "beacons.log" in err,
                  err.strip())
        finally:
            os.unlink(other)
        rc, out, err = run(["check", "--json", doc,
                            "--udid", "00008150-DEADBEEFDEADBEEF"])
        check("check by UDID refuses a device that is not attached",
              rc == target_gate.E_DEVICE, f"rc={rc}")

        empty = fixture()
        try:
            rc, out, err = run(["devices", "--json", empty])
            check("an empty inventory is reported as such, not as a crash",
                  rc == target_gate.E_DEVICE, f"rc={rc}")
        finally:
            os.unlink(empty)
    finally:
        os.unlink(doc)

    # ---- the default must stay the Air ----------------------------------
    check("DEFAULT_UDID is still the Air (the running sweep and NIGHT-SHIFT "
          "need no env)", target_gate.DEFAULT_UDID == AIR[0], target_gate.DEFAULT_UDID)
    check("the supported set the message quotes is offsets.py's, not a literal",
          target_gate.SUPPORTED_TXT == "/".join(offsets.SUPPORTED),
          target_gate.SUPPORTED_TXT)


def run_suite():
    run_tests()
    print()
    if FAILS:
        print(f"FAIL: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        return 1
    print("PASS: all checks passed")
    return 0


def test_suite():
    assert run_suite() == 0


if __name__ == "__main__":
    sys.exit(run_suite())
