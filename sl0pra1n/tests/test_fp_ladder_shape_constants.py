#!/usr/bin/env python3
"""Offline test for the Air 24A437 FP ladder constants.

Guards the development-only FP ladder planner script (not shipped in the
minimal release; this test skips when it is absent) against a wrong address or
shape-fingerprint constant.  The expected table below is copied from the
development-only 24A437 byte-confirm notes (rows I1/I2, R1/R2, F1..F10), the
FP-remainder notes (rows N1..N5: capture, capture sibling, maxX, converter,
intersects), and the FP L3 alternative notes (row N6: MinY); the blocked table
is the set of dependencies that are NOT byte-confirmed on 24A437 and
therefore must stop the ladder.

Checks:
  1. every confirmed hop in ADDR has the exact report slot/target/slotQ and
     code-qword fingerprints (including retcap's q5 low-word gate);
  2. every report row referenced by an ADDR entry is marked C;
  3. every non-byte-confirmed dependency is in BLOCK with conf UNCONFIRMED,
     stop true, and gateBlocked() returns ok:false / stops:true;
  4. STAGES carries L0..L4, no stage depends on a BLOCK entry (L3 now uses
     MinY + capture), and the one remaining BLOCK entry is unused;
  5. the top comment block lists the Guava-dependent steps L1..L4.

Run:  python3 tests/test_fp_ladder_shape_constants.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "research", "air-escalation", "planner",
                      "oe_fp_ladder.js")
N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


# Expected rows from the development-only 24A437 byte-confirm notes (status C).
EXPECTED_ADDR = {
    "invoke": {
        "rows": ["I1", "I2"], "slot": 0x1ebecba28, "target": 0x1abde7cd8,
        "slotQ": 0x801000002bde7cd8,
        "gate": [(0, 0xa9bd57f6d503237f)],
        "tail": None,
    },
    "retcap": {
        "rows": ["R1", "R2"], "slot": 0x1ef1affa8, "target": 0x1d2b7ed30,
        "slotQ": 0x8010000052b7ed30,
        "gate": [(0, 0xa9be4ff4d503237f),
                 (8, 0x910043fda9017bfd),
                 (0x10, 0xf9400808aa0003f3),
                 (0x18, 0xf9001260d63f091f),
                 (0x20, 0xa8c24ff4a9417bfd)],
        "tail": (0x28, 0xffffffff, 0xd65f0fff),
    },
    "renderbox": {
        "rows": ["F1", "F2"], "slot": 0x1ec66e630, "target": 0x1b312bdb0,
        "slotQ": 0x801000003312bdb0,
        "gate": [(0, 0xd10183ffd503237f), (0x24, 0xad0007e0ad410400)],
        "tail": None,
    },
    "xojit": {
        "rows": ["F3", "F4"], "slot": 0x2cfa6a4b8, "target": 0x2b8eff174,
        "slotQ": 0x8010000138eff174,
        "gate": [(0, 0xd100c3ffd503237f), (0x18, 0xad0007e0ad400440)],
        "tail": None,
    },
    "spotlight": {
        "rows": ["F5", "F6"], "slot": 0x1ef4cd5c8, "target": 0x1d71be198,
        "slotQ": 0x80300000571be198,
        "gate": [(0, 0xd101c3ffd503237f), (0x40, 0x3c8483e03dc01420)],
        "tail": None,
    },
    "webrtc": {
        "rows": ["F7", "F8"], "slot": 0x2d29060a8, "target": 0x2b700b150,
        "slotQ": 0x801000013700b150,
        "gate": [(0, 0xa9bc5ff8d503237f), (0x38, 0x52815c015283d540)],
        "tail": None,
    },
    "coregraphics": {
        "rows": ["F9", "F10"], "slot": 0x1e8fdc300, "target": 0x184052188,
        "slotQ": 0x8010000004052188,
        "gate": [(0, 0xd10103ffd503237f), (0x24, 0x540003ad7100043f)],
        "tail": None,
    },
    "capture": {
        "rows": ["N1"], "slot": 0x1e8bfbd38, "target": 0x1d4d4c034,
        "slotQ": 0x8010000054d4c034,
        "gate": [(0, 0xa9be4ff4d503237f),
                 (0x10, 0xfd000800aa0003f3),
                 (0x18, 0x1e602028fd401801)],
        "tail": None,
    },
    "capture_sib": {
        "rows": ["N2"], "slot": 0x1e8bfbd48, "target": 0x1d4d4c0b0,
        "slotQ": 0x8010000054d4c0b0,
        "gate": [(0, 0xa9be4ff4d503237f),
                 (0xc, 0x1e602008910043fd),
                 (0x1c, 0xfd401401fd000c00)],
        "tail": None,
    },
    "maxx": {
        "rows": ["N3"], "slot": 0x1e9047398, "target": 0x183c7ce88,
        "slotQ": 0x8010000003c7ce88,
        "gate": [(0, 0x540000641e602048), (0x28, 0xd65f03c01e622800)],
        "tail": None,
    },
    "miny": {
        "rows": ["N6"], "slot": 0x1e9047380, "target": 0x183c7cf18,
        "slotQ": 0x8010000003c7cf18,
        "gate": [(0, 0x540000641e602048), (0x28, 0xd65f03c04ea11c20)],
        "tail": None,
    },
    "converter": {
        "rows": ["N4"], "slot": 0x1e8592580, "target": 0x1a57c44a4,
        "slotQ": 0x80100000257c44a4,
        "gate": [(0, 0xb9401109f9401408), (0x48, 0xd65f03c09e660040)],
        "tail": None,
    },
    "intersects": {
        "rows": ["N5"], "slot": 0x27654c038, "target": 0x25650c600,
        "slotQ": 0x80100000d650c600,
        "gate": [(0, 0xd101c3ffd503237f), (0x18, 0xaa0203f4910183fd)],
        "tail": None,
    },
}

# Report rows referenced above are all status C in the 42-row table; N1..N5
# are the byte-confirmed rows of the development-only FP-remainder notes.
REPORT_ST = {
    "I1": "C", "I2": "C", "I3": "C", "I4": "C", "I5": "C", "I6": "C",
    "I7": "C", "I8": "C", "R1": "C", "R2": "C", "R3": "C", "R4": "C",
    "R5": "C", "R6": "C", "S1": "C", "S2": "C", "S3": "C", "S4": "C",
    "M1": "C", "M2": "C", "M3": "C", "M4": "C", "L1": "C", "L2": "C",
    "L3": "C", "L4": "C", "L5": "C", "L6": "C", "L7": "C", "L8": "C",
    "F1": "C", "F2": "C", "F3": "C", "F4": "C", "F5": "C", "F6": "C",
    "F7": "C", "F8": "C", "F9": "C", "F10": "C", "P1": "D", "P2": "D",
    "N1": "C", "N2": "C", "N3": "C", "N4": "C", "N5": "C", "N6": "C",
}

# Dependencies NOT byte-confirmed on 24A437 (development-only FP-remainder notes).
EXPECTED_BLOCK = {
    "hfa_callee": (None, None),
}

# No stage depends on a BLOCK entry any more; hfa_callee remains blocked but
# is not on L3's path (MinY + capture replaces the HFA callee + converter).
EXPECTED_BLOCKED_STAGES = {}

EXPECTED_STAGE_USES = {
    "L0": [],
    "L1": ["invoke", "xojit", "capture"],
    "L2": ["invoke", "xojit", "capture", "maxx"],
    "L3": ["invoke", "xojit", "capture", "miny"],
    "L4": ["invoke", "webrtc", "capture", "maxx"],
}


def match_brace(src, start, open_ch="{", close_ch="}"):
    depth = 0
    quote = None
    esc = False
    for j in range(start, len(src)):
        ch = src[j]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return j
    raise ValueError("unbalanced %s at %d" % (open_ch, start))


def table_body(src, name):
    m = re.search(r"var\s+%s\s*=\s*\{" % name, src)
    if m is None:
        raise ValueError("missing table %s" % name)
    start = src.index("{", m.start())
    end = match_brace(src, start)
    return src[start + 1:end]


def top_blocks(body):
    out = {}
    i = 0
    while i < len(body):
        m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\{", body[i:])
        if m is None:
            break
        name = m.group(1)
        start = i + m.end() - 1
        end = match_brace(body, start)
        out[name] = body[start + 1:end]
        i = end + 1
    return out


def scalar(body, key):
    m = re.search(r"\b%s\s*:\s*([^,\n}]+)" % key, body)
    return None if m is None else m.group(1).strip()


def num(text):
    text = text.strip()
    if text == "null":
        return None
    if text.endswith("n"):
        text = text[:-1]
    return int(text, 0)


def gates(body):
    m = re.search(r"\bgate\s*:\s*\[", body)
    if m is None:
        return []
    start = m.end() - 1
    end = match_brace(body, start, "[", "]")
    inner = body[start + 1:end]
    pairs = []
    for a, b in re.findall(r"\[\s*([^,\]]+?)\s*,\s*([^\]]+?)\s*\]", inner):
        pairs.append((num(a), num(b)))
    return pairs


def parse_addr(src):
    out = {}
    for name, body in top_blocks(table_body(src, "ADDR")).items():
        tail = None
        ta, tm, tq = scalar(body, "tailAt"), scalar(body, "tailMask"), scalar(body, "tailQ")
        if ta is not None:
            tail = (num(ta), num(tm), num(tq))
        out[name] = {
            "slot": num(scalar(body, "slot")),
            "target": num(scalar(body, "target")),
            "conf": scalar(body, "conf").strip('"'),
            "slotQ": num(scalar(body, "slotQ")),
            "gate": gates(body),
            "tail": tail,
        }
    return out


def parse_block(src):
    out = {}
    for name, body in top_blocks(table_body(src, "BLOCK")).items():
        out[name] = {
            "slot": num(scalar(body, "slot")),
            "target": num(scalar(body, "target")),
            "conf": scalar(body, "conf").strip('"'),
            "stop": scalar(body, "stop") == "true",
        }
    return out


def parse_stages(src):
    out = {}
    for m in re.finditer(r'\{\s*id:\s*"(L\d)"(.*?)\}', src, re.S):
        sid, rest = m.group(1), m.group(2)
        um = re.search(r"uses:\s*\[([^\]]*)\]", rest, re.S)
        uses = re.findall(r'"([^"]+)"', um.group(1)) if um else []
        out[sid] = uses
    return out


def main():
    if not os.path.exists(SCRIPT):
        print("SKIP  FP ladder shape test (research planner script not shipped)")
        return
    src = open(SCRIPT).read()
    addr = parse_addr(src)
    block = parse_block(src)

    ok(set(addr) == set(EXPECTED_ADDR),
       "ADDR keys match the byte-confirmed table (%d hops)" % len(EXPECTED_ADDR))
    for name, exp in EXPECTED_ADDR.items():
        got = addr[name]
        ok(got["slot"] == exp["slot"], "%s: slot == %s" % (name, hex(exp["slot"])))
        ok(got["target"] == exp["target"],
           "%s: target == %s" % (name, hex(exp["target"])))
        ok(got["slotQ"] == exp["slotQ"],
           "%s: report slot qword == %s" % (name, hex(exp["slotQ"])))
        ok(got["gate"] == exp["gate"], "%s: code fingerprints" % name)
        ok(got["tail"] == exp["tail"], "%s: retcap tail gate" % name)
        ok(got["conf"] == "CONFIRMED", "%s: conf CONFIRMED" % name)
        ok(all(REPORT_ST[r] == "C" for r in exp["rows"]),
           "%s: report rows %s are status C" % (name, ",".join(exp["rows"])))

    ok(set(block) == set(EXPECTED_BLOCK),
       "BLOCK keys are the non-byte-confirmed dependencies (%d)" % len(EXPECTED_BLOCK))
    for name, (slot, target) in EXPECTED_BLOCK.items():
        got = block[name]
        ok(got["slot"] == slot and got["target"] == target,
           "%s: blocked 24A446 address recorded" % name)
        ok(got["conf"] != "CONFIRMED", "%s: not marked CONFIRMED" % name)
        ok(got["stop"] is True, "%s: gate stops the ladder" % name)
    ok(re.search(r"function\s+gateBlocked[\s\S]*?ok:\s*false[\s\S]*?stops:\s*true",
                 src) is not None,
       "gateBlocked returns ok:false and stops:true")

    stages = parse_stages(src)
    ok(set(stages) == {"L0", "L1", "L2", "L3", "L4"},
       "STAGES parses L0..L4")
    for sid, uses in EXPECTED_STAGE_USES.items():
        ok(stages.get(sid) == uses, "%s: uses list" % sid)
        if sid in EXPECTED_BLOCKED_STAGES:
            ok(EXPECTED_BLOCKED_STAGES[sid] in uses,
               "%s: still depends on a fail-closed BLOCK gate" % sid)
        else:
            ok(not any(u in EXPECTED_BLOCK for u in uses),
               "%s: no BLOCK dependency (fully gated)" % sid)

    head = src[:src.find("*/")]
    ok("GUAVA-DEPENDENT STEPS" in head, "top comment has Guava-dependent block")
    for sid in ("L1", "L2", "L3", "L4"):
        ok(sid in head, "top comment lists %s as Guava-dependent" % sid)

    # the want values are derived from the placed doubles, never passed in
    ok("l2want" not in src and "l3want" not in src and "l4want" not in src,
       "no hand-passed want options (want is computed from the bits)")
    for fn in ("frombits", "tobits", "rectd"):
        ok(re.search(r"function\s+%s\b" % fn, src) is not None,
           "%s helper present" % fn)
    ok(src.count("rect-negative") >= 3,
       "L2/L3/L4 refuse a rect with negative width or height")
    ok("0x1e6an" in src and "0x720n" in src,
       "L4 reads the setter's delivered copy at [P+0x20]+0x1e62")
    ok(re.search(r"stage\(\"L4\", \[\"invoke\", \"webrtc\", \"capture\", \"maxx\"\]",
                 src) is not None,
       "L4 is the 8-double setter + maxX + capture step")

    print("all %d checks passed" % N[0])


if __name__ == "__main__":
    main()
