#!/usr/bin/env python3
"""Offline tests for the A1 pre-hide status view -- no device, no browser.

    python3 tests/test_w18_status_view.py

A1 of RESEARCH.md §1.7.1: the page's EXISTING #result becomes
a readable status area (one big first line) and a `stage()` helper writes one
status line at the existing pre-hide boundaries, the last one saying the
screen is about to blank.  The rules this file enforces, all statically or in
node against stubs:

  1. syntax: every inline <script> of the page still parses (check-page-js);
  2. CSS: #result is restyled IN PLACE (bigger font, padding, pre-wrap) with a
     ::first-line rule, the iframe.aim geometry is untouched, and no new
     element/id appears in the body markup -- the /cv attestation's 3 body
     element children and the parse-time DOM are unchanged;
  3. the helper: stage() is ISOND-guarded (a post-free call is a bare
     return), prepends "== stage ==" so the newest line is the styled first
     line, sets document.title, and never throws (missing/throwing element);
  4. call sites: exactly the ten pre-hide boundaries -- /build, /pool
     (wide and legacy pool loops), /pooldone (wide and legacy), /warmed
     (wide and legacy prewarm), aim start, /spawn<N> (guarded `if(!hand)`,
     so the one post-quiesce release spawn writes nothing) and the final
     "screen blanks now" line immediately before cMKq('quiesce_pre');
  5. no other document.title writer exists in the page.
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PAGE = os.path.join(ROOT, "w18-gcquiet4-gck-quiet2-pq.html")
N = [0]


def ok(cond, what):
    N[0] += 1
    if not cond:
        print("FAIL %s" % what)
        sys.exit(1)
    print("PASS %s" % what)


# The node harness: stage() is extracted VERBATIM from the page (the same
# discipline as native-call/test_ui.py's PAGE_JS) and run against a stub
# document, so the tested code is the page's, not a copy.
NODE = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[2], "utf8");
var ISOND = false;
let touches = 0;
const el = {
  _t: "old log line\n",
  get textContent() { return this._t; },
  set textContent(v) { touches++; this._t = String(v); }
};
const document = {
  title: "",
  getElementById: function (id) {
    if (MODE === "null") return null;
    if (MODE === "throw") throw new Error("no dom");
    return (id === "result") ? el : null;
  }
};
var MODE = process.argv[3] || "el";
const out = {};
/* the extraction is asserted on the Python side first */
eval(src);
/* 1. visible path: prepend + title */
stage("pool 0/256");
out.first = el.textContent.split("\n")[0];
out.rest = el.textContent.split("\n").slice(1).join("\n");
out.title = document.title;
out.touches = touches;
/* 2. newest stage stays on the styled first line */
stage("releasing -- screen blanks now");
out.newest_first = el.textContent.split("\n")[0];
out.touches_before_isond = touches;
/* 3. ISOND: a bare return -- no DOM write, no title write, no throw */
ISOND = true;
const before = el.textContent, tbefore = document.title;
stage("must not appear");
out.isond_same = (el.textContent === before && document.title === tbefore);
out.isond_touches = touches;
/* 4. missing element / throwing getter: swallowed */
ISOND = false; MODE = "null";
out.null_ok = true; try { stage("x"); } catch (e) { out.null_ok = false; }
MODE = "throw";
out.throw_ok = true; try { stage("y"); } catch (e) { out.throw_ok = false; }
process.stdout.write(JSON.stringify(out));
"""


def main():
    html = open(PAGE, encoding="utf-8").read()

    # ---- 1. every inline block still parses -------------------------------
    checker = os.path.join(ROOT, "check-page-js.py")
    if os.path.exists(checker):
        p = subprocess.run([sys.executable, checker, PAGE],
                           capture_output=True, text=True)
        ok(p.returncode == 0 and "FAIL" not in p.stdout,
           "syntax: every inline <script> of the page parses")
    else:
        print("SKIP  syntax check (check-page-js.py not shipped)")

    # ---- 2. the CSS: restyle in place, nothing structural ------------------
    ok("#result{font:16px/1.25 ui-monospace,Menlo,monospace;padding:14px "
       "16px;white-space:pre-wrap}" in html,
       "css: #result is bigger, padded, pre-wrap (still one style block)")
    ok("#result::first-line{font-size:34px;font-weight:700}" in html,
       "css: the newest stage line is the 34px bold ::first-line")
    ok("iframe.aim{position:fixed;left:-4000px;top:0;width:2px;height:2px;"
       "border:0}" in html,
       "css: the aim iframe geometry is byte-identical")
    ok('<body><pre id="result"></pre><div id="gc-frames"></div>'
       '<div id="gc-ballast"' in html,
       "markup: body still opens with the same 3 element children "
       "(#result, #gc-frames, #gc-ballast) -- the /cv attestation is intact")
    pre_script = html.split("<body>", 1)[1].split("<script", 1)[0]
    ok(len(re.findall(r"<(?:pre|div)\b", pre_script)) == 3
       and "id=\"result\"" in pre_script,
       "markup: the body's pre-script element children are exactly 3 "
       "(pre#result, #gc-frames, #gc-ballast)")

    # ---- 3. the helper ------------------------------------------------------
    ok("function stage(s){ if(ISOND) return;" in html,
       "helper: stage() is defined with the ISOND guard first")
    m = re.search(r"^function stage\(s\)\{.*?\n\}", html, re.S | re.M)
    ok(m is not None, "helper: stage() extracted verbatim from the page")
    src = m.group(0)
    ok('el.textContent = "== "+s+" ==\\n" + el.textContent' in src,
       "helper: the status line is PREPENDED (newest on the ::first-line row)")
    ok('document.title = "w18 " + s;' in src,
       "helper: the A4 title marker rides along")
    ok(src.count("catch") >= 1,
       "helper: every DOM touch is inside try/catch (never throws)")

    tmp = tempfile.mkdtemp(prefix="w18stage-")
    try:
        js = os.path.join(tmp, "stage.js")
        srcjs = os.path.join(tmp, "stage-src.js")
        with open(js, "w", encoding="utf-8") as fh:
            fh.write(NODE)
        with open(srcjs, "w", encoding="utf-8") as fh:
            fh.write(src + "\n")       # the verbatim extraction, nothing else
        p = subprocess.run(["node", js, srcjs, "el"], capture_output=True,
                           text=True)
        ok(p.returncode == 0, "helper: runs in node (verbatim page code)")
        r = __import__("json").loads(p.stdout)
        ok(r["first"] == "== pool 0/256 ==" and
           r["rest"].startswith("old log line"),
           "helper: prepends '== stage ==' above the old log")
        ok(r["title"] == "w18 pool 0/256",
           "helper: sets document.title once per call")
        ok(r["newest_first"] == "== releasing -- screen blanks now ==",
           "helper: the second call is the new first line")
        ok(r["isond_same"] is True and
           r["isond_touches"] == r["touches_before_isond"],
           "helper: ISOND=true is a bare return -- no DOM write, no title")
        ok(r["null_ok"] is True and r["throw_ok"] is True,
           "helper: a missing or throwing element never propagates")
    finally:
        __import__("shutil").rmtree(tmp, ignore_errors=True)

    # ---- 4. the call sites: the ten boundaries, nothing else --------------
    sites = re.findall(r"\bstage\((.*)\);", html)
    ok(len(sites) == 10,
       "call sites: exactly 10 stage() calls (%s)" % sites)
    ok(any("build ok -- pool decode next" in s for s in sites),
       "call sites: the load handler's /build boundary")
    ok(any("pool '+b+'/256" in s for s in sites),
       "call sites: the /pool heartbeat boundary (bucket of 256)")
    ok(any("pool '+(c+1)+'/'+WN" in s for s in sites),
       "call sites: the wide /pool heartbeat boundary")
    ok(sum("pool decode done" in s for s in sites) == 2,
       "call sites: the /pooldone boundary (wide + legacy)")
    ok(sum("warm done -- aim chain next" in s for s in sites) == 2,
       "call sites: the /warmed boundary (wide + legacy)")
    ok(any("aim chain start" in s for s in sites),
       "call sites: the aimChain start boundary")
    ok(any("aim spawn" in s for s in sites),
       "call sites: the /spawn<N> boundary")
    ok(any("screen blanks now" in s for s in sites),
       "call sites: the final 'blanks now' line")
    # the spawn call is post-beacon (payload timing) and hand-gated
    ok(re.search(r"beacon\(RUNID\+'/spawn'\+idx, 'spray='\+spray\);\s*\n"
                 r"\s*/\* A1:.*?\*/\s*\n\s*if\(!hand\) stage\(", html, re.S)
       is not None,
       "call sites: the spawn status write is after the /spawn beacon and "
       "gated on !hand (the post-quiesce release spawn writes nothing)")
    # the last visible line is immediately before the quiesce marker
    ok(re.search(r"stage\('releasing -- screen blanks now[^']*'\);\s*\n"
                 r"\s*cMKq\('quiesce_pre'\);", html) is not None,
       "call sites: the final status line is immediately before "
       "cMKq('quiesce_pre') -- the style it dirties is paid inside "
       "isoQuiesce()'s flush, with R still live")
    # and nothing writes a status after the hide: no stage() call sits in the
    # post-quiesce window (between the quiesce marker and isoHandoff)
    q = html.find("cMKq('quiesce_pre');")
    h = html.find("function isoHandoff(w)")
    window_src = html[q:h]
    ok("stage(" not in window_src,
       "call sites: no stage() call exists in the quiesce..handoff window "
       "(text updates only before the hide)")

    # ---- 5. document.title has exactly one writer -------------------------
    ok(html.count("document.title =") == 1,
       "title: stage() is the page's only document.title writer")

    print("ALL PASS (%d checks)" % N[0])


if __name__ == "__main__":
    main()
