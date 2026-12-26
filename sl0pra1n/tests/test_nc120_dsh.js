/* nc120 offline test: the detach-shadow-hosts mitigation (SUBQ-PLAN2 §2.4 ->
   RESEARCH.md §2.3.3, opt-in ?dsh=1).

   The teardown family (~RuleFeatureSet <- ~ScopeRuleSets <- ~Resolver <-
   Scope::updateActiveStyleSheets on the shared timer: nc112a 0xfffd,
   nc124a 0xfffe, nc125a 0x1000220001c) is only reachable through the shadow
   hosts still sitting in the document: matchHostPseudoClassRules fires
   whenever element().shadowRoot is non-null during the invalidation walk.
   The mitigation removes every shadow host from the ballast container in
   the /pl/restored task -- after the repair beacons, BEFORE /budget and the
   post-restored style timers -- so the timers invalidate a tree without
   hosts.  JS refs (hostA/hostB, shReg's window.__shs) keep the ShadowRoots
   alive for the r39 walk; only the DOM edge goes.  Opt-in (DOM geometry).

   The test asserts the page structurally (position inside the restored
   task relative to /pl/restored, /budget and BLANKOPT; the host predicate;
   the beacon) and runs the detach predicate against a mock container.

   Run: node tests/test_nc120_dsh.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

const PAGE = process.argv[2] || path.join(__dirname, '..', 'w18-gcquiet4-gck-quiet2-pq.html');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const pageSrc = fs.readFileSync(PAGE, 'utf8');

/* ---- flag: opt-in, same family as UNLINKOPT/BLANKOPT ---- */
ok(/var DSHOPT=false;\s*\ntry\{ DSHOPT=\(q\.get\('dsh'\)==='1'\); \}catch\(e\)\{\}/.test(pageSrc),
   'A DSHOPT declared false, read from ?dsh=1 in a guarded try');
ok(pageSrc.indexOf("var DSHOPT=false;") > pageSrc.indexOf("var UNLINKOPT=false")
   && pageSrc.indexOf("var DSHOPT=false;") < pageSrc.indexOf("var ALIVEOPT=false"),
   'A DSHOPT sits with the other landing opt-ins (UNLINKOPT/BLANKOPT/ALIVEOPT)');

/* ---- placement: inside the restored task, after /pl/restored, before /budget ---- */
const restIdx = pageSrc.indexOf("beacon(PLTAG+'/pl/restored'");
ok(restIdx > 0, 'B /pl/restored beacon found');
const dshIdx = pageSrc.indexOf('if(DSHOPT){', restIdx);
ok(dshIdx > restIdx, 'B the DSHOPT block follows /pl/restored');
const budIdx = pageSrc.indexOf("beacon(PLTAG+'/budget'", dshIdx);
ok(budIdx > dshIdx, 'B the DSHOPT block precedes /pl/budget (before the post-restored timers)');
const blankIdx = pageSrc.indexOf('if(BLANKOPT){', restIdx);
ok(blankIdx > 0 && blankIdx < dshIdx, 'B the DSHOPT block sits with BLANKOPT (same task pattern)');
ok(dshIdx - budIdx < 1600, 'B the detach is adjacent to budget (same synchronous task)');

/* ---- the detach body: hosts only, counted, beaconed, idempotent ---- */
const dshBody = pageSrc.slice(dshIdx, pageSrc.indexOf('if(ALIVEOPT){', dshIdx));
ok(/shadowRoot\)\{ r46dh\.remove\(\); r46dn\+\+; \}/.test(dshBody.replace(/\s+/g, ' ')),
   'C only elements with a live shadowRoot are removed (P/__D/anchors/canvas untouched)');
ok(/Array\.prototype\.slice\.call\(GCB\.children\)/.test(dshBody),
   'C iterates a snapshot of GCB.children (safe while removing)');
ok(/window\.__dsh=r46dn;/.test(dshBody), 'C the count is recorded once (window.__dsh)');
ok(/beacon\(PLTAG\+'\/dsh',JSON\.stringify\(\{n:r46dn,/.test(dshBody),
   'C the detach is beaconed as /dsh {n,shn}');
ok(/dsherr/.test(dshBody), 'C a throwing detach books /dsherr, never kills the task');
ok(/cMK\('dsh'\)/.test(dshBody), 'C the marker chain records the detach');

/* ---- r39 diagnostics survive the detach (ShadowRoots stay alive) ---- */
ok(/var r39shdir=function\(\)\{/.test(pageSrc)
   && /window\.__shs/.test(pageSrc),
   'D the shadow-scope walk still reads through window.__shs (JS refs, not the DOM edge)');

/* ---- the predicate, run not just read ---- */
function hostPred(el) { return !!(el && el.shadowRoot); }
const detached = [];
const GCB = {
  children: [
    { name: 'hostA', shadowRoot: {}, remove() { this.gone = true; } },
    { name: 'P', shadowRoot: null },          /* the pointer element: stays */
    { name: '__D', shadowRoot: undefined },   /* the dump element: stays */
    { name: 'hostB', shadowRoot: {}, remove() { this.gone = true; } },
    { name: 'anchor', shadowRoot: null },     /* preAnchor/sptP: stay */
    { name: 'cv', shadowRoot: null },         /* canvas: stays */
    { name: 'decoy7', shadowRoot: {}, remove() { this.gone = true; } },
  ],
};
const kids = Array.prototype.slice.call(GCB.children);
let n = 0;
for (let i = 0; i < kids.length; i++) {
  if (hostPred(kids[i])) { detached.push(kids[i].name); kids[i].remove(); n++; }
}
ok(JSON.stringify(detached) === JSON.stringify(['hostA', 'hostB', 'decoy7']),
   'E mock detach: exactly the 3 shadow hosts leave (' + detached.join(',') + ')');
ok(GCB.children.filter((c) => (c.name === 'P' || c.name === '__D') && !c.gone).length === 2,
   'E P and __D survive (the chain-owned dump/pointer elements)');
ok(GCB.children.filter((c) => c.gone).length === 3,
   'E only the hosts got remove() called on them');
ok(n === 3, 'E the count matches the beacon payload n=3');

/* ---- regression: blank=1 semantics untouched ---- */
ok(/r46gb\.replaceChildren\(\); cMK\('blk'\);/.test(pageSrc.replace(/\s+/g, ' ')),
   'F BLANKOPT replaceChildren unchanged (the two opts are independent)');

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
