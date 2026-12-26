/* nc121 offline test: the rc4 rows' terminator fix (SUBQ-STATFAIL Q1 -> Q4).

   BUG (SUBQ-STATFAIL Q1, CONFIRMED on Air nc120a/nc112a/nc105a and Guava
   gqnc118): a direct-mode row planted the path with `V(u+0x8n,0x0n)` for an
   8-byte path, and the NEXT arm write `V(u+0x10n,arg1)` retargets V's
   butterfly to u+0x10 -- so JSC's IndexingHeader for that store is the qword
   at u+8, and putByIndex GROWS it: publicLength := index+1 = 1, i.e. the
   low byte of u+8 became 0x01.  "/tmp/afr" reached the syscall as
   "/tmp/afr\x01" (beacon `rc4_op:2:/tmp/afr%01:1c:`).

   FIX under test (Q4):
     1. a <=8-byte path plants a NONZERO terminator qword whose low byte is
        0 (0x100): the string still ends at u+8's first byte, and
        publicLength 0x100 > index 0 keeps the low 32 bits;
     2. x1 (u+0x10) is planted BEFORE the path qwords (u+0x0/u+0x8), so the
        grow lands on the UText's own providerProperties qword, never on the
        path bytes -- this also protects >8-byte paths (/etc/hosts);
     3. every direct-mode row gates post-arm, PRE-trigger, that both path
        qwords read back exactly (`e:'term'`), and reports the full ut+8
        qword post-trigger as the `t8` verdict field.

   PATHS under test: rc4_ls0/rc4_ls1 are now READ-ONLY
   _stat64("/etc/hosts", B) -- the file exists and is read-allowed in the
   WebContent sandbox (SUBQ-STATFAIL Q3), so CH=1 with real mode/size/times
   is the expected verdict on BOTH rows.  rc4_op keeps _open("/tmp/afr") --
   /etc/hosts is never opened -- and its reported cnt is relabelled
   chunkOffset/cOff: site N discards the callee return, so ut+0x28 there is
   the walk counter, NEVER an fd (SUBQ-STATFAIL Q2).

   The test parses the GENERATED nc-native.js structurally: each row's exact
   rendered source is extracted from the ROWS array literal with a
   string-aware bracket scanner, and META is JSON.parse'd -- nothing is
   assumed about field counts by hand.

   Run: node tests/test_nc121_term.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const NC = process.argv[2] || path.join(__dirname, '..', 'nc-native.js');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const src = fs.readFileSync(NC, 'utf8');

/* ---- extract a row's exact rendered source from the ROWS literal --------
   Rows are `["tag",function(){return ROW;}]`; scan ROW with a bracket
   stack, skipping quoted strings, and stop at the `;` that closes the
   return (the stack is empty there, so the scanner is brace-exact). */
function rowSrc(tag) {
  const key = '["' + tag + '",function(){return ';
  const at = src.indexOf(key);
  if (at < 0) return null;
  let i = at + key.length;
  const start = i, stack = [];
  const open = { '(': ')', '[': ']', '{': '}' };
  while (i < src.length) {
    const c = src[i];
    if (c === "'" || c === '"') {
      const q = c;
      i++;
      while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; }
      i++;
      continue;
    }
    if (open[c]) { stack.push(open[c]); i++; continue; }
    if (stack.length && c === stack[stack.length - 1]) { stack.pop(); i++; continue; }
    if (!stack.length && c === ';') break;
    i++;
  }
  return src.slice(start, i);
}

/* ---- load the glue at parse time (no beacon, no DOM) ------------------- */
const sandbox = { window: { location: { search: '' } },
                  setTimeout: () => {}, console };
sandbox.window.window = sandbox.window;
vm.createContext(sandbox);
vm.runInContext(src, sandbox, { filename: NC });
const loaded = sandbox.window.__nc && sandbox.window.__nc.rows;

/* ---- A. no zero terminator qword anywhere ------------------------------ */
ok(!src.includes('V(u+0x8n,0x0n)'),
   'A no row plants V(u+8,0) -- the old clobbered terminator is gone');
ok(src.includes('V(u+0x8n,0x100n)'),
   'A the 8-byte path plants the 0x100 terminator qword (low byte 0)');

/* ---- B. per-row: x1 first, the term gate pre-trigger, t8 reported ------ */
const DIRECT = ['rc4_ls0', 'rc4_op', 'rc4_ls1'];
const HOST_HEAD = '0x736f682f6374652f';   // "/etc/hos"
const HOST_TAIL = '0x7374';               // "ts" + NULs
const AFR_HEAD = '0x7266612f706d742f';    // "/tmp/afr"
for (const tag of DIRECT) {
  const js = rowSrc(tag);
  ok(js != null && js.length > 0, 'B row ' + tag + ' extracted (' +
     (js ? js.length : 0) + ' B)');
  if (!js) continue;
  ok(js.length <= 2048, 'B row ' + tag + ' fits the 2048-byte cap (' + js.length + ')');
  ok(js.includes('V(u+0x10n,') &&
     js.indexOf('V(u+0x10n,') < js.indexOf('V(u+0x8n,'),
     'B ' + tag + ' plants x1 (u+0x10) BEFORE the path qword u+0x8');
  ok(js.includes("return J({e:'term'})"),
     'B ' + tag + ' aborts pre-trigger unless the path qwords read back');
  ok(js.indexOf("e:'term'") < js.indexOf('it.next()'),
     'B ' + tag + ' gates the terminator BEFORE the trigger fires');
  ok(js.indexOf('gq(R(u+8n))') > js.indexOf('it.next()'),
     'B ' + tag + ' reports the full ut+8 qword post-trigger (t8)');
}

/* ---- C. the paths: stat rows read /etc/hosts, the open row keeps /tmp/afr */
for (const tag of ['rc4_ls0', 'rc4_ls1']) {
  const js = rowSrc(tag) || '';
  ok(js.includes('V(u+0x0n,' + HOST_HEAD + 'n)') &&
     js.includes('V(u+0x8n,' + HOST_TAIL + 'n)'),
     'C ' + tag + ' stats /etc/hosts (head ' + HOST_HEAD + ', tail ' + HOST_TAIL + ')');
  ok(!js.includes('V(u+0x0n,' + AFR_HEAD + 'n)'),
     'C ' + tag + ' no longer plants the /tmp/afr path');
  ok(js.includes('R(u+8n)!==(' + HOST_TAIL + 'n)'),
     'C ' + tag + ' gates the /etc/hosts terminator qword');
}
{
  const js = rowSrc('rc4_op') || '';
  ok(js.includes('V(u+0x0n,' + AFR_HEAD + 'n)') &&
     js.includes('V(u+0x8n,0x100n)'),
     'C rc4_op keeps the /tmp/afr marker plant (terminator 0x100)');
  ok(js.includes('R(u+8n)!==(0x100n)'),
     'C rc4_op gates the 0x100 terminator qword');
}

/* ---- D. the row metadata (META) ---------------------------------------- */
{
  const at = src.indexOf('var META = ');
  ok(at > 0, 'D META is present');
  const end = src.indexOf(';\n', at);
  let meta = null;
  try { meta = JSON.parse(src.slice(at + 'var META = '.length, end)); }
  catch (e) { ok(false, 'D META parses as JSON: ' + e); }
  if (meta) {
    ok(Array.isArray(meta.rows) && meta.rows.length === 23,
       'D META lists all 23 rows (5 proven + 4 id + 2 hs + cw + 2 ur + ' +
        '5 ac + 4 sr6)');
    const byTag = {};
    for (const r of meta.rows) byTag[r.tag] = r;
    ok(byTag.rc4_ls0 && byTag.rc4_ls0.path === '/etc/hosts' &&
       byTag.rc4_ls1 && byTag.rc4_ls1.path === '/etc/hosts',
       'D both stat rows carry path /etc/hosts');
    ok(byTag.rc4_op && byTag.rc4_op.path === '/tmp/afr',
       'D the open row carries path /tmp/afr');
    ok(byTag.rc4_op && JSON.stringify(byTag.rc4_op.dec) ===
       JSON.stringify([['cnt', 'cOff']]),
       'D the open row decodes cnt as cOff (chunkOffset), not fd');
    ok(byTag.rc4_ls0 && byTag.rc4_ls0.call.indexOf('/tmp/afr') < 0 &&
       byTag.rc4_ls1 && byTag.rc4_ls1.call.indexOf('/tmp/afr') < 0,
       'D no stale /tmp/afr expectation in the stat rows');
    ok(byTag.rc4_ls0 && byTag.rc4_ls0.call.indexOf('/etc/hosts') >= 0,
       'D the stat rows say /etc/hosts');
    for (const tag of DIRECT) {
      const f = byTag[tag] && byTag[tag].fields;
      ok(Array.isArray(f) && f.some((p) => p[0] === 't8' && p[1] === 'h'),
         'D ' + tag + ' fields include t8 (h) -- matches the verdict');
    }
  }
}

/* ---- E. the file loads, and the parsed rows agree with the extract ----- */
ok(loaded && loaded.length === 23, 'E the glue loads and installs 23 rows');
if (loaded) {
  ok(loaded.map((r) => r[0]).join(',') ===
     'st,rc4_ls0,rc4_op,rc4_ls1,euid,id_e2,id_u,id_g,id_eg,hs1,hs2,cw,ur1,' +
     'ur2,ac_cf,ac_cfd,acw_hw,acw_hx,acw_tw,ls1,rd1,ms1,rn1',
     'E row order st -> rc4_ls0 -> rc4_op -> rc4_ls1 -> euid -> id_* -> ' +
     'hs/cw/ur -> ac -> sr6');
  const euidSrc = loaded[4][1].toString();
  ok(!euidSrc.includes("e:'term'"),
     'E the containing row (euid) has no terminator gate: it plants no path');
  const stSrc = loaded[0][1].toString();
  ok(!stSrc.includes("e:'term'"),
     'E the read-only slot probe (st) has no terminator gate');
  /* the identity rows are the euid row with the callee swapped: no path
     plant either, and each gates its own DERIVED cell */
  for (const [i, tag] of [[5, 'id_e2'], [6, 'id_u'], [7, 'id_g'], [8, 'id_eg']]) {
    const s = loaded[i][1].toString();
    ok(!s.includes("e:'term'"), 'E ' + tag + ' plants no path (no term gate)');
    ok(s.includes('0x271421d'), 'E ' + tag + ' gates a containermanager cell');
  }
}

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
