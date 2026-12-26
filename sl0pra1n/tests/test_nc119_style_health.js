/* nc119 offline test: shadow-scope health diagnostics (SUBQ-PLAN2 §2 S1/S2).

   nc124a died at fault 0xfffe in
     Style::RuleFeatureSet::~RuleFeatureSet <- ~ScopeRuleSets <- ~Resolver
     <- Scope::updateActiveStyleSheets  (shared timer)
   -- the nc112a twin (0xfffd).  Both died in the SHADOW scopes' Resolver
   teardown, but /rep1s carried only res/rxa for shadow scopes: no
   r39rhealth fields, so neither death left a stale/corrupt verdict.  The
   patch makes every shadow scope record carry the health fields and rolls
   the counts up into /rep2d:

     S1  r39rhealth(res,one) for EVERY scope in r39shdir (was: document
         scopes only, page:3940/3986).  In-window fast path only (r39rd --
         rs<XA||rs>=XA+4GiB short-circuits to rsn=1 before any 0xa8/0xb0
         deref), 0 pool pops, no writes.
     S2  o.hx counters {n,hi,z,rsn,first} on the r39shdir result; z>0
         (inline false with size<=1) is the one-boot stale-RuleSet proof.
     /rep2d  hx + rd (rd = XA-r39R; the nc112a measured relation was
         XA-R=0x150 exactly).

   The test asserts the page structurally (the page is the contract: the
   exact statements, their guards and their position inside r39shdir) and
   runs r39rhealth's shape against a mock to confirm the read pattern is
   pool-free and the S2 classification is right.

   Run: node tests/test_nc119_style_health.js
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

/* ---- the S1 call: r39rhealth on every shadow scope record ---- */
const oneIdx = pageSrc.indexOf('var one={e:e,sr:r39hz(srn),sc:r39hz(sc),ok:ok,');
ok(oneIdx > 0, 'A the shadow one{} literal found');
const s1Idx = pageSrc.indexOf('try{ r39rhealth(res,one); }catch(e){}');
ok(s1Idx > oneIdx, 'A S1: r39rhealth(res,one) right after the one literal');
ok(s1Idx - oneIdx < 1200, 'A S1 sits adjacent to the one literal (same scope, before ok block)');
const okBlock = pageSrc.indexOf('if(ok===1){ o.fnd++;', s1Idx);
ok(okBlock > s1Idx, 'A S1 precedes the ok/fnd block (fields exist before use)');

/* ---- the read pattern: r39rhealth is the in-window fast path, no writes ---- */
const rhIdx = pageSrc.indexOf('var r39rhealth=function(res,o){');
ok(rhIdx > 0 && rhIdx < oneIdx, 'B r39rhealth is defined before its use');
const rhBody = pageSrc.slice(rhIdx, pageSrc.indexOf('};', rhIdx));
ok(!/write64|write64Any|W\(|r39wr|ww\(/.test(rhBody), 'B r39rhealth performs no writes (read-only)');
ok(/rs<XA \|\| rs>=XA\+0x100000000n/.test(rhBody.replace(/\s+/g, ' ')),
   'B the out-of-window guard short-circuits before the 0xa8/0xb0 derefs (0 pool pops)');
ok(/r39rd\(res\+0x20n\)/.test(rhBody) && /r39rd\(rs\+0xa8n\)/.test(rhBody)
   && /r39rd\(rs\+0xb0n\)/.test(rhBody),
   'B health reads: RuleSet at res+0x20, buf at rs+0xa8, size at rs+0xb0');
ok(/o\.hi=\(buf!==null&&buf===rs\+0xb8n\)\?1:0/.test(rhBody.replace(/\s+/g, ' ')),
   'B hi = (buf === rs+0xb8): the inline-buffer predicate');

/* ---- S2: hx counters on the r39shdir result ---- */
const initIdx = pageSrc.indexOf('hx:{n:0,hi:0,z:0,rsn:0,first:null}');
ok(initIdx > 0 && initIdx < oneIdx, 'C hx:{n,hi,z,rsn,first} initialized on the r39shdir o{}');
const s2Idx = pageSrc.indexOf('else if(one.hi===0&&(one.szn===0||one.szn===1)){ o.hx.z++;');
ok(s2Idx > s1Idx, 'C S2 counter block follows S1');
ok(/o\.hx\.n\+\+/.test(pageSrc.slice(s2Idx, s2Idx + 300)), 'C every scope counts (o.hx.n++)');
ok(/o\.hx\.first=\{rs:one\.rs,buf:one\.buf,szn:one\.szn\}/.test(pageSrc),
   'C the first stale sample is kept verbatim (rs/buf/szn)');

/* ---- /rep2d rides hx + rd ---- */
const rep2 = pageSrc.indexOf("beacon(PLTAG+'/rep2d',JSON.stringify({");
ok(rep2 > 0, 'D /rep2d beacon found');
const rep2Body = pageSrc.slice(rep2, pageSrc.indexOf('}catch(e){}', rep2));
ok(/hx:\(r39shdo\?r39shdo\.hx:null\)/.test(rep2Body), 'D /rep2d books hx (null-safe when the walk did not run)');
ok(/rd:\(\(r39R!==null&&typeof XA===.bigint.\)\?r39hz\(XA-r39R\):null\)/.test(rep2Body),
   'D /rep2d books rd = XA-r39R (typeof guard, null otherwise)');

/* ---- S2 classification semantics, run not just read ----
   Extract r39rhealth verbatim and classify the three shapes: */
const grab = (name, src) => {
  const start = src.indexOf('var ' + name + '=function(');
  let depth = 0, i = src.indexOf('{', start);
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return src.slice(start, i + 1).replace(/^var \w+=/, 'var ' + name + '='); }
  }
  throw new Error('unterminated ' + name);
};
const HEXv = (v) => (v === null || v === undefined) ? null : '0x' + v.toString(16);
const low = (v) => Number(v & 0xffffffffn);

/* C1/C2/C3: r39rhealth(res,o) treats res as the SCOPE -- the RuleSet is the
   qword at scope+0x20; buf/size live at rs+0xa8/0xb0.  The mock memory is
   address->qword and rd refuses everything outside [XA, XA+4GiB), exactly
   the pool-free contract the in-window guard is there for. */
function makeCtx() {
  const XA = 0x100000000n;
  const mem = {};
  const calls = [];
  const ctx = {
    XA, HEX: HEXv, low, mem, calls,
    p: (a) => typeof a === 'bigint' && a > 0n,
    rd: (a) => { calls.push(a); return (a >= XA && a < XA + 0x100000000n && mem[a] !== undefined) ? mem[a] : null; },
  };
  ctx.r39rd = ctx.rd; ctx.r39low = low; ctx.r39hz = HEXv;
  return ctx;
}
const rhFn = new Function('XA', 'r39rd', 'r39low', 'r39hz', 'r39p', 'HEX',
  'return (' + grab('r39rhealth', pageSrc).replace('var r39rhealth=', '') + ');');

/* C1: live inline RuleSet (buf === rs+0xb8, size high u32 = 1) -> hi=1 */
{
  const ctx = makeCtx();
  const scope = 0x1000ab000n, rs = 0x1000abc00n;
  ctx.mem[scope + 0x20n] = rs;
  ctx.mem[rs + 0xa8n] = rs + 0xb8n;
  ctx.mem[rs + 0xb0n] = 0x0000000100000000n;
  const fn = rhFn(ctx.XA, ctx.r39rd, ctx.r39low, ctx.r39hz, ctx.p, ctx.HEX);
  const one = {};
  fn(scope, one);
  ok(one.hi === 1 && one.szn === 1 && one.buf === HEXv(rs + 0xb8n),
     'E live inline RuleSet -> hi=1 szn=1 (S2 bucket: o.hx.hi)');
}
/* C2: stale/corrupt (inline FALSE with size<=1) -> hi=0, szn<=1 (the z bucket) */
{
  const ctx = makeCtx();
  const scope = 0x1000ab000n, rs = 0x1000abc00n;
  ctx.mem[scope + 0x20n] = rs;
  ctx.mem[rs + 0xa8n] = rs + 0xc0n;             /* buf drifted off the inline slot */
  ctx.mem[rs + 0xb0n] = 0x0n;                   /* size high u32 = 0 */
  const fn = rhFn(ctx.XA, ctx.r39rd, ctx.r39low, ctx.r39hz, ctx.p, ctx.HEX);
  const one = {};
  fn(scope, one);
  ok(one.hi === 0 && one.szn === 0,
     'E drifted buf + size 0 -> hi=0 szn=0 (S2 bucket: o.hx.z -- the stale proof)');
}
/* C3: RuleSet pointer outside the window -> rsn=1, no 0xa8/0xb0 deref at all */
{
  const ctx = makeCtx();
  const scope = 0x1000ab000n, rs = 0x7f000abc00n;   /* rs outside [XA, XA+4GiB) */
  ctx.mem[scope + 0x20n] = rs;
  const fn = rhFn(ctx.XA, ctx.r39rd, ctx.r39low, ctx.r39hz, ctx.p, ctx.HEX);
  const one = {};
  fn(scope, one);
  ok(one.rsn === 1 && one.buf === undefined,
     'E out-of-window RuleSet -> rsn=1, buf untouched');
  ok(!ctx.calls.some((a) => a === rs + 0xa8n || a === rs + 0xb0n),
     'E the guard fired BEFORE any rs+0xa8/0xb0 read (0 pool pops, verified by call log)');
}

/* ---- regressions: the document-scope rhealth calls are untouched ---- */
ok((pageSrc.match(/r39rhealth\(/g) || []).length >= 3,
   'F r39rhealth call sites: >=3 (document scopes kept, shadow added)');
ok(pageSrc.indexOf("beacon(PLTAG+'/rep1d'") > 0, 'F /rep1d unchanged');

console.log(`\n${pass} checks, ${failn} failed`);
process.exit(failn ? 1 : 0);
