/* RESEARCH.md §1.4.1 offline test: sys.memset / sys.memmove (window.sys).

   The primitive: __jsc_ops operationMemoryFill = memset(x0,x1,x2) and
   operationMemoryCopy = memmove(x0,x1,x2), reached through the ANE invoke
   dispatcher (RESEARCH.md §§1.4.1, 1.4.2).

   What this file pins, all against the GENERATED glue in the nc124 mock
   world (the RAM butterfly, the fake kernel, the shadow Segmenter):

     1. TBL carries the 24A437 invoke/__jsc_ops cells (slot + target);
     2. the help table lists memset/memmove/jscGate and status() books the
        five gated cells (jsc) with none bad;
     3. every cell gate passes and a dry plan is exactly the documented
        mapping: [P+0x30] = B|6 (bit1=1, bit2=1 -- the live-proven safe
        shape, the bit1=0 shape tail-calls _free(dst)), [P+0x28] = dst,
        [dst+0x40] = the memory-op qword, x1/x2 = value/src and count;
     4. a real call through the mock invoke dispatcher fills/copies the
        destination, matches the pattern, leaves the neighbours alone and
        never takes the _free tail;
     5. a wrong slot qword or a wrong code prefix at the target REFUSES the
        call ({e:jscgate}); bad dst/src/value/count are refused too;
     6. BigInt, number, 0xhex, decimal and h+0xNN address forms all parse.

   Run: node tests/test_nc_memops.js [path/to/nc-native.js]
*/
'use strict';
const fs = require('fs');
const path = require('path');

const NC = process.argv[2] || path.join(__dirname, '..', 'nc-native.js');

let pass = 0, failn = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok   ' + name); }
  else { failn++; console.log('FAIL ' + name); }
}

const src = fs.readFileSync(NC, 'utf8');
const W = require('./nc124_world.js');
const world = W.makeWorld();

/* the instruction words the gates read at the targets (the 24A446 cache
   disassembly; the CoreGraphics/JSC text is identical in 24A437) */
const CODE = [
  [0x1abde7cd8n, 0xd503237fn],                    /* invoke: pacibsp */
  [0x19b75cf00n, 0x15268978n],                    /* MemoryFill: b stub */
  /* MemoryCopy's prefix is at 0x19b75cefc (4-mod-8).  The mock RAM is
     qword-addressed and read64Any refuses unaligned reads, exactly like the
     real primitive, so the bytes live in the high half of the covering
     aligned qword.  The byte-safe rdQ reads this and the next qword. */
  [0x19b75cef8n, 0x1526695900000000n],
  [0x183efd978n, 0xd65f03c052800000n],            /* no-op: mov w0,#0; ret */
  [0x1840a68c0n, 0xf9400800b40000e0n],            /* dispatcher */
];
for (const [a, q] of CODE) world.RAM.set(a, q);

W.runGlue(world, src, ok);
/* the unaligned-prefix gate is only meaningful when unaligned reads fail */
world.setStrictAlign(true);
const win = world.w.window;
const sys = win.sys;

ok(!!sys, 'window.sys is mounted');
ok(src.indexOf('"invoke": {slot: 0x1ebecba28n, target: 0x1abde7cd8n') >= 0 &&
   src.indexOf('"memfill": {slot: 0x1eadc1868n, target: 0x19b75cf00n') >= 0 &&
   src.indexOf('"memcopy": {slot: 0x1eadc1858n, target: 0x19b75cefcn') >= 0,
   'TBL carries the 24A437 invoke/memfill/memcopy cells');

const hp = sys.help();
ok(hp && hp.memset && hp.memmove && hp.jscGate,
   'help lists memset/memmove/jscGate');

for (const nm of ['invoke', 'memfill', 'memcopy', 'noop', 'dispatch']) {
  const g = sys.jscGate(nm);
  ok(g && g.ok === true && g.masked === g.want && g.code === g.codeWant,
     'jscGate ' + nm + ' passes the masked-target + code gate');
}
{
  const gm = sys.jscGate('memcopy');
  ok((0x19b75cefcn & 7n) === 4n,
     'the MemoryCopy prefix target 0x19b75cefc is 4-mod-8 (read64Any would refuse it)');
  ok(gm && gm.ok === true && gm.align === 4 && gm.code === gm.codeWant,
     'the byte-safe reader gates the 4-mod-8 prefix (align 4, masked code matches)');
}
const st = sys.status();
ok(Array.isArray(st.jsc) && st.jsc.length === 5 && st.jscBad.length === 0,
   'status books the 5 __jsc_ops/invoke cells, none bad (the libc slots stay 41)');
ok(st.slots.length === 41, 'the window.sys libc slot census is unchanged');
const h = BigInt(st.h);

/* ---- the documented mapping (dry: no plant, no call) ------------------- */
const d = sys.memset(h + 0x900n, 0x41, 0x20, { dry: true });
ok(d.ok === true && d.dry === true, 'memset dry plan succeeds');
ok(d.plan.P === '0x' + (h + 0x700n).toString(16) &&
   d.plan.B === '0x' + (h + 0x740n).toString(16),
   'P = h+0x700, B = h+0x740');
ok(d.plan.x8 === '0x' + ((h + 0x740n) | 6n).toString(16),
   '[P+0x30] = B|6: bit1=1 (no _free tail), bit2=1 (second dispatch)');
ok(d.plan.dst === '0x' + (h + 0x900n).toString(16) &&
   d.plan.cal === '0x' + (h + 0x940n).toString(16),
   'dst in [P+0x28] (the dispatcher source), callee cell = dst+0x40');
ok(d.plan.arg === '0x41' && d.plan.count === 0x20 &&
   d.plan.gates.invoke && d.plan.gates.memop &&
   d.plan.gates.noop && d.plan.gates.dispatch,
   'x1 = value, x2 = count, all four gates in the plan');

/* ---- the real call through the mock invoke dispatcher ------------------ */
const r = sys.memset(h + 0x900n, 0x41, 0x20);
ok(r.ok === true && r.xe === '', 'memset call returned cleanly');
ok(r.match === true, 'memset readback matches 0x41 x 0x20');
ok(world.RAM.get(h + 0x900n) === 0x4141414141414141n &&
   world.RAM.get(h + 0x918n) === 0x4141414141414141n,
   'dst filled with 0x41 (first and last qword)');
ok(world.RAM.get(h + 0x920n) === 0x61002000210061n,
   'nothing written past count');

/* a sentinel OUTSIDE the C chunk (every call C.fill()s the chunk) */
world.RAM.set(h + 0x2000n, 0x1122334455667788n);
sys.memset(h + 0x900n, 0x42, 8);
ok(world.RAM.get(h + 0x2000n) === 0x1122334455667788n,
   'a sentinel outside the chunk is untouched');

const z = sys.memset(h + 0x900n, 0, 0x10);
ok(z.ok === true && z.match === true &&
   world.RAM.get(h + 0x900n) === 0n && world.RAM.get(h + 0x908n) === 0n,
   'a zero value fills zeros (a plain C store, not write64Any)');

world.RAM.set(h + 0x2000n, 0x1122334455667788n);   /* outside the C chunk */
const c = sys.memmove(h + 0x900n, h + 0x2000n, 8);
ok(c.ok === true && c.xe === '', 'memmove call returned cleanly');
ok(world.RAM.get(h + 0x900n) === 0x1122334455667788n,
   'memmove copied the source qword');

ok(world.kernel.freeTail == null,
   'the bit1=1 shape never takes the _free tail');

/* ---- fail closed ------------------------------------------------------- */
world.RAM.set(0x1eadc1868n, 0x8010000000000000n);
const bad = sys.memset(h + 0x900n, 0x41, 8);
ok(bad && bad.e === 'jscgate' && bad.at === 'memfill',
   'a wrong memfill slot qword refuses the call');
world.RAM.set(0x1eadc1868n, 0x800000019b75cf00n);

world.RAM.set(0x1840a68c0n, 0n);
const bad2 = sys.memset(h + 0x900n, 0x41, 8);
ok(bad2 && bad2.e === 'jscgate' && bad2.at === 'dispatch',
   'a wrong dispatcher code prefix refuses the call');
world.RAM.set(0x1840a68c0n, 0xf9400800b40000e0n);

world.RAM.set(0x19b75cef8n, 0xdeadbeef00000000n);
const badu = sys.memmove(h + 0x900n, h + 0x2000n, 8, { dry: true });
ok(badu && badu.e === 'jscgate' && badu.at === 'memcopy',
   'a wrong 4-mod-8 MemoryCopy prefix still refuses (the gate is not weakened)');
world.RAM.set(0x19b75cef8n, 0x1526695900000000n);

ok(sys.memset(0, 1, 8).e === 'dst', 'dst 0 is refused');
ok(sys.memmove(h + 0x900n, 'nope', 8).e === 'src', 'a bad src is refused');
ok(sys.memset(h + 0x900n, 1, -1).e === 'count', 'a negative count is refused');
ok(sys.memset(h + 0x900n, 1, 0x200000).e === 'count',
   'a count over 0x100000 is refused');
ok(sys.memmove(h + 0x900n, h + 0x960n, 8, { dry: true }).plan.kind === 'memmove',
   'memmove dry plan succeeds');

/* ---- the address forms ------------------------------------------------- */
const s1 = sys.memset('h+0x980', 0x5a, 8);
ok(s1.ok === true && world.RAM.get(h + 0x980n) === 0x5a5a5a5a5a5a5a5an,
   "the 'h+0xNN' chunk string form");
world.RAM.set(h + 0x2000n, 0x0badc0ffee123456n);    /* outside the C chunk */
const s2 = sys.memmove('h+0x988', '0x' + (h + 0x2000n).toString(16), 8);
ok(s2.ok === true && world.RAM.get(h + 0x988n) === 0x0badc0ffee123456n,
   '0xhex string addresses');
const s3 = sys.memset(String(h + 0x990n), 7, 8);
ok(s3.ok === true && world.RAM.get(h + 0x990n) === 0x0707070707070707n,
   'decimal string addresses');
const s4 = sys.memset(Number(h + 0x998n), 8, 8);
ok(s4.ok === true && world.RAM.get(h + 0x998n) === 0x0808080808080808n,
   'number addresses (the existing helper convention)');

console.log('\n' + pass + ' checks, ' + failn + ' failed');
process.exit(failn ? 1 : 0);
