/* test_object_browser: headless-Chromium checks for the read-only
   Memory / Objects browser in tools/filebrowser.html.

   Covers:
     1. data-driven schema integrity (categories, object ids, unique offsets,
        known field kinds, existing targets, no hardcoded heap addresses);
     2. hex formatting (qword rows, ASCII gutter, unreadable qwords, padding);
     3. stub memory backend: __rr reads, armed __ARR fallback inside the
        4 GiB window only, per-action budget, alignment refusal;
     4. dynamic anchor resolution (Document/Frame/Page/Chrome/ChromeClient/
        WebPage/WebProcess/IPC connections/GPU stream objects) and the
        cross-check table (Page+0xc8==Frame, WebPage+0x38==Page, ...);
     5. field table + hex viewer + pointer follow with cycle/depth guards
        and jump clamping;
     6. stale/moved marking when an anchor changes or becomes unreadable;
     7. bounded ImageBufferSet table scan + fail-closed metadata;
     8. rendered panel at 390 px (no horizontal overflow) and the honest
        no-primitives state / parent-frame primitive bridge;
     9. read-only audit: no write primitive is referenced or called.

   Run: node tests/test_object_browser.js
*/
'use strict';
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const HTML_PATH = path.join(ROOT, 'tools', 'filebrowser.html');
const html = fs.readFileSync(HTML_PATH, 'utf8');
const CHROME = process.env.CHROMIUM || '/usr/bin/chromium';
const TMPROOT = path.join(ROOT, 'tmp');
fs.mkdirSync(TMPROOT, { recursive: true });

const harness = `
<script>
(function () {
  function waitFor(fn, ms, label) {
    var t0 = Date.now();
    return new Promise(function (resolve, reject) {
      (function step() {
        var v = null;
        try { v = fn(); } catch (e) { v = null; }
        if (v) return resolve(v);
        if (Date.now() - t0 > ms) return reject(new Error('timeout waiting for ' + label));
        setTimeout(step, 25);
      })();
    });
  }
  function clampErr(e) { return String(e && (e.stack || e.message) || e); }
  (async function () {
    const out = { ok: true, checks: [], errors: [] };
    function check(cond, name, detail) {
      out.checks.push({ ok: !!cond, name: name, detail: detail == null ? '' : String(detail) });
      if (!cond) out.ok = false;
    }
    try {
      await waitFor(function () { return window.NC8X && window.NC8X.OB; }, 5000, 'NC8X.OB');
      const NC = window.NC8X, OB = NC.OB;

      /* ---- 1. schema integrity ---- */
      const S = OB.schema;
      check(S && S.version === 1, 'schema is a versioned data object');
      check(S.categories.length >= 5, 'schema has 5+ categories', S.categories.length);
      const ids = Object.keys(S.objects);
      const need = ['document','frame','page','chrome','chromeClient','weakPtrImpl','webPage','webProcess','uiConn','netConn','gpuConn','rrbp','scc','sharedMemory','ring','imageBufferSet'];
      check(need.every(function (id) { return ids.indexOf(id) >= 0; }), 'schema defines every required object', need.filter(function (id) { return ids.indexOf(id) < 0; }).join(','));
      const catIds = S.categories.reduce(function (a, c) { return a.concat(c.objects); }, []);
      check(need.every(function (id) { return catIds.indexOf(id) >= 0; }), 'every required object is reachable from a category');
      const offDup = [], badKind = [], badTarget = [];
      ids.forEach(function (id) {
        const o = S.objects[id], seen = {};
        (o.fields || []).forEach(function (f) {
          if (seen[f.off]) offDup.push(id + '@' + f.off);
          seen[f.off] = 1;
          if (OB.kinds.indexOf(f.kind) < 0) badKind.push(id + '.' + f.name + ':' + f.kind);
          if (f.target && !S.objects[f.target]) badTarget.push(id + '.' + f.name + '->' + f.target);
        });
      });
      check(offDup.length === 0, 'field offsets are unique per object', offDup.join(','));
      check(badKind.length === 0, 'every field kind is known', badKind.join(','));
      check(badTarget.length === 0, 'every field target exists', badTarget.join(','));
      check(!/0x1[0-9a-f]{8}/.test(JSON.stringify(S)), 'schema hardcodes no absolute heap addresses');

      /* ---- 2. hex formatting ---- */
      const l1 = OB.hexLines({ cells: [
        { off: 0, ok: true, v: 0x4142434445464748n },
        { off: 8, ok: true, v: 0x3031323334353637n }
      ] });
      check(l1.length === 1 && l1[0] === '00000000  4142434445464748 3031323334353637  |HGFEDCBA76543210|',
        'hex line formats two qwords + ASCII gutter', l1[0]);
      const l2 = OB.hexLines({ cells: [
        { off: 0x10, ok: true, v: 0x0000000000000027n },
        { off: 0x18, ok: false, v: null }
      ] });
      check(l2[0].indexOf('0000000000000027') > 0 && l2[0].indexOf('????????????????') > 0,
        'unreadable qword renders as ?', l2[0]);
      check(l2[0].indexOf("|'.......????????|") >= 0, 'ASCII gutter marks unreadable bytes', l2[0]);
      const l3 = OB.hexLines({ cells: [{ off: 0x20, ok: true, v: 0x41n }] });
      check(l3[0].indexOf('0000000000000041') > 0 && l3[0].endsWith('|A.......        |'),
        'odd qword line is padded', l3[0]);
      check(OB.asciiOf(0x0000000000000041n) === 'A.......' && OB.qwordHex(0x27n) === '0000000000000027',
        'ascii/qword helpers handle non-printables and padding');

      /* ---- 3. stub read layer ---- */
      const P = OB.createStubMemoryProvider();
      check(P.kind === 'stub', 'stub provider kind is stub');
      let R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.page + 0x28n); });
      check(R.ok && R.v === 0x27n && R.via === 'rr', 'stub read via __rr', R.ok ? R.via : R.e);
      P.block(P.addr.page + 0x28n);
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.page + 0x28n); });
      check(R.ok && R.v === 0x27n && R.via === 'win', 'armed __ARR fallback inside the 4 GiB window', R.ok ? R.via : R.e);
      check(P.armed() === false, 'window is disarmed after the action');
      P.block(P.addr.page + 0x28n, false);
      P.block(P.addr.ringBase);
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.ringBase); });
      check(R.ok && R.via === 'retarget', 'address below the window base never uses the window', R.ok ? R.via : R.e);
      const rt0 = P.host.retarget;
      P.host.retarget = function () { return false; };
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.ringBase); });
      check(!R.ok && R.e === 'gate', 'unreadable address fails closed without a retarget', R.e);
      P.host.retarget = rt0;
      P.block(P.addr.ringBase, false);
      R = OB.action(P, function (ctx) {
        let last = null;
        for (let i = 0; i < 20; i++) last = OB.read(ctx, P.addr.page + BigInt((i % 4) * 8));
        return last;
      }, { cap: 5 });
      check(!R.ok && R.e === 'budget', 'per-action read cap stops the walk', R.e);
      P.block(P.addr.frameA + 8n);
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.frameA + 8n); });
      check(R.ok && R.v === P.addr.frame && R.via === 'retarget', 'carrier retarget read resolves below-window qwords', R.ok ? R.via : R.e);
      check(P.host.winArmed() === false, 'carrier is restored after a retarget read');
      P.block(P.addr.frameA + 8n, false);
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.page); }, { totalBase: 8192 });
      check(!R.ok && R.e === 'total', 'total read cap refuses further reads', R.e);
      R = OB.action(P, function (ctx) { return OB.read(ctx, P.addr.page + 1n); });
      check(!R.ok && R.e === 'align', 'unaligned read is refused', R.e);
      check(OB.decodePtr(0xe000001427f8018n) === 0x1427f8018n, 'MTE-tagged pointer decodes to the 48-bit address');
      check(OB.decodePtr(0x439002065ecb10n) === null, 'PAC/cache-tagged qword is rejected as a pointer');
      check(OB.isAddr(0x10f320000n) && !OB.isAddr(0x10f320001n) && !OB.isAddr(0x8000000000n), 'address sanity bounds');

      check(P.get(0x1b820c000n) !== null, 'stub carries the Mach-O header');
      check(P.host.__pg.S === 0x1b7a4000n, 'stub slide is set');
      let RR = OB.action(P, function (ctx) { return OB.read(ctx, 0x1b820c000n); });
      check(RR.ok, 'stub Mach-O header is readable', RR.e);
      /* ---- 4. dynamic resolution + cross-checks ---- */
      let snap = OB.open({ provider: 'stub' });
      const SP = NC.OB.state().provider;
      const ad = function (id) { return snap.status[id] && snap.status[id].addr; };
      check(snap && snap.provider === 'stub', 'objects panel opens on the stub backend');
      check(ad('document') === '0x10f361000', 'Document resolved from addrof(wrapper)+0x18', ad('document'));
      check(ad('frame') === '0x10e0916c0' && ad('page') === '0x10f320000', 'Frame/Page resolved by field walking', ad('frame') + ' ' + ad('page'));
      check(ad('chrome') === '0x10e0d8120' && ad('chromeClient') === '0x10e1100e0' && ad('webPage') === '0x1427f8008',
        'Chrome/ChromeClient/WebPage resolved dynamically', [ad('chrome'), ad('chromeClient'), ad('webPage')].join(','));
      check(ad('webProcess') === '0x10e05c150', 'WebProcess resolved via the singleton', ad('webProcess'));
      check(ad('uiConn') === '0x10e0901a0' && ad('netConn') === '0x10e0501a0' && ad('gpuConn') === '0x10e050820',
        'all three IPC connections resolved', [ad('uiConn'), ad('netConn'), ad('gpuConn')].join(','));
      check(ad('rrbp') === '0x10e18abc0' && ad('scc') === '0x10e260180' && ad('sharedMemory') === '0x10e0b2480',
        'GPU stream objects resolved', [ad('rrbp'), ad('scc'), ad('sharedMemory')].join(','));
      check(ad('ring') === '0x104000000', 'SharedMemory ring mapping resolved', ad('ring'));
      const nPass = snap.checks.filter(function (c) { return c.ok === true; }).length;
      const nFail = snap.checks.filter(function (c) { return c.ok === false; }).length;
      check(nPass >= 12 && nFail === 0, 'cross-check table passes on the stub graph', nPass + ' pass / ' + nFail + ' fail');
      check(snap.checks.some(function (c) { return c.id === 'page-main-frame' && c.ok === true; }), 'Page+0xc8 == Frame check PASS');
      check(snap.checks.some(function (c) { return c.id === 'webpage-page' && c.ok === true; }), 'WebPage+0x38 == Page check PASS');
      check(snap.checks.some(function (c) { return c.id === 'ui-client' && c.ok === true; }), 'UI conn client == WebProcess check PASS');
      check(snap.checks.some(function (c) { return c.id === 'sm-size' && c.ok === true; }), 'SharedMemory size == dataSize+0x100 check PASS');

      /* ---- 5. fields / hex / follow / bounds ---- */
      let v = OB.select('page');
      check(v.fields.some(function (f) { return f.name === 'pageID' && f.ok && f.text.indexOf('0x27') >= 0; }), 'Page field table decodes pageID');
      check(v.fields.some(function (f) { return f.name === 'chrome' && f.ptr === 0x10e0d8120n; }), 'Page chrome pointer decoded');
      check(v.hex && v.hex.base === 0x10f320000n, 'hex viewer is based at the object address');
      check(OB.hexLines(v.hex).join(String.fromCharCode(10)).indexOf('0000000000000027') >= 0, 'hex dump shows the pageID qword');
      v = OB.select('uiConn');
      const sp = v.fields.find(function (f) { return f.name === 'm_sendPort'; });
      check(sp && sp.ok && sp.text.indexOf('0x2903') >= 0, 'Connection+0x140 sendPort decoded', sp && sp.text);
      check(OB.hexLines(v.hex).join(String.fromCharCode(10)).indexOf('0000000000002903') >= 0, 'hex dump shows sendPort at +0x140');
      OB.select('page', { resetFollow: true });
      const ff = OB.followField(0x48, 'page');
      check(ff && ff.ok && ff.target === 'chrome', 'following a target field selects the Chrome object', ff && (ff.target || ff.e));
      OB.resetFollow();
      const a1 = SP.addr.page;
      const f1 = OB.followAddr(a1);
      check(f1 && f1.ok && NC.OB.state().follow.depth === 1, 'pointer follow increments depth');
      const f2 = OB.followAddr(a1);
      check(f2 && f2.e === 'cycle', 'visited-set stops a pointer cycle', f2.e);
      OB.resetFollow();
      NC.OB.state().follow.maxDepth = 1;
      check(OB.followAddr(SP.addr.page).ok === true, 'first follow at maxDepth 1 is allowed');
      const f3 = OB.followAddr(SP.addr.chrome);
      check(f3 && f3.e === 'depth', 'depth limit refuses a deeper follow', f3.e);
      NC.OB.state().follow.maxDepth = 8;
      OB.resetFollow();
      OB.select('page');
      OB.hexJump('0x999999');
      const hv = NC.OB.state().hexOverride ? NC.OB.state().hexOverride.hex : NC.OB.state().view.hex;
      check(hv.off <= hv.span - 8, 'jump is clamped to the object span', hv.off + '/' + hv.span);
      check(NC.OB.state().note === 'jump clamped to span', 'clamped jump is reported');
      OB.select('page');

      /* ---- 6. stale / moved marking ---- */
      SP.set(SP.addr.wrapper + 0x18n, SP.addr.page);
      OB.select('document');
      check(NC.OB.state().status.document.status === 'moved', 'changed anchor is flagged moved', NC.OB.state().status.document.status);
      check(NC.OB.state().status.document.movedFrom === 0x10f361000n, 'moved keeps the previous address', NC.OB.state().status.document.movedFrom);
      SP.unset(SP.addr.wrapper + 0x18n);
      OB.select('document');
      check(NC.OB.state().status.document.status === 'stale' && NC.OB.state().status.document.addr === 0x10f320000n,
        'unreadable re-resolution keeps the last address as stale', NC.OB.state().status.document.status + ' ' + NC.OB.state().status.document.addr);
      SP.set(SP.addr.wrapper + 0x18n, SP.addr.document);
      OB.select('document');
      check(NC.OB.state().status.document.addr === 0x10f361000n, 'restored anchor resolves to the original address again', NC.OB.state().status.document.status + ' ' + NC.OB.state().status.document.addr);

      /* ---- 7. ImageBufferSet bounded scan ---- */
      OB.select('imageBufferSet');
      const ibs = OB.action(SP, function (ctx) { return OB.scanIbs(ctx); });
      check(!ibs.e && ibs.cap === 4 && ibs.entries.length === 1, 'bounded IBS scan finds the one entry', ibs.e || (ibs.cap + '/' + ibs.entries.length));
      check(ibs.entries[0].key === '0x9f' && ibs.entries[0].proxy === '0x1439ec000' && ibs.entries[0].keyOk && ibs.entries[0].sccOk,
        'IBS entry validates key and SCC back-reference', JSON.stringify(ibs.entries[0]));
      SP.unset(SP.addr.ibsTable - 8n);
      const ibs2 = OB.action(SP, function (ctx) { return OB.scanIbs(ctx); });
      check(ibs2.e === 'meta-gate', 'IBS metadata gate fails closed', ibs2.e);
      SP.set(SP.addr.ibsTable - 8n, 0x0000000400000001n);
      SP.set(SP.addr.ibsTable - 8n, 0x10n);
      const ibs3 = OB.action(SP, function (ctx) { return OB.scanIbs(ctx); });
      check(ibs3.e === 'cap-implausible', 'implausible IBS capacity fails closed', ibs3.e);
      SP.set(SP.addr.ibsTable - 8n, 0x0000000400000001n);

      /* ---- 8. rendering / mobile ---- */
      OB.open({ provider: 'stub' });
      const body = document.getElementById('obBody');
      check(!!body && document.querySelectorAll('.ob-obj').length >= 16, 'panel renders the object list', document.querySelectorAll('.ob-obj').length);
      check((body.textContent || '').indexOf('Read-only') >= 0, 'panel states the read-only contract');
      document.querySelector('[data-ob-act="select"][data-ob-id="page"]').click();
      check(/0x10f320000/.test(document.querySelector('.ob-addr').textContent), 'selecting Page renders its address');
      check(document.querySelectorAll('.ob-frow').length >= 3, 'field table rendered', document.querySelectorAll('.ob-frow').length);
      const hxLines = (document.querySelector('.ob-hex-pre').textContent || '').split(String.fromCharCode(10));
      check(hxLines.length === 24, 'hex viewer renders 24 lines', hxLines.length);
      const beforeHex = document.querySelector('.ob-hex-pre').textContent;
      document.querySelector('[data-ob-act="hex-next"]').click();
      check(document.querySelector('.ob-hex-pre').textContent !== beforeHex, 'hex page-down moves the view');
      const jump = document.getElementById('obJump');
      jump.value = '0x80';
      document.querySelector('[data-ob-act="hex-jump"]').click();
      check((document.querySelector('.ob-hex-title').textContent || '').indexOf('offset 0x80') >= 0, 'hex jump accepts an offset');
      const mb = document.getElementById('modalBody');
      check(window.innerWidth <= 390 && mb.scrollWidth <= mb.clientWidth + 1,
        'no horizontal overflow at 390 px', window.innerWidth + ' ' + mb.scrollWidth + '/' + mb.clientWidth);
      check(document.querySelector('.ob-shell').getBoundingClientRect().right <= window.innerWidth + 1, 'object browser fits the phone viewport');
      NC.closeModal(true);

      /* ---- 9. read-only audit ---- */
      const host = SP.host;
      const guard = function () { throw new Error('write primitive called'); };
      host.write64Any = guard; host.retarget = guard; host.restorePtr = guard; host.fakeobj = guard; host.writeBytes = guard;
      let threw = null;
      try { OB.select('page'); } catch (e) { threw = String(e); }
      check(!threw, 'resolution never calls a write primitive', threw || 'ok');
      delete host.write64Any; delete host.retarget; delete host.restorePtr; delete host.fakeobj; delete host.writeBytes;
      const src = document.scripts[0] ? (document.scripts[0].textContent || '') : '';
      const obStart = src.indexOf('Memory / Objects browser (read-only object graph)');
      const obSrc = obStart >= 0 ? src.slice(obStart) : src;
      const badCalls = ['write64Any(', 'fakeobj(', 'writeBytes(', 'write64('];
      check(badCalls.every(function (t) { return obSrc.indexOf(t) < 0; }), 'object-browser source calls no target write primitive');
      check(obSrc.indexOf('host.retarget(') >= 0 && obSrc.indexOf('host.restorePtr(') >= 0 && obSrc.indexOf('writeField(') < 0,
        'only the carrier retarget/restore read pair is present');

      /* ---- 10. honest none state + parent bridge ---- */
      const none = OB.createLiveMemoryProvider();
      check(none.kind === 'none', 'no primitives -> honest none provider');
      OB.open({ provider: 'live' });
      check((document.getElementById('obBody').textContent || '').indexOf('No memory-read primitives') >= 0, 'panel explains the missing primitives');
      NC.closeModal(true);
      parent.__rr = function () { return 0x1234n; };
      parent.addrof = function () { return 1n; };
      const lp = OB.createLiveMemoryProvider();
      check(lp.kind === 'live' && lp.host === parent, 'live provider resolves primitives from the parent frame');
      delete parent.__rr; delete parent.addrof;
    } catch (e) {
      out.ok = false;
      out.errors.push(clampErr(e));
    }
    const d = document.createElement('div');
    d.id = 'test-result';
    d.textContent = 'FBOBJ ' + JSON.stringify(out);
    document.body.appendChild(d);
    try { parent.postMessage({ __fbobj: out }, '*'); } catch (e) {}
  })();
})()
</script></body>`;

const testHtml = html.replace('</body>', harness);
const wrapperHtml = '<!doctype html><html><head><meta charset="utf-8"></head><body><script>\n' +
  'window.addEventListener("message", function (ev) {\n' +
  '  if (!ev.data || !ev.data.__fbobj) return;\n' +
  '  if (document.getElementById("test-result")) return;\n' +
  '  var d = document.createElement("div"); d.id = "test-result";\n' +
  '  d.textContent = "FBOBJ " + JSON.stringify(ev.data.__fbobj);\n' +
  '  document.body.appendChild(d);\n' +
  '});\n' +
  'var f = document.createElement("iframe");\n' +
  'f.style.cssText = "width:390px;height:800px;border:0";\n' +
  'f.srcdoc = ' + JSON.stringify(testHtml).replace(/<\/script/gi, '<\\/script') + ';\n' +
  'document.body.appendChild(f);\n' +
  '</script></body></html>';
const work = fs.mkdtempSync(path.join(TMPROOT, 'fb-obj-test-'));
const pagePath = path.join(work, 'index.html');
fs.writeFileSync(pagePath, wrapperHtml);
const res = spawnSync(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
  '--window-size=500,800', '--virtual-time-budget=30000', '--dump-dom', 'file://' + pagePath
], { encoding: 'utf8', timeout: 120000, maxBuffer: 24 * 1024 * 1024 });
let dom = res.stdout || '';
let m = /FBOBJ (\{.*?\})<\/div>/.exec(dom);
if (!m) m = /FBOBJ (\{[\s\S]*?\})/.exec(dom);
if (!m) {
  console.error('FAIL no FBOBJ result (status=' + res.status + ' signal=' + res.signal + ')');
  console.error((res.stderr || '').slice(-1600));
  try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}
  process.exit(1);
}
let report;
try {
  report = JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
} catch (e) {
  console.error('FAIL parse FBOBJ JSON: ' + e + '\n' + m[1].slice(0, 500));
  process.exit(1);
}
try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}

let pass = 0, fail = 0;
for (const c of report.checks || []) {
  if (c.ok) { pass++; console.log('ok   ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
  else { fail++; console.log('FAIL ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
}
for (const e of report.errors || []) { fail++; console.log('FAIL harness error: ' + e); }
if (!report.ok && fail === 0) { fail++; console.log('FAIL report.ok is false'); }
console.log('test_object_browser: ' + (pass + fail) + ' checks, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
