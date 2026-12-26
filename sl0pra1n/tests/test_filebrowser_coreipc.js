/* test_filebrowser_coreipc: headless-Chromium checks for the CoreIPC /
 * sandbox-extension client API/hook in tools/filebrowser.html (NC8X.coreipc,
 * live backend raw hooks, polling grant+consume, context-menu action).
 *
 * Run: node tests/test_filebrowser_coreipc.js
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
      await waitFor(function () { return window.NC8X && window.NC8X.Backend && window.NC8X.state && window.NC8X.state.currentPath; }, 5000, 'NC8X init');
      await new Promise(function (r) { setTimeout(r, 100); });
      const NC = window.NC8X;
      const stub = NC.StubBackend;
      const CORE = ['help','repair','status','geteuid','getuid','getgid','getegid','id',
        'stat64','lstat64','fstat64','getcwd','access','probe','open','close','read',
        'write','lseek','urandom','hosts','unlink','mkdir','rmdir','chmod','readlink',
        'writev','mkstemp','mkdtemp','rename','fchmod','ftruncate'];
      const LIVE_TMP = '/private/var/mobile/Containers/Data/PluginKitPlugin/F59AB143-D37E-4AF6-BEB2-224BEB131109/tmp';

      check(NC.coreipc && typeof NC.coreipc.available === 'function' &&
            typeof NC.coreipc.grantPaths === 'function' &&
            typeof NC.coreipc.grantAndConsume === 'function' &&
            typeof NC.coreipc.openPathWithExtension === 'function',
            'NC8X.coreipc client API exposed');
      check(NC.coreipc.available() === false,
            'coreipc unavailable in stub/demo mode');

      const token = 'd'.repeat(64) + ';0;00000000;000001f5;000001f5;000000000000001a;com.apple.app-sandbox.read;0;0;0;1a;/etc/hosts';
      const calls = [];
      let tokensReady = false;
      const mockCore = {
        grantPaths: function (paths, opts) {
          calls.push({ m: 'grant', paths: paths.slice(), opts: opts });
          setTimeout(function () { tokensReady = true; }, 30);
          return { ok: true, delivered: true, name: '0xc01', dest: '0x43', bodyLen: 108 };
        },
        readGrantTokens: function () {
          if (!tokensReady) return { ok: false, e: 'no-tokens', size: 0, tokens: [] };
          return { ok: true, size: 1, tag: 1, tokens: [{ impl: '0x1', buf: '0x2',
            len: token.length, handle: '0x0', token: token,
            parsed: { ok: true, className: 'com.apple.app-sandbox.read', path: '/etc/hosts' } }] };
        },
        consumeSandboxExtension: function (tok) {
          calls.push({ m: 'consume', token: tok });
          return { ok: true, handle: 7, handleHex: '0x7' };
        },
        consumeGrantedToken: function () { return { ok: true, handle: 9 }; },
        issueSandboxExtension: function (cls, p) {
          calls.push({ m: 'issue', cls: cls, path: p });
          return { ok: true, token: token };
        },
        anchor: function () {
          return { ok: true, pageID: '0x43', frameID: '0x200000001', conn: '0x111' };
        },
        netAnchor: function () {
          return { ok: true, conn: '0x222', netObj: '0x333' };
        },
        pumpIncoming: function (opts) {
          calls.push({ m: 'pump', opts: opts });
          return { ok: true, found: true, iters: 1, ms: 2, retries: 0,
            message: { name: 0x0dfb, dest: '0x43', body: new Uint8Array([1, 2, 3]) } };
        },
        registerFileBlob: function (p, opts) {
          calls.push({ m: 'registerFileBlob', path: p, opts: opts });
          return { ok: true, delivered: true, path: p, contentType: 'text/plain',
            origin: 'https://example.test',
            internalURL: 'blob:blobinternal:///test', srcURL: 'blob:https://example.test/src',
            publicURL: 'blob:https://example.test/public', blobURL: 'blob:https://example.test/public',
            template: { ok: true, tail: new Uint8Array([0]), pad: new Uint8Array(0) } };
        }
      };
      function makeFake() {
        const fake = {};
        CORE.forEach(function (k) { if (typeof stub[k] === 'function') fake[k] = stub[k].bind(stub); });
        fake.listdir = stub.listdir.bind(stub);
        fake.getcwd = function () { return '/private/preboot/Cryptexes/OS'; };
        fake.status = function () { return { ok: true, tmp: LIVE_TMP, cwd: '/private/preboot/Cryptexes/OS', slots: [], bad: [] }; };
        fake.coreipc = mockCore;
        return fake;
      }
      window.__ncTmpRoot = LIVE_TMP;
      window.sys = makeFake();
      window.NCSYS = window.sys;
      await NC.switchBackend('live');
      check(NC.Backend.kind === 'live', 'switched to live backend with coreipc');
      check(NC.coreipc.available() === true, 'coreipc available in live mode');
      const st = NC.coreipc.status();
      check(st.ok && st.available && st.methods.indexOf('grantPaths') >= 0,
            'coreipc status reports methods', JSON.stringify(st));
      check(NC.caps.coreipc === true, 'live caps advertises coreipc');
      check(!!document.getElementById('blobReadBtn') && document.getElementById('blobReadBtn').disabled === false,
        'main toolbar blob button enabled with live coreipc');

      const g = NC.coreipc.grantPaths(['/'], {});
      check(g && g.ok === true && g.name === '0xc01' &&
            calls.filter(function (c) { return c.m === 'grant'; }).length === 1,
            'grantPaths sends 0x0c01 via live backend');

      tokensReady = false;
      const gc = await NC.coreipc.grantAndConsume(['/etc/hosts'], { waitMs: 1000, pollMs: 20 });
      check(gc && gc.ok === true && gc.freshTokens && gc.freshTokens.length === 1 &&
            gc.consumed && gc.consumed.length === 1 && gc.consumed[0].handle === 7,
            'grantAndConsume polls token vector and consumes token', JSON.stringify({ ok: gc.ok, e: gc.e, consumed: gc.consumed }));

      const rd = NC.coreipc.readTokens({});
      check(rd && rd.ok === true && rd.tokens[0].token === token,
            'readTokens exposes token vector');
      const ct = NC.coreipc.consumeToken(token, {});
      check(ct && ct.ok === true && ct.handle === 7, 'consumeToken consumes explicit token');
      const cg = NC.coreipc.consumeGranted(0, {});
      check(cg && cg.ok === true && cg.handle === 9, 'consumeGranted calls consumeGrantedToken');
      const iss = NC.coreipc.issueExtension('com.apple.app-sandbox.read', '/', 0, {});
      check(iss && iss.ok === true && iss.token === token, 'issueExtension wraps issue helper');

      tokensReady = false;
      const op = await NC.coreipc.openPathWithExtension('/etc/hosts', { waitMs: 1000, pollMs: 20, pathOnly: true });
      check(op && op.ok === true && op.consume && op.consume.ok === true,
            'openPathWithExtension grants+consumes then navigates', JSON.stringify({ ok: op.ok, e: op.e, paths: op.paths }));
      await new Promise(function (r) { setTimeout(r, 40); });
      check(NC.state.currentPath === '/etc/hosts' || NC.state.directMode === true,
            'openPathWithExtension navigated to the requested path',
            NC.state.currentPath + ' direct=' + NC.state.directMode);

      /* blob UI wiring: 0x0c01 -> 0x0dfb barrier -> 0x026d/0x0269 -> fetch */
      check(NC.blob && typeof NC.blob.readFile === 'function' &&
            typeof NC.blob.previewFile === 'function' &&
            typeof NC.blob.openDialog === 'function' &&
            NC.blob.available() === true,
            'NC8X.blob client API exposed and available in live mode');
      const bst = NC.blob.status();
      check(bst.ok && bst.available && bst.hasGrantPaths && bst.hasPumpIncoming &&
            bst.hasRegisterFileBlob,
            'blob status reports barrier + registerFileBlob helpers', JSON.stringify(bst));
      const fetchCalls = [];
      const blobText = '# hosts\\n127.0.0.1 localhost\\n';
      const realFetch = window.fetch;
      window.fetch = function (url) {
        fetchCalls.push(String(url));
        const bytes = new TextEncoder().encode(blobText);
        return Promise.resolve({
          ok: true, status: 200, statusText: 'OK', type: 'basic', url: String(url),
          arrayBuffer: function () { return Promise.resolve(bytes.buffer); }
        });
      };
      try {
        await NC.blob.previewFile({ path: '/etc/hosts', name: 'hosts', entry: null });
        check(NC.state.preview && NC.state.preview.status === 'ok' &&
              NC.state.preview.blob === true &&
              NC.state.preview.bytes.length === blobText.length &&
              NC.state.preview.blobResult && NC.state.preview.blobResult.status === 200,
              'blob preview renders fetched bytes', JSON.stringify({
                status: NC.state.preview && NC.state.preview.status,
                size: NC.state.preview && NC.state.preview.bytes && NC.state.preview.bytes.length
              }));
        const blobCalls = calls.filter(function (c) {
          return c.m === 'grant' || c.m === 'pump' || c.m === 'registerFileBlob';
        }).slice(-3).map(function (c) { return c.m; });
        check(blobCalls.join(',') === 'grant,pump,registerFileBlob' &&
              fetchCalls.length === 1 && fetchCalls[0] === 'blob:https://example.test/public',
              'blob preview runs grant -> 0x0dfb barrier -> registerFileBlob -> page fetch',
              JSON.stringify({ blobCalls: blobCalls, fetchCalls: fetchCalls }));
        const inspTxt = document.getElementById('inspectorBody').textContent || '';
        check(inspTxt.indexOf('CoreIPC blob') >= 0 &&
              inspTxt.indexOf('0x026d + 0x0269') >= 0 &&
              inspTxt.indexOf('HTTP 200') >= 0 &&
              inspTxt.indexOf('0 UI tokens') >= 0 &&
              inspTxt.indexOf('# hosts') >= 0,
              'blob preview UI shows CoreIPC blob flags, 0-token allow-list, HTTP 200, and text');
        check(NC.state.preview.barrier && NC.state.preview.barrier.uiTokenIssued === false &&
              NC.state.preview.barrier.tokenClassHits === 0,
              'blob preview records 0-token Network allow-list barrier metadata',
              JSON.stringify(NC.state.preview.barrier));
        check(typeof NC.state.preview.sha256 === 'string' &&
              NC.state.preview.sha256.length === 64,
              'blob preview computes SHA-256', NC.state.preview.sha256);

        /* second read reports SHA compare and token-issued barrier metadata */
        await NC.blob.previewFile({ path: '/etc/hosts', name: 'hosts', entry: null });
        check(NC.state.preview.compare === 'match' &&
              (document.getElementById('inspectorBody').textContent || '').indexOf('SHA-256 match') >= 0,
              'blob preview compares SHA-256 across reloads');
        const realPumpTok = mockCore.pumpIncoming;
        mockCore.pumpIncoming = function (opts) {
          const body = new TextEncoder().encode('com.apple.app-sandbox.read ' + opts.expectBodyIncludes);
          return { ok: true, found: true, iters: 0, ms: 1, retries: 0,
            message: { name: 0x0dfb, dest: '0x43', body: body } };
        };
        const tokRes = await NC.blob.readFile('/System/Library/CoreServices/SystemVersion.plist', {});
        mockCore.pumpIncoming = realPumpTok;
        check(tokRes && tokRes.ok === true &&
              tokRes.barrier && tokRes.barrier.uiTokenIssued === true &&
              tokRes.barrier.tokenClassHits === 1 &&
              tokRes.barrier.pathHits === 1,
              'blob read records UI token issued vs 0-token allow-list',
              JSON.stringify(tokRes && tokRes.barrier));

        /* fetch byte cap truncates without reading past maxBytes */
        const capRes = await NC.blob.readFile('/etc/hosts', { maxBytes: 10 });
        check(capRes && capRes.ok === true && capRes.bytes.length === 10 &&
              capRes.truncated === true && capRes.fullSize === blobText.length &&
              capRes.maxBytes === 10,
              'blob read enforces maxBytes cap and reports truncation',
              JSON.stringify({ size: capRes && capRes.bytes && capRes.bytes.length, truncated: capRes && capRes.truncated, fullSize: capRes && capRes.fullSize }));

        /* known-path dialog opens with a path input and validates */
        const dlg = NC.blob.openDialog('/etc/hosts');
        const inp = document.getElementById('blobPathInput');
        check(dlg && dlg.ok === true && !!inp && inp.value === '/etc/hosts',
              'known-path blob dialog opens with path input', JSON.stringify(dlg || null));
        NC.closeModal && NC.closeModal(true);

        /* barrier failure must never attempt 0x026d/registerFileBlob */
        const realPump = mockCore.pumpIncoming;
        mockCore.pumpIncoming = function () {
          return { ok: false, found: false, e: 'timeout', iters: 2, ms: 1, retries: 0 };
        };
        const beforeReg = calls.filter(function (c) { return c.m === 'registerFileBlob'; }).length;
        const blocked = await NC.blob.readFile('/etc/hosts', {});
        const afterReg = calls.filter(function (c) { return c.m === 'registerFileBlob'; }).length;
        check(blocked && blocked.ok === false && blocked.e === 'barrier' &&
              beforeReg === afterReg,
              'barrier failure stops before 0x026d/registerFileBlob', JSON.stringify({ e: blocked && blocked.e, beforeReg: beforeReg, afterReg: afterReg }));
        await NC.blob.previewFile({ path: '/etc/hosts', name: 'hosts', entry: null });
        const errTxt = document.getElementById('inspectorBody').textContent || '';
        mockCore.pumpIncoming = realPump;
        check(NC.state.preview && NC.state.preview.status === 'error' &&
              errTxt.indexOf('No 0x026d was attempted') >= 0,
              'blob error UI states 0x026d was not attempted after barrier failure');
      } finally {
        window.fetch = realFetch;
      }

      /* context menu surfaces the grant and blob actions in live mode */
      await NC.navigate('/etc');
      const hostsRow = NC.state.rows.find(function (r) { return r.name === 'hosts'; });
      check(!!hostsRow, 'hosts row present for context-menu check');
      NC.openRowContextMenu(hostsRow, 10, 10);
      await new Promise(function (r) { setTimeout(r, 30); });
      const menuItems = Array.from(document.querySelectorAll('.menu-item')).map(function (b) {
        return { txt: b.textContent, disabled: b.disabled };
      });
      const grantItem = menuItems.find(function (m) { return m.txt.indexOf('Grant Read Extension (CoreIPC 0x0c01)') >= 0; });
      check(!!grantItem && grantItem.disabled === false,
            'live context menu exposes enabled CoreIPC grant action', JSON.stringify(grantItem || null));
      const blobItem = menuItems.find(function (m) { return m.txt.indexOf('Read via Blob (CoreIPC 0x026d/0x0269)') >= 0; });
      check(!!blobItem && blobItem.disabled === false,
            'live context menu exposes enabled CoreIPC blob action', JSON.stringify(blobItem || null));
      NC.closeContextMenu && NC.closeContextMenu();

      /* stub mode: action is disabled / unavailable, no live sys call */
      await NC.switchBackend('stub');
      check(NC.coreipc.available() === false, 'coreipc unavailable after switching back to stub');
      check(NC.blob.available() === false, 'blob unavailable after switching back to stub');
      check(!!document.getElementById('blobReadBtn') && document.getElementById('blobReadBtn').disabled === true,
        'main toolbar blob button disabled in stub mode');
      const row2 = NC.state.rows[0];
      if (row2) {
        NC.openRowContextMenu(row2, 10, 10);
        await new Promise(function (r) { setTimeout(r, 20); });
        const gi2 = Array.from(document.querySelectorAll('.menu-item')).map(function (b) {
          return { txt: b.textContent, disabled: b.disabled };
        }).find(function (m) { return m.txt.indexOf('Grant Read Extension (CoreIPC 0x0c01)') >= 0; });
        check(!!gi2 && gi2.disabled === true, 'stub context menu disables CoreIPC grant action', JSON.stringify(gi2 || null));
        const bi2 = Array.from(document.querySelectorAll('.menu-item')).map(function (b) {
          return { txt: b.textContent, disabled: b.disabled };
        }).find(function (m) { return m.txt.indexOf('Read via Blob (CoreIPC 0x026d/0x0269)') >= 0; });
        check(!!bi2 && bi2.disabled === true, 'stub context menu disables CoreIPC blob action', JSON.stringify(bi2 || null));
        NC.closeContextMenu && NC.closeContextMenu();
      }
    } catch (e) {
      out.ok = false;
      out.errors.push(clampErr(e));
    }
    const d = document.createElement('div');
    d.id = 'test-result';
    d.textContent = 'FBTEST ' + JSON.stringify(out);
    document.body.appendChild(d);
  })();
})()
</script></body>`;
const testHtml = html.replace('</body>', harness);
const work = fs.mkdtempSync(path.join(TMPROOT, 'fb-coreipc-test-'));
const pagePath = path.join(work, 'index.html');
fs.writeFileSync(pagePath, testHtml);
const res = spawnSync(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
  '--virtual-time-budget=20000', '--dump-dom', 'file://' + pagePath
], { encoding: 'utf8', timeout: 90000, maxBuffer: 16 * 1024 * 1024 });
let dom = res.stdout || '';
let m = /FBTEST (\{.*?\})<\/div>/.exec(dom);
if (!m) m = /FBTEST (\{[\s\S]*?\})/.exec(dom);
if (!m) {
  console.error('FAIL no FBTEST result (status=' + res.status + ' signal=' + res.signal + ')');
  console.error((res.stderr || '').slice(-1200));
  try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}
  process.exit(1);
}
let report;
try { report = JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')); }
catch (e) { console.error('FAIL parse FBTEST JSON: ' + e + '\\n' + m[1].slice(0, 500)); process.exit(1); }
try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}

let pass = 0, fail = 0;
for (const c of report.checks || []) {
  if (c.ok) { pass++; console.log('ok   ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
  else { fail++; console.log('FAIL ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
}
for (const e of report.errors || []) { fail++; console.log('FAIL harness error: ' + e); }
if (!report.ok && fail === 0) { fail++; console.log('FAIL report.ok is false'); }
console.log('test_filebrowser_coreipc: ' + (pass + fail) + ' checks, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
