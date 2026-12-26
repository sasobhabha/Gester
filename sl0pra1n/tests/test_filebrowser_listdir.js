/* test_filebrowser_listdir: headless-Chromium checks for the live listdir
   wiring in tools/filebrowser.html.

   Covers:
     1. stub backend: demo tour passes every step, coverage 43/43 (includes
        listdir/statfs/fstatfs/mounts/mkpath), directory listing still uses the stub listdir path;
     2. simulated live window.sys with listdir only (32 core + listdir):
        - listing /etc calls window.sys.listdir;
        - the 4-byte path quirk retries once with a trailing slash;
        - rows preserve lstat64 stat metadata (mode/ino/size) for preview;
        - non-directory path falls back to direct-file mode;
        - missing path reports the error;
        - listdir result shape accepts entries OR names, and truncated/done:false;
        - listdir {e:'euid'} surfaces as a nolist error (not a crash);
        - live demo tour reports the listdir step PASS and covers listdir;
     3. simulated live window.sys without listdir but with opendir/readdir/
        closedir: directory listing falls back to the opendir loop;
     4. listdir returning {e:'unsupported'} falls back to opendir/readdir.

   Run: node tests/test_filebrowser_listdir.js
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
  function waitFor(cb) {
    if (window.NC8X) return cb();
    setTimeout(function () { waitFor(cb); }, 50);
  }
  function clampErr(e) { return String(e && (e.stack || e.message) || e); }
  waitFor(async function () {
    const out = { ok: true, checks: [], errors: [] };
    function check(cond, name, detail) {
      out.checks.push({ ok: !!cond, name: name, detail: detail == null ? '' : String(detail) });
      if (!cond) out.ok = false;
    }
    try {
      const NC = window.NC8X;
      const stub = NC.StubBackend;
      const CORE = ['help','repair','status','geteuid','getuid','getgid','getegid','id',
        'stat64','lstat64','fstat64','getcwd','access','probe','open','close','read',
        'write','lseek','urandom','hosts','unlink','mkdir','rmdir','chmod','readlink',
        'writev','mkstemp','mkdtemp','rename','fchmod','ftruncate'];
      const LIVE_TMP = '/private/var/mobile/Containers/Data/PluginKitPlugin/F59AB143-D37E-4AF6-BEB2-224BEB131109/tmp';
      function makeFake(opts) {
        opts = opts || {};
        const fake = {};
        CORE.forEach(function (k) { if (typeof stub[k] === 'function') fake[k] = stub[k].bind(stub); });
        (opts.ext || []).forEach(function (k) { fake[k] = stub[k].bind(stub); });
        return fake;
      }
      function hasLog(method, backend) {
        return NC.logs.some(function (l) { return l.method === method && (!backend || l.backend === backend); });
      }
      function lastLog(method, backend) {
        for (let i = NC.logs.length - 1; i >= 0; i--) {
          const l = NC.logs[i];
          if (l.method === method && (!backend || l.backend === backend)) return l;
        }
        return null;
      }
      function rowByName(name) {
        return NC.state.rows.find(function (r) { return r.name === name; });
      }
      async function switchLive(sysObj) {
        window.sys = sysObj;
        if (NC.Backend.kind === 'live') await NC.switchBackend('stub');
        await NC.switchBackend('live');
      }

      /* ---- 1. stub backend tour ---- */
      await NC.runDemoTour();
      let t = NC.state.lastTour;
      check(t && t.failed === 0 && t.skipped === 0,
        'stub tour has 0 failed / 0 skipped', t && JSON.stringify({ passed: t.passed, failed: t.failed, skipped: t.skipped }));
      check(t && t.covered.length === t.supported.length && t.supported.length === 43,
        'stub tour covers 43/43 supported methods incl. listdir/statfs/mounts/mkpath', t && (t.covered.length + '/' + t.supported.length));
      check(t && t.covered.indexOf('listdir') >= 0, 'stub coverage includes listdir');
      check(NC.state.showHidden === true && document.getElementById('showHidden').checked,
        'hidden files/directories are shown by default');
      check(NC.state.currentPath === '/private/preboot/Cryptexes/OS',
        'stub default start path is /private/preboot/Cryptexes/OS', NC.state.currentPath);
      check(!!rowByName('System') && !!rowByName('OSVersion.plist'),
        'stub default path is browsable', NC.state.rows.map(function (r) { return r.name; }).join(','));
      await NC.navigate('/private/tmp/nc8x-demo');
      check(!!rowByName('.hidden-note'), 'default view includes dot entries (.hidden-note)');

      /* ---- 2. simulated live: listdir only, 4-byte trailing-slash retry ---- */
      window.__ncTmpRoot = LIVE_TMP;
      const fake = makeFake({ ext: ['listdir'] });
      const calls = [];
      const origListdir = stub.listdir.bind(stub);
      function quirkListdir(p, o) {
        calls.push(String(p));
        if (typeof p === 'string' && p.length === 4 && p.charAt(3) !== '/') {
          return { e: 'absent', note: '4-byte path quirk (simulated)' };
        }
        const clean = String(p || '/').replace(/\\/+$/, '') || '/';
        return origListdir(clean, o);
      }
      fake.listdir = quirkListdir;
      await switchLive(fake);
      check(NC.Backend.kind === 'live', 'backend kind is live');
      check(NC.caps.listdir === true && NC.caps.opendir === false,
        'live caps: listdir true, opendir false',
        JSON.stringify({ listdir: NC.caps.listdir, opendir: NC.caps.opendir, methods: NC.caps.methods.length }));
      check(NC.caps.methods.indexOf('listdir') >= 0 && NC.caps.methods.indexOf('opendir') < 0,
        'live supported methods include listdir, exclude opendir');
      const fakeCwd = fake.getcwd();
      check(NC.state.realCwd === fakeCwd &&
            NC.state.favs.some(function (f) { return f.path === fakeCwd && /cwd/i.test(f.label); }),
        'live sidebar exposes getcwd() as a directory',
        fakeCwd);
      NC.logs.length = 0;
      await NC.navigate(fakeCwd);
      check(NC.state.currentPath === fakeCwd && NC.state.rows.length > 0,
        'getcwd() sidebar directory is listable', NC.state.rows.map(function (r) { return r.name; }).join(','));

      NC.logs.length = 0;
      calls.length = 0;
      await NC.navigate('/etc');
      const hostsRow = rowByName('hosts');
      check(!!hostsRow && Array.isArray(NC.state.rows) && NC.state.rows.length >= 1,
        'live listdir lists /etc and includes hosts', NC.state.rows.map(function (r) { return r.name; }).join(','));
      check(calls.length === 2 && calls[0] === '/etc' && calls[1] === '/etc/',
        '4-byte listdir retried once with trailing slash', JSON.stringify(calls));
      const ll = lastLog('listdir', 'live');
      check(!!ll && Array.isArray(ll.args) && ll.args[0] === '/etc' && ll.result && !ll.result.e,
        'listing went through live window.sys.listdir', ll && ll.args && ll.args[0]);
      check(!!hostsRow && hostsRow.entry && hostsRow.entry.mode && hostsRow.entry.ino && hostsRow.entry.size != null,
        'row preserves lstat64 stat metadata for preview',
        hostsRow && JSON.stringify({ mode: hostsRow.entry.mode, ino: hostsRow.entry.ino, size: hostsRow.entry.size }));

      /* non-directory path -> direct-file mode */
      NC.logs.length = 0;
      await NC.navigate('/etc/hosts');
      const nll = lastLog('listdir', 'live');
      check(NC.state.directMode === true && NC.state.rows.length === 1 && NC.state.rows[0].name === 'hosts',
        'non-directory path falls back to direct-file mode');
      check(!!nll && nll.isError && NC.state.rows[0].entry && NC.state.rows[0].entry.mode,
        'listdir(ENOTDIR) recorded and direct file row still has stat metadata',
        nll && nll.result && nll.result.e);

      /* missing path -> error state */
      await NC.navigate('/definitely-missing-dir');
      check(NC.state.emptyState && NC.state.emptyState.kind === 'error',
        'missing directory reports an error state',
        NC.state.emptyState && NC.state.emptyState.error && NC.state.emptyState.error.e);

      /* names[] + truncated shape */
      fake.listdir = function (p) {
        return { path: String(p || '/') + '/', names: ['hosts'], count: 1, batches: 1, done: false, truncated: true };
      };
      NC.logs.length = 0;
      await NC.navigate('/etc');
      const nr = rowByName('hosts');
      const nl = lastLog('listdir', 'live');
      check(!!nr && NC.state.rows.length === 1, 'listdir names[] shape yields rows');
      check(!!nl && nl.result && Array.isArray(nl.result.names) && nl.result.done === false,
        'names[] + done:false/truncated result is accepted without crashing');

      /* euid error shape */
      fake.listdir = function () { return { e: 'euid', note: 'identity check failed (simulated)' }; };
      NC.logs.length = 0;
      await NC.navigate('/etc');
      check(NC.state.emptyState && NC.state.emptyState.kind === 'nolist' &&
            NC.state.emptyState.error && NC.state.emptyState.error.e === 'euid',
        'listdir {e:euid} surfaces as nolist error',
        NC.state.emptyState && NC.state.emptyState.error && NC.state.emptyState.error.e);

      /* live tour with the listdir-only fake */
      fake.listdir = quirkListdir;
      await switchLive(fake);
      NC.logs.length = 0;
      await NC.runDemoTour();
      t = NC.state.lastTour;
      const lsStep = t && t.steps.find(function (s) { return /listdir/.test(s.name); });
      check(t && t.failed === 0, 'live (listdir-only) tour has 0 failed', t && JSON.stringify({ passed: t.passed, failed: t.failed, skipped: t.skipped }));
      check(lsStep && lsStep.status === 'PASS', 'live tour listdir step PASS', lsStep && (lsStep.status + ' — ' + lsStep.detail));
      check(hasLog('listdir', 'live') && t && t.covered.indexOf('listdir') >= 0,
        'live tour covers window.sys.listdir');

      /* ---- 3. no listdir -> opendir/readdir/closedir fallback ---- */
      const fake2 = makeFake({ ext: ['opendir', 'readdir', 'closedir'] });
      await switchLive(fake2);
      check(NC.caps.listdir === false && NC.caps.opendir === true,
        'live caps without listdir: opendir true',
        JSON.stringify({ listdir: NC.caps.listdir, opendir: NC.caps.opendir }));
      NC.logs.length = 0;
      await NC.navigate('/etc');
      check(!!rowByName('hosts'), 'opendir/readdir fallback lists /etc');
      check(!hasLog('listdir', 'live') && hasLog('opendir', 'live') && hasLog('readdir', 'live') && hasLog('closedir', 'live'),
        'fallback used opendir/readdir/closedir, not listdir');

      /* ---- 4. listdir unsupported -> opendir fallback ---- */
      const fake3 = makeFake({ ext: ['listdir', 'opendir', 'readdir', 'closedir'] });
      fake3.listdir = function () { return { e: 'unsupported', note: 'simulated missing primitive' }; };
      await switchLive(fake3);
      NC.logs.length = 0;
      await NC.navigate('/etc');
      check(!!rowByName('hosts'), 'unsupported listdir falls back to opendir/readdir');
      check(hasLog('opendir', 'live') && hasLog('readdir', 'live'),
        'unsupported listdir logged then opendir/readdir used');

      /* ---- 5. default start path: trailing-slash retry + cwd fallback ---- */
      const TARGET = '/private/preboot/Cryptexes/OS';
      const APPEX = '/private/preboot/Cryptexes/OS/System/Library/ExtensionKit/Extensions/WebContentExtension.appex';
      const origListdir2 = stub.listdir.bind(stub);
      const slashCalls = [];
      const fakeSlash = makeFake({ ext: ['listdir'] });
      fakeSlash.listdir = function (p, o) {
        slashCalls.push(String(p));
        if (String(p) === TARGET) return { e: 'nofd', denied: true };
        return origListdir2(p, o);
      };
      await switchLive(fakeSlash);
      check(NC.state.currentPath === TARGET && !!rowByName('System'),
        'live default path opens via trailing-slash retry',
        NC.state.currentPath + ' / calls=' + JSON.stringify(slashCalls));
      check(slashCalls.indexOf(TARGET) === 0 && slashCalls.indexOf(TARGET + '/') === 1,
        'default-path listdir nofd retried once with trailing slash', JSON.stringify(slashCalls));

      const cwdCalls = [];
      const fakeCwdFallback = makeFake({ ext: ['listdir'] });
      fakeCwdFallback.getcwd = function () { return APPEX; };
      fakeCwdFallback.listdir = function (p, o) {
        cwdCalls.push(String(p));
        const clean = String(p || '/').replace(/\\/+$/, '');
        if (clean === TARGET) return { e: 'nofd', denied: true };
        return origListdir2(p, o);
      };
      await switchLive(fakeCwdFallback);
      check(NC.state.currentPath === APPEX && !!rowByName('Info.plist'),
        'live default path falls back to getcwd() appex when sandbox-denied',
        NC.state.currentPath + ' rows=' + NC.state.rows.map(function (r) { return r.name; }).join(','));
      check(cwdCalls.indexOf(TARGET) >= 0 && cwdCalls.indexOf(APPEX) > cwdCalls.indexOf(TARGET),
        'fallback tried the configured default before getcwd()', JSON.stringify(cwdCalls));
      check(NC.state.favs.some(function (f) { return f.path === APPEX && /cwd/i.test(f.label); }),
        'cwd sidebar still records the fallback getcwd() location');
      check(NC.state.favs.some(function (f) { return f.path === TARGET; }),
        'sidebar still exposes the Cryptexes/OS default location');

      const fakeAllDenied = makeFake({ ext: ['listdir'] });
      fakeAllDenied.listdir = function () { return { e: 'nofd', denied: true }; };
      await switchLive(fakeAllDenied);
      check(NC.state.currentPath === TARGET && !NC.state.directMode &&
            NC.state.emptyState && NC.state.emptyState.kind === 'nolist' &&
            NC.state.emptyState.error && NC.state.emptyState.error.e === 'nofd',
        'all default candidates denied -> honest error at the configured default (no crash)',
        NC.state.currentPath + ' ' + (NC.state.emptyState && NC.state.emptyState.kind));

      /* ---- 6. configurable default path (stub overrides + fallback) ---- */
      await NC.switchBackend('stub');
      check(NC.state.currentPath === TARGET, 'stub reset returns to the default start path', NC.state.currentPath);
      window.__ncDefaultPath = '/Users/guest/Documents';
      await NC.switchBackend('stub');
      check(NC.state.currentPath === '/Users/guest/Documents',
        'window.__ncDefaultPath overrides the stub default start path', NC.state.currentPath);
      delete window.__ncDefaultPath;
      window.__fbDefaultPath = '/Users/guest/Downloads';
      await NC.switchBackend('stub');
      check(NC.state.currentPath === '/Users/guest/Downloads',
        'window.__fbDefaultPath overrides the stub default start path', NC.state.currentPath);
      delete window.__fbDefaultPath;
      window.__ncDefaultPath = '/definitely/missing/default';
      await NC.switchBackend('stub');
      check(NC.state.currentPath === '/private/tmp/nc8x-demo' && NC.state.rows.length > 0,
        'missing configured stub default falls back to the writable demo tree', NC.state.currentPath);
      delete window.__ncDefaultPath;
      check(NC.configuredDefaultPath() === TARGET,
        'configuredDefaultPath() returns the built-in default when unset');
    } catch (e) {
      out.ok = false;
      out.errors.push(clampErr(e));
    }
    const d = document.createElement('div');
    d.id = 'test-result';
    d.textContent = 'FBTEST ' + JSON.stringify(out);
    document.body.appendChild(d);
  });
})()
</script></body>`;
const testHtml = html.replace('</body>', harness);
const work = fs.mkdtempSync(path.join(TMPROOT, 'fb-listdir-test-'));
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
catch (e) { console.error('FAIL parse FBTEST JSON: ' + e + '\n' + m[1].slice(0, 500)); process.exit(1); }
try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}

let pass = 0, fail = 0;
for (const c of report.checks || []) {
  if (c.ok) { pass++; console.log('ok   ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
  else { fail++; console.log('FAIL ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
}
for (const e of report.errors || []) { fail++; console.log('FAIL harness error: ' + e); }
if (!report.ok && fail === 0) { fail++; console.log('FAIL report.ok is false'); }
console.log('test_filebrowser_listdir: ' + (pass + fail) + ' checks, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
