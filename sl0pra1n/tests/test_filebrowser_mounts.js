/* test_filebrowser_mounts: headless-Chromium checks for the Mounts & Devices
   panel (statfs/fstatfs/mounts) and the nc127 tour wiring in
   tools/filebrowser.html.

   Covers:
     1. byte formatting + mount dedupe by mountpoint/fsid;
     2. stub backend: realistic APFS/devfs mount samples, Mounts sheet with
        fields (fstype/device/mountpoint/flags/flagsList/bsize/iosize/blocks/
        free/avail/fsid/owner/type/fssubtype), current-path sidebar + folder/
        file preview mount info, fstatfs on an open dir fd, and the 43/43
        stub tour (statfs/fstatfs/mounts/mkpath/dup all PASS);
     3. simulated live backend (Air-like): duplicate mounts are deduped,
        per-path failures are honest and do not abort the view, fstatfs runs
        on the opendir fd, current path is statfs'd, live tour covers 41/41
        with repair called read-only only (no defuse beacon), mkpath ok:false
        is a SKIP (not FAIL), and dup closes its kept fd (no leak);
     4. 390px mobile layout: no horizontal overflow in the modal or cards.

   Run: node tests/test_filebrowser_mounts.js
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
      await waitFor(function () { return window.NC8X && window.NC8X.state && window.NC8X.state.currentPath; }, 5000, 'NC8X init');
      const NC = window.NC8X;
      const stub = NC.StubBackend;
      const CORE = ['help','repair','status','geteuid','getuid','getgid','getegid','id',
        'stat64','lstat64','fstat64','getcwd','access','probe','open','close','read',
        'write','lseek','urandom','hosts','unlink','mkdir','rmdir','chmod','readlink',
        'writev','mkstemp','mkdtemp','rename','fchmod','ftruncate'];
      const LIVE_TMP = '/private/var/mobile/Containers/Data/PluginKitPlugin/F59AB143-D37E-4AF6-BEB2-224BEB131109/tmp';

      /* ---- 0. helpers ---- */
      check(NC.fmtBytes(4096) === '4.0 KiB', 'fmtBytes(4096) -> 4.0 KiB', NC.fmtBytes(4096));
      check(NC.fmtBytes(64 * 1024 * 1024 * 1024) === '64.0 GiB', 'fmtBytes(64 GiB) works for large sizes', NC.fmtBytes(64 * 1024 * 1024 * 1024));
      const dupList = [
        { mntonname: '/', fsidHex: '0x1a01000004', mntfromname: '/dev/disk1s1' },
        { mntonname: '/', fsidHex: '0x1a01000004', mntfromname: '/dev/disk1s1' },
        { mntonname: '/private/var', fsidHex: '0x1a01000004', mntfromname: '/dev/disk1s2' },
        { mntonname: '/dev', fsidHex: '0x133944de30', mntfromname: 'devfs' },
        { mntonname: '/dev', fsidHex: '0x9999', mntfromname: 'devfs' }
      ];
      const dd = NC.dedupeMounts(dupList);
      check(dd.length === 2 && dd[0].mntonname === '/' && dd[1].mntonname === '/dev',
        'dedupeMounts dedupes by mountpoint/fsid', JSON.stringify(dd.map(function (x) { return x.mntonname + '|' + x.fsidHex; })));

      /* ---- 1. stub backend: mounts sheet + current-path info ---- */
      const mntTxt = document.getElementById('mountNote').textContent;
      check(/apfs/.test(mntTxt) && /\\/private\\/preboot/.test(mntTxt) && /\\/dev\\/disk1s5/.test(mntTxt),
        'sidebar current-path mount note shows apfs /private/preboot /dev/disk1s5', mntTxt);

      const sdata = await NC.openMountsPanel();
      await new Promise(function (r) { setTimeout(r, 30); });
      const modalOpen = !document.getElementById('modalOverlay').hidden;
      const modalBodyTxt = document.getElementById('modalBody').textContent;
      check(modalOpen && /Mounts & Devices/.test(document.getElementById('modalTitle').textContent),
        'toolbar/API opens the Mounts & Devices sheet');
      check(document.querySelectorAll('.mount-card').length === 5,
        'stub mounts panel renders 5 deduped mount cards', document.querySelectorAll('.mount-card').length);
      check(/apfs/.test(modalBodyTxt) && /\\/dev\\/disk1s1/.test(modalBodyTxt) && /\\/dev\\/disk1s2/.test(modalBodyTxt) &&
            /\\/dev\\/disk1s5/.test(modalBodyTxt) && /\\/dev\\/disk1s7/.test(modalBodyTxt) && /devfs/.test(modalBodyTxt),
        'stub mount cards show real-like devices/filesystems');
      check(/RDONLY/.test(modalBodyTxt) && /JOURNALED/.test(modalBodyTxt) && /DONTBROWSE/.test(modalBodyTxt),
        'mount cards show flagsList badges (RDONLY/JOURNALED/DONTBROWSE)');
      check(/blocks 62263999/.test(modalBodyTxt) && /bfree 52900000/.test(modalBodyTxt) &&
            /bavail/.test(modalBodyTxt) && /bsize|Block \\/ IO size/i.test(modalBodyTxt) &&
            /fsid/i.test(modalBodyTxt) && /Owner \\/ type \\/ subtype/.test(modalBodyTxt),
        'mount cards show raw block/bfree/bavail, bsize/iosize, fsid, owner/type/fssubtype');
      check(/Current path/.test(modalBodyTxt) && /fstatfs\\(open/.test(modalBodyTxt) &&
            /\\/private\\/preboot/.test(modalBodyTxt),
        'mounts panel includes current path and fstatfs(open fd)');
      check(sdata && sdata.mounts && sdata.mounts.length === 5 && sdata.errors.length === 0,
        'collectMountData: 5 stub mounts, 0 path errors', sdata && JSON.stringify({ m: sdata.mounts.length, e: sdata.errors.length }));
      check(NC.state.currentMount && !NC.state.currentMount.res.e && NC.state.currentMount.res.fstypename === 'apfs',
        'state.currentMount updated from statfs(currentPath)');
      const hasFdFs = NC.logs.some(function (l) { return l.method === 'fstatfs' && l.backend === 'stub' && l.result && !l.result.e; });
      check(hasFdFs, 'stub fstatfs called on the open directory fd');

      /* folder preview shows backing mount; file preview includes fstatfs */
      NC.closeModal(true);
      await NC.selectRowByPath('/private/preboot/Cryptexes/OS/System', { preview: false });
      await new Promise(function (r) { setTimeout(r, 20); });
      const folderTxt = document.getElementById('inspectorBody').textContent;
      check(/Backing mount|Mount/.test(folderTxt) && /apfs/.test(folderTxt) && /\\/dev\\/disk1s5/.test(folderTxt),
        'folder preview shows backing mount info', folderTxt.slice(0, 180));
      await NC.navigate('/etc/hosts');
      await new Promise(function (r) { setTimeout(r, 30); });
      const fp = NC.state.preview;
      check(fp && fp.status === 'ok' && fp.fstatfs && !fp.fstatfs.e && fp.fstatfs.fstypename === 'apfs',
        'file preview calls fstatfs(fd) and stores backing mount', fp && JSON.stringify(fp.fstatfs && { t: fp.fstatfs.fstypename, m: fp.fstatfs.mntonname }));
      const fileInsp = document.getElementById('inspectorBody').textContent;
      check(/Mount/.test(fileInsp) && /apfs/.test(fileInsp) && /\\/dev\\/disk1s1/.test(fileInsp),
        'file preview inspector shows backing mount/device', fileInsp.slice(0, 180));

      /* ---- 2. stub tour: 43/43, every new step PASS ---- */
      NC.logs.length = 0;
      await NC.runDemoTour();
      let t = NC.state.lastTour;
      const tourSteps = t ? t.steps : [];
      const stepByName = function (re) { return tourSteps.find(function (s) { return re.test(s.name); }); };
      check(t && t.failed === 0 && t.skipped === 0, 'stub tour has 0 failed / 0 skipped', t && JSON.stringify({ p: t.passed, f: t.failed, s: t.skipped }));
      check(t && t.covered.length === t.supported.length && t.supported.length === 43 &&
            t.supported.indexOf('statfs') >= 0 && t.supported.indexOf('fstatfs') >= 0 &&
            t.supported.indexOf('mounts') >= 0 && t.supported.indexOf('mkpath') >= 0 && t.supported.indexOf('dup') >= 0,
        'stub tour covers 43/43 incl. statfs/fstatfs/mounts/mkpath/dup', t && (t.covered.length + '/' + t.supported.length));
      check(stepByName(/statfs \\+ fstatfs \\+ mounts/) && stepByName(/statfs \\+ fstatfs \\+ mounts/).status === 'PASS',
        'stub tour statfs/fstatfs/mounts step PASS', stepByName(/statfs/) && stepByName(/statfs/).detail);
      check(stepByName(/^mkpath/) && stepByName(/^mkpath/).status === 'PASS',
        'stub tour mkpath step PASS', stepByName(/^mkpath/) && stepByName(/^mkpath/).detail);
      check(stepByName(/^dup\\(fd\\)/) && stepByName(/^dup\\(fd\\)/).status === 'PASS',
        'stub tour dup step PASS', stepByName(/^dup/) && stepByName(/^dup/).detail);
      NC.closeModal(true);

      /* ---- 3. simulated live backend (Air-like mounts, errors, dedupe) ---- */
      const LIVE_PATHS = [];
      let liveRepairCalls = 0, liveDefuseCalls = 0;
      let liveFstatfsCalled = false, liveClosedirCalled = false;
      const airRoot = {
        ok: true, size: 2168, bsize: 4096, iosize: 1048576,
        blocks: 62263999, bfree: 52900000, bavail: 52900000,
        files: 317477774, ffree: 317008080, fsid: [16777220, 26], fsidHex: '0x1a01000004',
        owner: 0, type: 25, flags: 0x4480d009, flagsHex: '0x4480d009',
        flagsList: ['RDONLY', 'NOSUID', 'LOCAL', 'DOVOLFS', 'JOURNALED', 'SNAPSHOT'],
        fssubtype: 0, fstypename: 'apfs', mntonname: '/', mntfromname: '/dev/disk1s1', flagsExt: 0,
        reserved: [0,0,0,0,0,0,0], path: '/', n: 0
      };
      const airVar = {
        ok: true, size: 2168, bsize: 4096, iosize: 1048576,
        blocks: 14200812, bfree: 7925202, bavail: 7925202,
        files: 317036143, ffree: 317008080, fsid: [16777225, 26], fsidHex: '0x1a01000009',
        owner: 0, type: 26, flags: 0x14809098, flagsHex: '0x14809098',
        flagsList: ['NOSUID', 'NODEV', 'LOCAL', 'DOVOLFS', 'JOURNALED'],
        fssubtype: 0, fstypename: 'apfs', mntonname: '/private/var', mntfromname: '/dev/disk1s2', flagsExt: 0,
        reserved: [0,0,0,0,0,0,0], path: '/private/var', n: 0
      };
      const airDev = {
        ok: true, size: 2168, bsize: 512, iosize: 512,
        blocks: 83, bfree: 0, bavail: 0, files: 144, ffree: 0,
        fsid: [0x3944de30, 19], fsidHex: '0x133944de30', owner: 0, type: 19,
        flags: 0x101008, flagsHex: '0x101008', flagsList: ['NOSUID', 'LOCAL', 'DONTBROWSE'],
        fssubtype: 0, fstypename: 'devfs', mntonname: '/dev', mntfromname: 'devfs', flagsExt: 0,
        reserved: [0,0,0,0,0,0,0], path: '/dev', n: 0
      };
      function makeFake(opts) {
        opts = opts || {};
        const fake = {};
        CORE.forEach(function (k) { if (typeof stub[k] === 'function') fake[k] = stub[k].bind(stub); });
        ['listdir','opendir','readdir','closedir','dup','statfs','fstatfs','mounts','mkpath'].forEach(function (k) {
          if (typeof stub[k] === 'function') fake[k] = stub[k].bind(stub);
        });
        const origProbe = stub.probe.bind(stub);
        fake.probe = function (p, flags, o) {
          if (typeof p === 'string' && p.indexOf(LIVE_TMP + '/') === 0)
            return origProbe('/private/tmp/nc8x-demo/nc8x-live', flags, o);
          return origProbe(p, flags, o);
        };
        const origMkdir = stub.mkdir.bind(stub);
        fake.mkdir = function (p, mode) {
          if (typeof p === 'string' && p.indexOf(LIVE_TMP + '/') === 0)
            return { kind: 'mkdir', ok: true, before: null, after: { mode: '0o40755' }, path: String(p) };
          return origMkdir(p, mode);
        };
        fake.mounts = function (paths) {
          LIVE_PATHS.length = 0;
          (paths || []).forEach(function (p) { LIVE_PATHS.push(p); });
          return {
            count: 4,
            mounts: [airRoot, Object.assign({}, airRoot), airVar, Object.assign({}, airVar), airDev],
            errors: [
              { path: '/private/preboot', e: 'failed', note: 'statfs wrote nothing (simulated absent/denied)' },
              { path: '/tmp', e: 'failed', note: 'statfs wrote nothing (simulated)' }
            ]
          };
        };
        fake.statfs = function (p) {
          if (p === '/') return Object.assign({}, airRoot, { path: '/' });
          if (p === '/dev') return Object.assign({}, airDev, { path: '/dev' });
          return Object.assign({}, airRoot, { path: p });
        };
        fake.fstatfs = function (fd) {
          liveFstatfsCalled = true;
          return Object.assign({}, airRoot, { fd: fd, path: '/' });
        };
        fake.opendir = function (p) {
          const r = stub.opendir(p);
          if (r && !r.e) { r.fd = 3; r.path = String(p || '/'); }
          return r;
        };
        fake.closedir = function (id) { liveClosedirCalled = true; return stub.closedir(id); };
        fake.repair = function (o) {
          liveRepairCalls++;
          if (o && o.readOnly === true) return { armed: null, healed: 0, docs: 0, cleared: 0, sh: 0, ds: 0, why: null, readOnly: true, note: 'read-only probe' };
          liveDefuseCalls++;
          return { armed: 1, healed: 0, docs: 4, cleared: 0, sh: 0, ds: 0, why: null };
        };
        /* Air mkpath: callable/gated but creates nothing -> honest SKIP */
        fake.mkpath = function (p, mode) {
          return { kind: 'mkpath', path: String(p), mode: '0o755', n: 27, ok: false, after: null,
            levels: [{ path: String(p), ok: false, mode: null, ino: null }],
            note: 'simulated Air mkpath: sandbox/native failure, no dirs created' };
        };
        fake.getcwd = function () { return '/private/preboot/Cryptexes/OS'; };
        return fake;
      }
      window.__ncTmpRoot = LIVE_TMP;
      const fake = makeFake();
      window.sys = fake; window.NCSYS = fake;
      await NC.switchBackend('live');
      check(NC.Backend.kind === 'live' && NC.caps.statfs && NC.caps.fstatfs && NC.caps.mounts && NC.caps.mkpath && NC.caps.dup,
        'live caps expose statfs/fstatfs/mounts/mkpath/dup', JSON.stringify({ s: NC.caps.statfs, f: NC.caps.fstatfs, m: NC.caps.mounts, k: NC.caps.mkpath, d: NC.caps.dup }));
      check(NC.state.currentPath === '/private/preboot/Cryptexes/OS' && NC.state.rows.length > 0,
        'live default Cryptexes/OS listing remains intact', NC.state.currentPath + ' rows=' + NC.state.rows.map(function (r) { return r.name; }).join(','));
      const liveFavs = (NC.state.favs || []).filter(function (f) { return f.path; });
      const liveFavPaths = liveFavs.map(function (f) { return f.path; });
      check(liveFavPaths.indexOf('/') >= 0 && liveFavPaths.indexOf('/private/var') >= 0 &&
            liveFavPaths.indexOf('/dev') < 0 && liveFavPaths.indexOf('/etc') < 0,
        'live sidebar uses browsable mount locations and drops /dev + /etc',
        JSON.stringify(liveFavPaths));
      check(liveFavPaths.indexOf('/etc/hosts') >= 0 &&
            liveFavPaths.indexOf('/System/Library/CoreServices/SystemVersion.plist') >= 0,
        'live sidebar exposes known blob-friendly test files', JSON.stringify(liveFavPaths));
      const blobBtnLive = document.getElementById('blobReadBtn');
      check(!!blobBtnLive && blobBtnLive.disabled === true,
        'main toolbar blob button exists and stays disabled without live coreipc');

      NC.logs.length = 0;
      const ldata = await NC.openMountsPanel();
      await new Promise(function (r) { setTimeout(r, 30); });
      const ltxt = document.getElementById('modalBody').textContent;
      check(ldata && ldata.mounts.length === 3 && ldata.rawCount === 5,
        'live panel dedupes 5 raw rows to 3 unique mounts', ldata && JSON.stringify({ dedup: ldata.mounts.length, raw: ldata.rawCount }));
      check(document.querySelectorAll('.mount-card').length === 3,
        'live panel renders 3 deduped mount cards', document.querySelectorAll('.mount-card').length);
      check(/\\/dev\\/disk1s1/.test(ltxt) && /\\/dev\\/disk1s2/.test(ltxt) && /devfs/.test(ltxt) &&
            /0x4480d009/.test(ltxt) && /237\\.5 GiB/.test(ltxt),
        'live panel shows Air apfs/devfs mounts, flags and human-readable capacity (237.5 GiB)');
      check(/\\/private\\/preboot/.test(ltxt) && /failed/.test(ltxt) && /Per-path probe errors \\(2\\)/.test(ltxt) &&
            /failed \\(absent path or sandbox denied\\)/.test(ltxt),
        'live panel shows honest per-path errors without failing the whole view');
      check(ldata.errors.length === 2 && LIVE_PATHS.indexOf('/private/preboot/Cryptexes/OS') >= 0 &&
            LIVE_PATHS.indexOf('/dev') >= 0 && LIVE_PATHS.indexOf('/tmp') >= 0,
        'mounts() probed the candidate paths including Cryptexes/OS /dev /tmp', JSON.stringify(LIVE_PATHS));
      check(liveFstatfsCalled && ldata.dirFstatfs && ldata.dirFstatfs.fstypename === 'apfs' &&
            ldata.dirFstatfs.fd === 3 && ldata.dirFdSource === 'opendir' && liveClosedirCalled,
        'live panel called fstatfs on the opendir fd 3 and closed the dir handle',
        ldata && JSON.stringify({ fd: ldata.dirFstatfs && ldata.dirFstatfs.fd, src: ldata.dirFdSource }));
      check(ldata.current && !ldata.current.res.e && ldata.current.res.fstypename === 'apfs',
        'live panel statfs(currentPath) populates current path info');
      NC.closeModal(true);

      /* live tour: rest coverage, mkpath SKIP, dup PASS (closed), repair read-only */
      NC.logs.length = 0;
      await NC.runDemoTour();
      t = NC.state.lastTour;
      const lsteps = t ? t.steps : [];
      const byName = function (re) { return lsteps.find(function (s) { return re.test(s.name); }); };
      check(t && t.failed === 0, 'live tour has 0 failed', t && JSON.stringify({ passed: t.passed, failed: t.failed, skipped: t.skipped }));
      check(t && t.covered.length === t.supported.length && t.supported.length === 41 && t.missing.length === 0,
        'live tour covers 41/41 supported methods', t && (t.covered.length + '/' + t.supported.length + ' missing=' + t.missing.join(',')));
      const stfsStep = byName(/statfs \\+ fstatfs \\+ mounts/);
      check(stfsStep && stfsStep.status === 'PASS', 'live tour statfs/fstatfs/mounts step PASS', stfsStep && stfsStep.detail);
      const mkStep = byName(/^mkpath/);
      check(mkStep && mkStep.status === 'SKIP' && /ok:false|no dir/i.test(mkStep.detail),
        'live Air mkpath ok:false is an honest SKIP, not FAIL', mkStep && (mkStep.status + ': ' + mkStep.detail));
      const dupStep = byName(/^dup\\(fd\\)/);
      check(dupStep && dupStep.status === 'PASS' && /dup closed/.test(dupStep.detail),
        'live tour dup step PASS and closes the kept dup fd', dupStep && (dupStep.status + ': ' + dupStep.detail));
      check(liveDefuseCalls === 0 && liveRepairCalls >= 1,
        'live tour calls repair read-only only (no defuse pass / beacon)', JSON.stringify({ calls: liveRepairCalls, defuse: liveDefuseCalls }));
      const dupCloseLogs = NC.logs.filter(function (l) { return l.method === 'close' && l.backend === 'live' && l.result && l.result.closed === true; });
      check(dupCloseLogs.length >= 4, 'live tour closes source + dup descriptors cleanly', dupCloseLogs.length);
      NC.closeModal(true);

      /* ---- 4. mobile 390px overflow check ---- */
      const dataMobile = await NC.openMountsPanel();
      await new Promise(function (r) { setTimeout(r, 40); });
      const mb = document.getElementById('modalBody');
      const modal = document.getElementById('modal');
      check(window.innerWidth <= 390, 'test viewport is phone width 390', window.innerWidth);
      check(mb && mb.scrollWidth <= mb.clientWidth + 1,
        'mounts sheet body has no horizontal overflow at 390px', mb && (mb.scrollWidth + ' <= ' + mb.clientWidth));
      check(modal && modal.getBoundingClientRect().right <= window.innerWidth + 1 &&
            modal.getBoundingClientRect().left >= -1,
        'mounts modal fits inside the 390px viewport', modal && JSON.stringify({ l: modal.getBoundingClientRect().left, r: modal.getBoundingClientRect().right }));
      const cards = Array.from(document.querySelectorAll('.mount-card'));
      check(cards.length > 0 && cards.every(function (c) {
        const r = c.getBoundingClientRect();
        return r.right <= window.innerWidth + 1 && c.scrollWidth <= c.clientWidth + 1;
      }), 'every mount card stays within the screen width', cards.length);
      NC.closeModal(true);
    } catch (e) {
      out.ok = false;
      out.errors.push(clampErr(e));
    }
    const d = document.createElement('div');
    d.id = 'test-result';
    d.textContent = 'FBMNT ' + JSON.stringify(out);
    document.body.appendChild(d);
    try { parent.postMessage({ __fbmnt: out }, '*'); } catch (e) {}
  })();
})()
</script></body>`;

const testHtml = html.replace('</body>', harness);
const wrapperHtml = '<!doctype html><html><head><meta charset="utf-8"></head><body><script>\n' +
  'window.addEventListener("message", function (ev) {\n' +
  '  if (!ev.data || !ev.data.__fbmnt) return;\n' +
  '  if (document.getElementById("test-result")) return;\n' +
  '  var d = document.createElement("div"); d.id = "test-result";\n' +
  '  d.textContent = "FBMNT " + JSON.stringify(ev.data.__fbmnt);\n' +
  '  document.body.appendChild(d);\n' +
  '});\n' +
  'var f = document.createElement("iframe");\n' +
  'f.style.cssText = "width:390px;height:800px;border:0";\n' +
  'f.srcdoc = ' + JSON.stringify(testHtml).replace(/<\/script/gi, '<\\/script') + ';\n' +
  'document.body.appendChild(f);\n' +
  '</script></body></html>';
const work = fs.mkdtempSync(path.join(TMPROOT, 'fb-mounts-test-'));
const pagePath = path.join(work, 'index.html');
fs.writeFileSync(pagePath, wrapperHtml);
const res = spawnSync(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
  '--window-size=500,800', '--virtual-time-budget=30000', '--dump-dom', 'file://' + pagePath
], { encoding: 'utf8', timeout: 120000, maxBuffer: 24 * 1024 * 1024 });
let dom = res.stdout || '';
let m = /FBMNT (\{.*?\})<\/div>/.exec(dom);
if (!m) m = /FBMNT (\{[\s\S]*?\})/.exec(dom);
if (!m) {
  console.error('FAIL no FBMNT result (status=' + res.status + ' signal=' + res.signal + ')');
  console.error((res.stderr || '').slice(-1600));
  try { fs.rmSync(work, { recursive: true, force: true }); } catch (e) {}
  process.exit(1);
}
let report;
try {
  report = JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
} catch (e) {
  console.error('FAIL parse FBMNT JSON: ' + e + '\n' + m[1].slice(0, 500));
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
console.log('test_filebrowser_mounts: ' + (pass + fail) + ' checks, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
