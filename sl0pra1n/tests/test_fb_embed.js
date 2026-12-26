/* test_fb_embed: headless-Chromium checks for the post-exploit Load Browser
   button embedded in w18-gcquiet4-gck-quiet2-pq.html.

   Covers:
     1. static page contracts: the launcher lives inside the existing last
        inline script (no new script element, body still 3 element children,
        no viewport meta added), exposes the "Load Browser" button label, and
        wraps __goWrite to mount only after the landing promise settles;
     2. dynamic harness (served same-origin over local HTTP so the real
        /tools/filebrowser.html is fetched): button absent before __goWrite
        settles, present after; clicking with no window.sys explains and
        mounts nothing; clicking with the bridged live sys opens the srcdoc
        iframe scaled from 390 CSS px to the 980 px layout viewport; iframe
        bridge carries window.sys/NCSYS/w18info/__ncTmpRoot; filebrowser boots
        live at /private/preboot/Cryptexes/OS with the close pill in the
        statusbar; re-click reuses the same iframe (no second fetch); close
        hides without host navigation/reload and destroys the iframe; after a
        simulated #w18ui panel body.replaceChildren the button/overlay
        reattach, a reopen mounts a fresh iframe (refetch), and the panel
        stays;
     3. parent __ncDefaultPath override propagates through the srcdoc boot
        script (second harness?default=over) and the iframe starts at
        /private/preboot/Cryptexes/OS/System.

   Run: node tests/test_fb_embed.js
*/
'use strict';
const fs = require('fs');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const PAGE_PATH = path.join(ROOT, 'w18-gcquiet4-gck-quiet2-pq.html');
const FB_PATH = path.join(ROOT, 'tools', 'filebrowser.html');
const CHROME = process.env.CHROMIUM || '/usr/bin/chromium';
const TMPROOT = path.join(ROOT, 'tmp');
fs.mkdirSync(TMPROOT, { recursive: true });

const pageHtml = fs.readFileSync(PAGE_PATH, 'utf8');
const marker = '/* ===== embedded file browser launcher';
const start = pageHtml.indexOf(marker);
const end = start >= 0 ? pageHtml.indexOf('</script>', start) : -1;
if (start < 0 || end < 0) {
  console.error('FAIL launcher script marker not found in page');
  process.exit(1);
}
const embedJs = pageHtml.slice(start, end);

let pass = 0, fail = 0;
function ok(cond, name, detail) {
  if (cond) { pass++; console.log('ok   ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' — ' + detail : '')); }
}

/* ---- 1. static page contracts ---- */
ok(/Load Browser/.test(embedJs) && /nc8x-load-browser/.test(embedJs),
  'launcher source carries the Load Browser button');
ok(!/<meta[^>]+name=["']viewport/i.test(pageHtml),
  'chain page still has no viewport meta');
ok((pageHtml.match(/<script(?=[\s>])/g) || []).length === 4,
  'no new <script> element added (4 blocks, launcher appended to the last)',
  String((pageHtml.match(/<script(?=[\s>])/g) || []).length));
ok(!/<script/i.test(embedJs), 'launcher source embeds no literal <script> tag');
ok(pageHtml.indexOf('</script></div></body></html>') === pageHtml.lastIndexOf('</script>'),
  'launcher stays inside #gc-ballast before the existing closing div/body');
ok(/<body><pre id="result"><\/pre><div id="gc-frames"><\/div><div id="gc-ballast"/.test(pageHtml),
  'body still starts with exactly pre#result, #gc-frames, #gc-ballast');
ok(/__ncLoadBrowser\s*=/.test(embedJs) && /__ncCloseBrowser\s*=/.test(embedJs),
  'launcher exposes open/close hooks');
ok(/function QEND\(\)\{ QARM=false; qflush\(1\); try\{ if\(window\.__ncFbBoot\) setTimeout\(window\.__ncFbBoot,0\); \}catch\(e\)\{\} \}/.test(pageHtml),
  'QEND (post /pl/restored + /budget) queues __ncFbBoot');
ok(/function __ncFbBoot\(\) \{/.test(embedJs) && /setTimeout\(mountButton, 0\)/.test(embedJs),
  'launcher is a lazy function and mounts its button in a queued task');
ok(/transformOrigin\s*=\s*'0 0'/.test(embedJs) && /:\s*390;/.test(embedJs) &&
   /contentWidth\(\)/.test(embedJs),
  'iframe uses the 390 CSS px phone width + transform-origin 0 0');
ok(/parent\.window\.sys/.test(embedJs) && /parent\.NCSYS/.test(embedJs) &&
   /parent\.w18info/.test(embedJs) && /parent\.__ncTmpRoot/.test(embedJs),
  'srcdoc bridge wires sys/NCSYS/w18info/__ncTmpRoot');

/* ---- 2/3. shared harness ---- */
function makeHarness(overdefault) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>fb embed harness</title></head>
<body><pre id="result"></pre><div id="gc-frames"></div><div id="gc-ballast">
<script>
window.__H = { overdefault: ${JSON.stringify(overdefault || '')} };
window.__marker = 1;
window.w18info = { base: '0x10f25ba80', stage: 'installed' };
window.__ncTmpRoot = '/private/var/mobile/Containers/Data/PluginKitPlugin/F59AB143-D37E-4AF6-BEB2-224BEB131109/tmp';
if (window.__H.overdefault) window.__ncDefaultPath = window.__H.overdefault;
var TARGET = '/private/preboot/Cryptexes/OS';
var APPEX = TARGET + '/System/Library/ExtensionKit/Extensions/WebContentExtension.appex';
var DIRS = {};
DIRS[TARGET] = ['System', 'OSVersion.plist'];
DIRS[TARGET + '/System'] = ['Library', 'SystemVersion.plist'];
DIRS[APPEX] = ['com.apple.WebKit.WebContent', 'Info.plist'];
DIRS['/'] = ['private', 'System'];
function clean(p) { return String(p == null ? '' : p).replace(/\\/+$/, '') || '/'; }
function isDir(p) { p = clean(p); return p === '/' || p === TARGET || p === TARGET + '/System' || p === APPEX || p === TARGET + '/System/Library' || p === TARGET + '/System/Library/ExtensionKit' || p === TARGET + '/System/Library/ExtensionKit/Extensions'; }
function mkStat(p, d) {
  var now = 1700000000;
  return { mode: d ? '0o40755' : '0o100644', modeHex: d ? '0x41ed' : '0x81a4', nlink: d ? 2 : 1,
    ino: '0x100', uid: 0, gid: 0, size: d ? 128 : 32, birth: now, mtime: now, ctime: now,
    birthIso: '2026-12-10T08:00:00Z', mtimeIso: '2026-12-10T08:00:00Z' };
}
var sysCalls = [];
window.sys = {
  __fake: 1,
  getcwd: function () { return APPEX; },
  status: function () { return { ok: true, tmp: null, cwd: APPEX, slots: {}, bad: [] }; },
  geteuid: function () { return 501; },
  getuid: function () { return 501; },
  getgid: function () { return 501; },
  getegid: function () { return 501; },
  id: function () { return { euid: 501, uid: 501, gid: 501, egid: 501 }; },
  stat64: function (p) { return { e: 'ENOENT', path: clean(p) }; },
  lstat64: function (p) {
    p = clean(p);
    var parent = p.slice(0, p.lastIndexOf('/')) || '/';
    var name = p.slice(p.lastIndexOf('/') + 1);
    if (DIRS[parent] && DIRS[parent].indexOf(name) >= 0) return mkStat(p, isDir(p));
    if (p === TARGET || p === TARGET + '/System' || p === APPEX) return mkStat(p, true);
    return { e: 'ENOENT', path: p };
  },
  listdir: function (p, o) {
    sysCalls.push(clean(String(p)));
    p = clean(String(p));
    if (!DIRS[p]) return { e: 'nofd', denied: true, path: p };
    var entries = DIRS[p].map(function (n) {
      var full = (p === '/' ? '' : p) + '/' + n;
      return { name: n, type: isDir(full) ? 'dir' : 'file' };
    });
    return { path: p + '/', entries: entries, count: entries.length, batches: 1, done: true, gap: 0 };
  }
};
window.sys.stat64 = function (p) {
  var r = window.sys.lstat64(p);
  return r && r.e ? r : r;
};
window.NCSYS = window.sys;
window.__goStarted = 0;
window.__goFinished = 0;
window.__goWrite = async function () {
  window.__goStarted = 1;
  await new Promise(function (r) { setTimeout(r, 10); });
  window.__goFinished = 1;
};
</script>
<script>
${embedJs}
</script>
</div>
<script>
(function () {
  var out = { ok: true, checks: [], errors: [] };
  function check(cond, name, detail) {
    out.checks.push({ ok: !!cond, name: name, detail: detail == null ? '' : String(detail) });
    if (!cond) out.ok = false;
  }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function waitFor(fn, ms, label) {
    var t0 = Date.now();
    return new Promise(function (resolve, reject) {
      (function step() {
        var v;
        try { v = fn(); } catch (e) { v = null; }
        if (v) return resolve(v);
        if (Date.now() - t0 > ms) return reject(new Error('timeout waiting for ' + label));
        setTimeout(step, 40);
      })();
    });
  }
  try {
    const initialHref = location.href;
    let fetchCount = 0;
    const origFetch = window.fetch.bind(window);
    window.fetch = function () {
      fetchCount++;
      return origFetch.apply(null, arguments);
    };
    (async function () {
      try {
        check(!document.getElementById('nc8x-load-browser'),
          'Load Browser button is absent until post-exploit mount');
        await window.__goWrite();
        await sleep(40);
        check(!document.getElementById('nc8x-load-browser'),
          'button stays absent while __goWrite is not followed by QEND');
        window.__ncFbBoot();
        const btn = await waitFor(function () { return document.getElementById('nc8x-load-browser'); }, 3000, 'button');
        check(btn && btn.textContent === 'Load Browser', 'button label is Load Browser', btn && btn.textContent);
        check(window.__fbButton === btn && typeof window.__ncLoadBrowser === 'function',
          'launcher exposes button + open hook');
        check(!document.getElementById('nc8x-fb-overlay'),
          'no overlay is created before the user clicks');

        // missing window.sys explains and does nothing
        const savedSys = window.sys, savedN = window.NCSYS;
        window.sys = null; window.NCSYS = null;
        btn.click();
        await sleep(60);
        const msg = document.getElementById('nc8x-fb-msg');
        check(msg && /window\.sys is not ready/.test(msg.textContent) && !document.getElementById('nc8x-fb-overlay'),
          'click with no window.sys explains and mounts no iframe',
          msg && msg.textContent);
        window.sys = savedSys; window.NCSYS = savedN;
        if (msg) msg.style.display = 'none';

        btn.click();
        const frame = await waitFor(function () { return window.__fbFrame; }, 5000, 'iframe');
        await waitFor(function () {
          try {
            const w = frame.contentWindow;
            return w && w.NC8X && w.NC8X.state && w.NC8X.state.currentPath;
          } catch (e) { return false; }
        }, 6000, 'iframe filebrowser init');
        const root = document.getElementById('nc8x-fb-overlay');
        check(root && root.style.display === 'block', 'overlay is displayed after click');
        check(frame.id === 'nc8x-fb-frame' && frame.parentNode === root,
          'real filebrowser iframe is mounted in the overlay');
        check(fetchCount === 1, 'filebrowser fetched once', fetchCount);
        const iw = frame.contentWindow;
        check(iw.innerWidth === 390, 'iframe content viewport is 390 CSS px', iw.innerWidth);
        check(iw.matchMedia('(max-width:640px)').matches &&
              iw.matchMedia('(max-width:420px)').matches,
          'iframe hits the phone mobile breakpoints');
        await sleep(520); // let the cosmetic overlay launch animation settle
        const sc = frame.getBoundingClientRect();
        const scale = window.innerWidth / 390;
        check(Math.abs(sc.width - window.innerWidth) < 2 && Math.abs(sc.height - window.innerHeight) < 2,
          'scaled iframe covers the host layout viewport',
          JSON.stringify({ rect: [Math.round(sc.width), Math.round(sc.height)], host: [window.innerWidth, window.innerHeight] }));
        check(Math.abs(window.__fbScale.scale - scale) < 0.001,
          'iframe scale matches innerWidth/390', window.__fbScale.scale);
        check(iw.sys === window.sys && iw.NCSYS === window.NCSYS &&
              iw.w18info === window.w18info && iw.__ncTmpRoot === window.__ncTmpRoot,
          'srcdoc bridge carries sys/NCSYS/w18info/__ncTmpRoot');
        check(iw.NC8X.Backend.kind === 'live', 'filebrowser initialized with the live backend', iw.NC8X.Backend.kind);
        const wantStart = window.__H.overdefault || TARGET;
        const wantRow = window.__H.overdefault ? 'Library' : 'System';
        check(iw.NC8X.state.currentPath === wantStart,
          'iframe starts at the expected default path', iw.NC8X.state.currentPath);
        check(iw.NC8X.state.rows.some(function (r) { return r.name === wantRow; }),
          'default path rows are rendered in the iframe',
          iw.NC8X.state.rows.map(function (r) { return r.name; }).join(','));
        const closeBtn = iw.document.getElementById('nc-fb-close');
        check(!!closeBtn && closeBtn.parentNode && closeBtn.parentNode.id === 'nc-fb-appbar' &&
              /Home/.test(closeBtn.textContent || '') &&
              !!iw.document.querySelector('#nc-fb-appbar .nc-fb-title') &&
              /Native Files/.test(iw.document.querySelector('#nc-fb-appbar .nc-fb-title').textContent || ''),
          'in-iframe appbar Home button + Native Files title are present');

        // idempotent click reuses the same iframe and does not refetch
        btn.click();
        await sleep(60);
        check(window.__fbFrame === frame && fetchCount === 1 && root.style.display === 'block',
          'clicking Load Browser again reuses/focuses the same iframe');
        btn.click();
        await sleep(30);
        check(window.__fbFrame === frame && fetchCount === 1,
          'repeated clicks remain idempotent');

        // close via the in-iframe pill, no host navigation/reload
        closeBtn.click();
        await sleep(60);
        check(root.style.display === 'none', 'in-iframe Close hides the overlay');
        check(window.__fbFrame === null && !document.getElementById('nc8x-fb-frame'),
          'close destroys the filebrowser iframe');
        check(btn.style.display !== 'none' && btn.parentNode === document.body,
          'Load Browser button is visible again after close');
        check(location.href === initialHref && window.__marker === 1,
          'host page did not navigate or reload');

        // simulate the evidence panel replacing body children
        const panel = document.createElement('div');
        panel.id = 'w18ui';
        panel.textContent = 'panel';
        document.body.replaceChildren(panel);
        await sleep(80);
        check(document.getElementById('w18ui') === panel, 'simulated debug panel remains in the DOM');
        check(document.getElementById('nc8x-load-browser') === btn && btn.parentNode === document.body,
          'button reattaches beside the panel after body.replaceChildren');
        btn.click();
        await waitFor(function () { return root.parentNode === document.body && root.style.display === 'block'; }, 2000, 'overlay reattach');
        const frame2 = await waitFor(function () {
          return window.__fbFrame && window.__fbFrame !== frame ? window.__fbFrame : null;
        }, 5000, 'fresh iframe after reopen');
        await waitFor(function () {
          try {
            const w = frame2.contentWindow;
            return w && w.NC8X && w.NC8X.state && w.NC8X.state.currentPath;
          } catch (e) { return false; }
        }, 6000, 'reopened iframe filebrowser init');
        const iw2 = frame2.contentWindow;
        check(window.__fbFrame === frame2 && frame2.parentNode === root && fetchCount === 2,
          'reopening after panel attach mounts a fresh iframe (refetch)',
          'fetchCount=' + fetchCount);
        check(document.getElementById('w18ui') === panel, 'debug panel preserved while browser is open');
        const closeBtn2 = frame2.contentWindow.document.getElementById('nc-fb-close');
        check(!!closeBtn2, 'reopened iframe has its close pill');
        if (closeBtn2) closeBtn2.click(); else closeBtn.click();
        await sleep(40);

        if (window.__H.overdefault) {
          check(iw2.NC8X.configuredDefaultPath() === window.__H.overdefault,
            'parent __ncDefaultPath propagated into the iframe',
            iw2.NC8X.configuredDefaultPath());
          check(iw2.NC8X.state.currentPath === window.__H.overdefault,
            'iframe default path honors the parent override',
            iw2.NC8X.state.currentPath);
        }
      } catch (e) {
        out.ok = false;
        out.errors.push(String(e && (e.stack || e.message) || e));
      }
      const d = document.createElement('div');
      d.id = 'harness-result';
      d.textContent = 'FBEMBED ' + JSON.stringify(out);
      document.body.appendChild(d);
    })();
  } catch (e) {
    out.ok = false;
    out.errors.push(String(e && (e.stack || e.message) || e));
    const d = document.createElement('div');
    d.id = 'harness-result';
    d.textContent = 'FBEMBED ' + JSON.stringify(out);
    document.body.appendChild(d);
  }
})();
</script>
</body></html>`;
}

function runChromium(url) {
  return new Promise(function (resolve) {
    const args = [
      '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
      '--window-size=980,1741', '--virtual-time-budget=15000', '--dump-dom', url
    ];
    const p = spawn(CHROME, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', function (d) { out += d; });
    p.stderr.on('data', function (d) { err += d; });
    p.on('close', function (code) {
      const m = /FBEMBED (\{[\s\S]*?\})<\/div>/.exec(out) || /FBEMBED (\{[\s\S]*?\})/.exec(out);
      if (!m) {
        resolve({ parseError: 'no FBEMBED result (rc=' + code + ')\n' + err.slice(-1200) });
      } else {
        try {
          const txt = m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&')
            .replace(/&lt;/g, '<').replace(/&gt;/g, '>');
          resolve(JSON.parse(txt));
        } catch (e) { resolve({ parseError: 'bad FBEMBED JSON: ' + e + ' ' + m[1].slice(0, 300) }); }
      }
    });
  });
}

(async function main() {
  const fbHtml = fs.readFileSync(FB_PATH);
  const server = http.createServer(function (req, res) {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/tools/filebrowser.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(fbHtml);
      return;
    }
    if (u.pathname === '/harness.html') {
      const over = u.searchParams.get('default') === 'over'
        ? '/private/preboot/Cryptexes/OS/System' : '';
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(makeHarness(over));
      return;
    }
    res.writeHead(404); res.end('not found');
  });
  await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
  const port = server.address().port;
  try {
    for (const q of ['', '?default=over']) {
      const rep = await runChromium('http://127.0.0.1:' + port + '/harness.html' + q);
      if (rep.parseError) {
        fail++;
        console.log('FAIL harness' + q + ': ' + rep.parseError);
        continue;
      }
      for (const c of rep.checks || []) {
        if (c.ok) { pass++; console.log('ok   ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
        else { fail++; console.log('FAIL ' + c.name + (c.detail ? ' — ' + c.detail : '')); }
      }
      for (const e of rep.errors || []) { fail++; console.log('FAIL harness' + q + ' error: ' + e); }
      if (!rep.ok && fail === 0) { fail++; console.log('FAIL harness' + q + ' report.ok=false'); }
    }
  } finally {
    server.close();
  }
  console.log('test_fb_embed: ' + (pass + fail) + ' checks, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})();
