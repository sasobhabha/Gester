'use strict';
const fs = require('fs');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');
const ROOT = path.join(__dirname, '..');
const HB = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard.html'));
const INJ = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard_inject.js'));
const BROWSER_DEMO = fs.readFileSync(path.join(ROOT, 'tools', 'browser-demo.html'), 'utf8');
const CHROME = process.env.CHROMIUM || '/usr/bin/chromium';

function standaloneHarness() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb standalone</title></head>
<body style="margin:0;background:#222">
<iframe id="hb" src="/tools/halfboard.html" style="width:390px;height:844px;border:0" title="halfboard"></iframe>
<script>
(function(){
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }
  var f = document.getElementById('hb');
  f.addEventListener('load', function(){
    (async function(){
      try {
        var iw = f.contentWindow, d = iw.document;
        iw.addEventListener('error', function(e){ out.errors.push('iframe error: ' + (e.message || e.error)); });
        iw.addEventListener('unhandledrejection', function(e){ out.errors.push('iframe rejection: ' + e.reason); });
        await sleep(250);
        check(d.title.indexOf('sl0pra1n') === 0, 'title is sl0pra1n', d.title);
        check(!!iw.__halfState && iw.__halfState.mode === 'demo', 'standalone demo mode');
        var gridApps = Array.from(d.querySelectorAll('#appGrid .app')).map(function(b){ return b.querySelector('.label').textContent; });
        check(gridApps.length === 8 && gridApps.join('|') === 'Native Files|Log|Console|Memory|Syscalls|Browser|CoreIPC|Settings',
          '8 visible grid app icons', gridApps.join('|'));
        var gridIds = Array.from(d.querySelectorAll('#appGrid .app')).map(function(b){ return b.getAttribute('data-app'); });
        check(gridIds.join(',') === 'files,log,console,memory,sys,browser,coreipc,settings' &&
              gridIds.indexOf('coreipc') === gridIds.indexOf('settings') - 1,
          'grid app ids (CoreIPC right before Settings)', gridIds.join(','));
        var cipcBtn = d.querySelector('#appGrid [data-app="coreipc"]');
        check(!!cipcBtn && cipcBtn.getAttribute('aria-label') === 'CoreIPC' &&
              cipcBtn.querySelector('.label').textContent === 'CoreIPC' &&
              !!cipcBtn.querySelector('.icon-coreipc'),
          'CoreIPC grid button uses .icon-coreipc, label and aria-label');
        check(!d.querySelector('[data-app="objects"]') && !d.querySelector('.icon-objects'),
          'Objects is embedded inside Memory (no 8th grid/dock app)');
        var hiddenIds = ['spy','strings','sop','clipboard','net','exfil','snapshot','beacon','device'];
        check(hiddenIds.every(function(id){ return !d.querySelector('[data-app="' + id + '"]'); }),
          'hidden apps absent from grid and dock');
        var sysBtn = d.querySelector('#appGrid [data-app="sys"]');
        check(sysBtn.getAttribute('aria-label') === 'Syscalls' && sysBtn.getAttribute('title') === 'Syscalls',
          'Syscalls grid aria-label/title plural');
        var setBtn = d.querySelector('#appGrid [data-app="settings"]');
        check(!!setBtn.querySelector('.icon-settings') && !setBtn.querySelector('.icon-device') &&
              setBtn.getAttribute('aria-label') === 'Settings', 'Settings grid uses gray gear icon');
        check(d.querySelectorAll('.dock .dockbtn').length === 4, '4 dock icons', d.querySelectorAll('.dock .dockbtn').length);
        var dockIds = Array.from(d.querySelectorAll('.dock .dockbtn')).map(function(b){ return b.getAttribute('data-app'); });
        check(dockIds.join(',') === 'files,log,console,settings', 'dock is files/log/console/settings', dockIds.join(','));
        var dockSet = d.querySelector('.dock [data-app="settings"]');
        check(!!dockSet && !!dockSet.querySelector('.icon-settings') && dockSet.getAttribute('aria-label') === 'Settings',
          'dock last icon is gray gear Settings');
        check(!d.querySelector('.dock [data-app="sys"]'), 'Syscalls stays out of dock');
        var regApps = iw.__halfState.apps();
        check(regApps.length === 8 && hiddenIds.every(function(id){ return regApps.indexOf(id) < 0; }) &&
              regApps.indexOf('settings') >= 0 && regApps.indexOf('sys') >= 0 &&
              regApps.indexOf('coreipc') === regApps.indexOf('settings') - 1,
          'APP_TITLES registry only visible apps incl. CoreIPC before Settings', regApps.join(','));
        check(!d.querySelector('.statusbar') && !d.getElementById('sbTime'), 'fake status bar removed');
        check(!d.querySelector('.dots') && !d.querySelector('.dot'), 'decorative home page dots removed');
        check(d.querySelectorAll('.widget').length === 2, '2 widgets', d.querySelectorAll('.widget').length);
        check(d.getElementById('wBadge').textContent === 'DEMO', 'status widget DEMO badge');
        check(d.getElementById('wS').textContent === '0x1b7a4000', 'status widget sample S');
        check(/slide/i.test(d.getElementById('wS').title || '') && /gate/i.test(d.getElementById('wS').title || '') &&
              /slide/i.test(d.getElementById('wS').getAttribute('aria-label') || ''), 'status S has slide/gate tooltip + aria');
        check(d.getElementById('wBoot').getAttribute('data-state') === 'demo' && d.getElementById('wBoot').textContent.indexOf('BOOT N/A') >= 0, 'boot indicator honest in demo');
        check(iw.__halfState.bootLabel('good') === 'BOOT GOOD' && iw.__halfState.bootLabel('bad(bucket)') === 'BOOT BAD' &&
              iw.__halfState.bootLabel('unknown') === 'BOOT UNKNOWN', 'boot label maps good/bad/unknown honestly');
        var brStatus = iw.__halfState.bootResolve('unknown',
          { boot_mode: 'unknown', boot: '⚠ UNKNOWN (no-data)', recovery: 'none', doc: '✅ LANDED', run_verdict: '✅ READY', missing: ['uc1', 'pe'] },
          { live: false, chainReady: false, gate: false, complete: false });
        check(brStatus.state === 'good' && brStatus.label === 'BOOT GOOD' && brStatus.inferred &&
              /LANDED/.test(brStatus.reason) && /READY/.test(brStatus.reason),
          'boot fallback: unknown + doc LANDED/run_verdict READY => BOOT GOOD', JSON.stringify(brStatus));
        var brLive = iw.__halfState.bootResolve('unknown',
          { doc: 'L2_UNKNOWN', run_verdict: 'NOT READY', recovery: 'reload' },
          { live: true, chainReady: true, gate: true, complete: true });
        check(brLive.state === 'good' && brLive.label === 'BOOT GOOD' && brLive.inferred &&
              /chain ready/.test(brLive.reason) && /gate open/.test(brLive.reason),
          'boot fallback: unknown + live chainReady/gate/complete => BOOT GOOD', JSON.stringify(brLive));
        var brUnknown = iw.__halfState.bootResolve('unknown',
          { doc: 'L2_UNKNOWN', run_verdict: 'NOT READY', recovery: 'reload' },
          { live: true, chainReady: false, gate: false, complete: false });
        check(brUnknown.state === 'unknown' && brUnknown.label === 'BOOT UNKNOWN' && !brUnknown.inferred,
          'boot fallback: genuinely unknown/no-chain stays BOOT UNKNOWN', JSON.stringify(brUnknown));
        var brBad = iw.__halfState.bootResolve('bad(bucket)',
          { doc: '✅ LANDED', run_verdict: '✅ READY', recovery: 'none' },
          { live: true, chainReady: true, gate: true, complete: true });
        check(brBad.state === 'bad' && brBad.label === 'BOOT BAD' && !brBad.inferred,
          'boot fallback: server boot_mode bad remains authoritative BOOT BAD', JSON.stringify(brBad));
        var brRec = iw.__halfState.bootResolve('unknown',
          { doc: '✅ LANDED', run_verdict: '✅ READY', recovery: 'reload' },
          { live: false, chainReady: false, gate: false, complete: false });
        check(brRec.state === 'unknown' && brRec.label === 'BOOT UNKNOWN' && !brRec.inferred,
          'boot fallback: recovery non-none blocks GOOD inference', JSON.stringify(brRec));
        check(d.getElementById('wTfUsr').textContent === '0x08acf5210b466b05' && d.getElementById('wTfKern').textContent === '0x93e78adcded4d3d5', 'target flags demo values padded to 64-bit');
        check(d.getElementById('wTfUsr').textContent.length === d.getElementById('wTfKern').textContent.length,
          'target flags hex strings equal length for alignment');
        var tfRows = d.querySelectorAll('#wTf .w-tf-row');
        check(tfRows.length === 2 && tfRows[0].querySelector('.k').textContent === 'USER' &&
              tfRows[1].querySelector('.k').textContent === 'KERN' &&
              !/KERNEL/.test(d.getElementById('wTf').textContent), 'target flags labels USER/KERN');
        var tfU = d.getElementById('wTfUsr'), tfK = d.getElementById('wTfKern');
        check(tfU.scrollWidth <= tfU.clientWidth + 1 && tfK.scrollWidth <= tfK.clientWidth + 1,
          'target flag hex values fully visible', JSON.stringify({ u: [tfU.scrollWidth, tfU.clientWidth], k: [tfK.scrollWidth, tfK.clientWidth] }));
        var tfULab = tfRows[0].querySelector('.k'), tfKLab = tfRows[1].querySelector('.k');
        var rULab = tfULab.getBoundingClientRect(), rKLab = tfKLab.getBoundingClientRect();
        var rUVal = tfU.getBoundingClientRect(), rKVal = tfK.getBoundingClientRect();
        var csU = getComputedStyle(tfU), csK = getComputedStyle(tfK);
        check(Math.abs(rULab.width - rKLab.width) < 0.5 && Math.abs(rULab.width - 30) < 0.5 &&
              Math.abs(rUVal.left - rKVal.left) < 0.5,
          'target flag label column fixed width and values share same start x',
          JSON.stringify({ lw: [rULab.width, rKLab.width], vx: [rUVal.left, rKVal.left] }));
        check(/mono|Menlo|monospace/i.test(csU.fontFamily) && /mono|Menlo|monospace/i.test(csK.fontFamily) &&
              csU.fontVariantNumeric === 'tabular-nums' && csK.fontVariantNumeric === 'tabular-nums' &&
              csU.textOverflow !== 'ellipsis' && csK.textOverflow !== 'ellipsis' &&
              csU.whiteSpace === 'nowrap' && csK.whiteSpace === 'nowrap' &&
              tfU.textContent === '0x08acf5210b466b05' && tfK.textContent === '0x93e78adcded4d3d5' &&
              Math.abs(rUVal.width - rKVal.width) < 0.5,
          'target flag values mono + tabular, equal width, no ellipsis, full 64-bit hex text',
          JSON.stringify({ ff: [csU.fontFamily, csK.fontFamily], fv: [csU.fontVariantNumeric, csK.fontVariantNumeric], to: [csU.textOverflow, csK.textOverflow] }));
        check(d.getElementById('wTf').getAttribute('data-live') === '0', 'target flags demo not live');
        var wsBox = d.getElementById('wStatus');
        check(wsBox.scrollHeight <= wsBox.clientHeight + 1 && wsBox.scrollWidth <= wsBox.clientWidth + 1,
          'status widget fits 390px without clipping', JSON.stringify({ sh: wsBox.scrollHeight, ch: wsBox.clientHeight, sw: wsBox.scrollWidth, cw: wsBox.clientWidth }));
        check(/^sl0pra1n/.test(d.querySelector('.clock-sub').textContent.trim()), 'clock sub sl0pra1n');
        var xmasIcons = d.getElementById('wXmasIcons');
        var xmasExpected = iw.__halfState.isChristmasDay(new Date());
        check(!!xmasIcons && xmasIcons.hidden === !xmasExpected &&
              iw.__halfState.isChristmasDay(new Date(2026, 11, 25)) === true &&
              iw.__halfState.isChristmasDay(new Date(2026, 11, 24)) === false &&
              iw.__halfState.isChristmasDay(new Date(2026, 0, 25)) === false,
          'Christmas icons only show on Dec 25', JSON.stringify({ expected: xmasExpected, hidden: xmasIcons && xmasIcons.hidden }));
        var cf = d.querySelector('.clock-face').getBoundingClientRect();
        var cl = d.querySelector('.clock-left').getBoundingClientRect();
        var wcEl = d.getElementById('wClock');
        var wc = wcEl.getBoundingClientRect();
        check(cf.width >= 64 && cf.height >= 64, 'analog clock face enlarged', cf.width + 'x' + cf.height);
        check(cl.right <= cf.left + 1 && cf.right <= wc.right - 6 && wcEl.scrollHeight <= wcEl.clientHeight + 1,
          'clock time/date and face do not overlap or clip', JSON.stringify({ clRight: cl.right, cfLeft: cf.left, cfRight: cf.right, wcRight: wc.right, sh: wcEl.scrollHeight, ch: wcEl.clientHeight }));
        var wcOs = d.getElementById('wClockOs');
        var wcChip = d.getElementById('wClockChip');
        var wcHdr = d.getElementById('wClockDeviceInfo');
        var wcBodyEl = d.querySelector('#wClock .clock-body');
        check(!!wcHdr && !!wcOs && !!wcChip && !!wcBodyEl &&
              wcOs.textContent === '27.0 (24A437)' && wcChip.textContent === 'A19 Pro · iPhone18,4',
          'clock header demo OS/device sample', wcOs && wcOs.textContent + ' / ' + (wcChip && wcChip.textContent));
        var hdr = wcHdr.getBoundingClientRect(), cbody = wcBodyEl.getBoundingClientRect();
        check(hdr.width > 0 && hdr.height > 0 &&
              hdr.left >= wc.left - 0.5 && hdr.right <= wc.right + 0.5 &&
              hdr.top >= wc.top - 0.5 && hdr.bottom <= wc.bottom + 0.5 &&
              hdr.bottom <= cbody.top + 0.5 && cbody.top <= cl.top + 0.5 && cbody.top <= cf.top + 0.5 &&
              hdr.bottom <= cf.top + 0.5 && hdr.bottom <= cl.top + 0.5,
          'clock device header sits inside widget above clock body, clear of face/left',
          JSON.stringify({ hdr: [hdr.left, hdr.top, hdr.right, hdr.bottom], wc: [wc.left, wc.top, wc.right, wc.bottom], bodyTop: cbody.top, clTop: cl.top, cfTop: cf.top }));
        check(Math.abs((hdr.left + hdr.right) / 2 - (wc.left + wc.right) / 2) <= 1.5,
          'clock device header is horizontally centered', JSON.stringify({ hdrMid: (hdr.left + hdr.right) / 2, wcMid: (wc.left + wc.right) / 2 }));
        check(wcHdr.scrollWidth <= wcHdr.clientWidth + 1 && wcOs.scrollWidth <= wcOs.clientWidth + 1 &&
              wcChip.scrollWidth <= wcChip.clientWidth + 1,
          'clock device header text not clipped', JSON.stringify({ hdr: [wcHdr.scrollWidth, wcHdr.clientWidth], os: [wcOs.scrollWidth, wcOs.clientWidth], chip: [wcChip.scrollWidth, wcChip.clientWidth] }));
        check(/27\\.0 \\(24A437\\)/.test(wcHdr.title || '') && /A19 Pro/.test(wcHdr.title || '') && /sample/i.test(wcHdr.title || ''),
          'clock device header tooltip explains sample', wcHdr.title);

        function appBtn(id) { return d.querySelector('#appGrid [data-app="' + id + '"]'); }
        function appOpen() { return d.getElementById('appView').style.display === 'flex' && d.getElementById('appView').getAttribute('aria-hidden') === 'false'; }
        async function closeApp() { d.getElementById('appBack').click(); await sleep(470); }

        // Hidden apps cannot be opened programmatically either
        iw.__halfState.openApp('spy');
        await sleep(80);
        check(!appOpen() && !iw.__halfState.activeApp(), 'hidden app not openable via registry');

        // JS console demo
        appBtn('console').click();
        await sleep(200);
        check(appOpen() && d.getElementById('appTitle').textContent === 'Console', 'console opened');
        check(d.getElementById('conBadge').textContent === 'DEMO', 'console demo badge');
        check(/this window only/.test(d.getElementById('conMode').textContent), 'console labelled demo window');
        var conContent = d.getElementById('appContent');
        var rConIn = d.getElementById('conIn').getBoundingClientRect();
        var rConRun = d.getElementById('conRun').closest('.btnrow').getBoundingClientRect();
        var rConOut = d.getElementById('conOut').getBoundingClientRect();
        var rConChips = d.getElementById('conSnippets').getBoundingClientRect();
        check(conContent.classList.contains('console-mode') && getComputedStyle(conContent).overflowY === 'hidden',
          'console full-screen app view does not scroll');
        check(rConIn.bottom <= rConRun.top + 1 && rConRun.bottom <= rConOut.top + 1 && rConOut.bottom <= rConChips.top + 1,
          'console order input/run/output/chips', JSON.stringify({ inB: rConIn.bottom, runT: rConRun.top, runB: rConRun.bottom, outT: rConOut.top, outB: rConOut.bottom, chipsT: rConChips.top }));
        check(d.getElementById('conOut').offsetHeight > 150 && getComputedStyle(d.getElementById('conOut')).overflowY === 'auto',
          'console output fills remaining space and scrolls', d.getElementById('conOut').offsetHeight);
        check(conContent.scrollHeight <= conContent.clientHeight + 1, 'console app view not scrollable', conContent.scrollHeight + '/' + conContent.clientHeight);
        var conHint = d.getElementById('conHint') ? d.getElementById('conHint').textContent : '';
        check(/Safari Web Inspector/.test(conHint) && /Develop/.test(conHint), 'console mentions Safari Web Inspector note');
        check(!/does not intercept/.test(conContent.textContent) && !/Notes/.test(conContent.textContent), 'console wordy notes removed');
        var inp = d.getElementById('conIn');
        inp.focus(); await sleep(30);
        check(conContent.scrollTop === 0, 'focusing console input does not scroll app view', conContent.scrollTop);
        inp.value = '1 + 1';
        d.getElementById('conRun').click();
        await sleep(120);
        check(/← 2/.test(d.getElementById('conOut').textContent), 'console eval 1+1', d.getElementById('conOut').textContent.slice(-100));
        inp.value = 'let a = 2; a * 3';
        d.getElementById('conRun').click();
        await sleep(120);
        check(/← 6/.test(d.getElementById('conOut').textContent), 'console statements completion value');
        inp.value = 'await Promise.resolve(42)';
        d.getElementById('conRun').click();
        await sleep(150);
        check(/← 42/.test(d.getElementById('conOut').textContent), 'console top-level await');
        inp.value = '({a:1,b:[2,"x"]})';
        d.getElementById('conRun').click();
        await sleep(120);
        check(/a: 1, b: \\[2, "x"\\]/.test(d.getElementById('conOut').textContent), 'console pretty object');
        inp.value = 'throw new Error("boom")';
        d.getElementById('conRun').click();
        await sleep(120);
        check(/! Error: boom/.test(d.getElementById('conOut').textContent), 'console exception message');
        inp.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }));
        check(inp.value === 'throw new Error("boom")', 'console history up', inp.value);
        var chip = d.querySelector('#conSnippets .chip');
        check(!!chip, 'console snippets present');
        var demoChips = Array.from(d.querySelectorAll('#conSnippets .chip')).map(function(c){ return c.textContent; });
        check(demoChips.indexOf('typeof sys') >= 0 && demoChips.indexOf('typeof window.sys') < 0, 'console demo snippets use global sys', demoChips.join(' | '));
        if (chip) { chip.click(); await sleep(120); check(d.getElementById('conOut').textContent.indexOf('←') >= 0, 'snippet chip runs'); }
        await closeApp();

        // Memory demo
        appBtn('memory').click();
        await sleep(200);
        check(appOpen() && d.getElementById('memBadge').textContent === 'DEMO', 'memory demo opened');
        d.getElementById('memAddr').value = '0x1b7a4010';
        d.getElementById('memReadBtn').click();
        await sleep(60);
        check(/4142434445464748/.test(d.getElementById('memOut').textContent), 'memory demo read', d.getElementById('memOut').textContent.slice(-120));
        d.getElementById('memAddr').value = '0x1b7a4020';
        d.getElementById('memVal').value = '0xdeadbeef';
        d.getElementById('memWriteBtn').click();
        await sleep(60);
        check(/verified=true/.test(d.getElementById('memOut').textContent) && /deadbeef/.test(d.getElementById('memOut').textContent), 'memory demo write');

        // Embedded Objects browser inside Memory (demo / stub provider)
        var OB = iw.__halfState.objects;
        check(!!OB && OB.schema && OB.kinds && OB.checks, 'objects hooks exposed on __halfState');
        check(!!d.getElementById('obCard') && !!d.getElementById('obBody') && !!d.querySelector('#appContent .ob-root'),
          'Memory app embeds the Objects browser inline');
        check(!!d.getElementById('memAddr') && !!d.getElementById('memOut') &&
              !!(d.getElementById('memAddr').compareDocumentPosition(d.querySelector('.ob-root')) & Node.DOCUMENT_POSITION_FOLLOWING),
          'Memory 64-bit card stays at the top above the object browser');
        check(!/How it works/.test(d.getElementById('appContent').textContent), 'old Memory How it works card removed');
        check(d.getElementById('obBadge').textContent === 'DEMO', 'embedded Objects demo badge', d.getElementById('obBadge').textContent);
        check(/demo/.test(d.getElementById('obProvider').textContent) && /stub/.test(d.getElementById('obProvider').textContent),
          'embedded Objects provider labelled demo stub', d.getElementById('obProvider').textContent);
        check(/Standalone demo/.test(d.getElementById('obModeNote').textContent), 'embedded Objects demo mode note');
        check(d.querySelectorAll('.ob-obj').length >= 16, 'Objects lists 16 objects', d.querySelectorAll('.ob-obj').length);
        var obNames = Array.from(d.querySelectorAll('.ob-obj-name')).map(function(x){ return x.textContent; });
        var needNames = ['Document', 'LocalFrame', 'Page', 'Chrome', 'WebPage', 'WebProcess', 'UI / parent connection', 'SharedMemory'];
        check(obNames.indexOf('Document') >= 0 && obNames.indexOf('LocalFrame') >= 0 && obNames.indexOf('Page') >= 0 &&
              obNames.indexOf('Chrome') >= 0 && obNames.indexOf('WebPage') >= 0 && obNames.indexOf('WebProcess') >= 0 &&
              obNames.indexOf('UI / parent connection') >= 0 && obNames.indexOf('SharedMemory (GPU stream)') >= 0 &&
              obNames.indexOf('ImageBufferSet map') >= 0 && obNames.indexOf('GPU stream ring') >= 0,
          'Objects schema objects include DOM/process/IPC/GPU/buffers', obNames.join('|'));
        check(/Read-only/.test(d.querySelector('.ob-foot-note').textContent), 'Objects panel states read-only contract');
        var S0 = OB.schema;
        var schema = OB.schema;
        var ids = Object.keys(schema.objects);
        var needIds = ['document','frame','page','chrome','chromeClient','weakPtrImpl','webPage','webProcess','uiConn','netConn','gpuConn','rrbp','scc','sharedMemory','ring','imageBufferSet'];
        check(schema.version === 1 && schema.categories.length === 5 && ids.length === 16 &&
              needIds.every(function(id){ return ids.indexOf(id) >= 0; }),
          'schema has 16 objects / 5 categories', ids.length + '/' + schema.categories.length);
        check(!/0x1[0-9a-f]{8}/.test(JSON.stringify(schema)), 'schema hardcodes no absolute heap addresses');
        var offDup = [], badKind = [], badTarget = [];
        ids.forEach(function(id){
          var o = schema.objects[id], seen = {};
          (o.fields || []).forEach(function(f){
            if (seen[f.off]) offDup.push(id + '@' + f.off);
            seen[f.off] = 1;
            if (OB.kinds.indexOf(f.kind) < 0) badKind.push(id + '.' + f.name);
            if (f.target && !schema.objects[f.target]) badTarget.push(id + '.' + f.name);
          });
        });
        check(offDup.length === 0 && badKind.length === 0 && badTarget.length === 0,
          'schema offsets unique, kinds known, targets exist', offDup.concat(badKind, badTarget).join(','));
        var st0 = OB.state();
        check(st0 && st0.provider.kind === 'stub' && st0.provider.demo === true, 'demo provider kind stub + demo flag');
        var sn0 = OB.snapshot();
        check(sn0 && sn0.provider === 'stub' && /stub memory/.test(sn0.providerLabel) && sn0.providerDemo === true,
          'snapshot exposes provider label/demo');
        check(OB.hexLines({ cells: [{ off: 0, ok: true, v: 0x4142434445464748n }, { off: 8, ok: true, v: 0x3031323334353637n }] })[0] ===
              '00000000  4142434445464748 3031323334353637  |HGFEDCBA76543210|' &&
              OB.asciiOf(0x41n) === 'A.......' && OB.qwordHex(0x27n) === '0000000000000027',
          'hex/ascii/qword helpers format deterministically');
        check(OB.decodePtr(0xe000001427f8018n) === 0x1427f8018n && OB.decodePtr(0x439002065ecb10n) === null &&
              OB.isAddr(0x10f320000n) && !OB.isAddr(0x10f320001n),
          'pointer decode strips MTE, rejects PAC/cache tags, bounds addresses');

        // Selecting Page updates Memory #memAddr and Memory demo read/write works there
        d.querySelector('.ob-obj[data-ob-id="page"]').click();
        await sleep(30);
        check(/0x10f320000/.test(d.querySelector('.ob-addr').textContent), 'selecting Page renders 0x10f320000',
          d.querySelector('.ob-addr').textContent);
        check(d.getElementById('memAddr').value === '0x10f320000', 'selecting Page updates #memAddr to resolved address',
          d.getElementById('memAddr').value);
        var snapPage = OB.snapshot();
        check(snapPage.addr === '0x10f320000' && snapPage.fields.some(function(f){ return f.name === 'pageID' && f.ok && f.text.indexOf('0x27') >= 0; }) &&
              snapPage.fields.some(function(f){ return f.name === 'chrome' && f.ptr === '0x10e0d8120'; }) &&
              snapPage.fields.some(function(f){ return f.name === 'mainFrame' && f.ptr === '0x10e0916c0'; }),
          'Page fields pageID/chrome/mainFrame decoded', JSON.stringify(snapPage.fields));
        var nPass = snapPage.checks.filter(function(c){ return c.ok === true; }).length;
        var nFail = snapPage.checks.filter(function(c){ return c.ok === false; }).length;
        check(nPass >= 12 && nFail === 0, 'stub cross-checks pass (12+ pass, 0 fail)', nPass + ' pass / ' + nFail + ' fail');
        check(snapPage.checks.some(function(c){ return c.id === 'page-main-frame' && c.ok === true; }), 'Page+0xc8 == Frame check PASS');
        check(snapPage.checks.some(function(c){ return c.id === 'sm-size' && c.ok === true; }), 'SharedMemory size check PASS');
        check(snapPage.status.document.addr === '0x10f361000' && snapPage.status.frame.addr === '0x10e0916c0' &&
              snapPage.status.chrome.addr === '0x10e0d8120' && snapPage.status.webPage.addr === '0x1427f8008' &&
              snapPage.status.webProcess.addr === '0x10e05c150' && snapPage.status.uiConn.addr === '0x10e0901a0' &&
              snapPage.status.netConn.addr === '0x10e0501a0' && snapPage.status.gpuConn.addr === '0x10e050820' &&
              snapPage.status.rrbp.addr === '0x10e18abc0' && snapPage.status.scc.addr === '0x10e260180' &&
              snapPage.status.sharedMemory.addr === '0x10e0b2480' && snapPage.status.ring.addr === '0x104000000',
          'full stub object graph resolves dynamically');
        check(d.querySelectorAll('.ob-frow').length >= 3, 'field table rendered', d.querySelectorAll('.ob-frow').length);
        var hxBefore = d.querySelector('.ob-hex-pre').textContent;
        check(hxBefore.split(String.fromCharCode(10)).length === 24 && hxBefore.indexOf('0000000000000027') >= 0,
          'hex viewer renders 24 lines with pageID qword');
        d.querySelector('[data-ob-act="hex-next"]').click();
        await sleep(10);
        var hxAfter = d.querySelector('.ob-hex-pre').textContent;
        check(hxAfter !== hxBefore, 'hex next page moves the view');
        d.getElementById('obJump').value = '0x80';
        d.querySelector('[data-ob-act="hex-jump"]').click();
        await sleep(10);
        check(/offset 0x80/.test(d.querySelector('.ob-hex-title').textContent), 'hex jump accepts an offset',
          d.querySelector('.ob-hex-title').textContent);

        // Memory demo read/write at the selected Page address
        d.getElementById('memVal').value = '0xdeadbeef';
        d.getElementById('memWriteBtn').click();
        await sleep(50);
        check(/verified=true/.test(d.getElementById('memOut').textContent) && /deadbeef/.test(d.getElementById('memOut').textContent) &&
              /10f320000/.test(d.getElementById('memOut').textContent), 'memory demo write at selected Page address',
          d.getElementById('memOut').textContent.slice(-160));
        d.getElementById('memReadBtn').click();
        await sleep(50);
        check(/10f320000/.test(d.getElementById('memOut').textContent) && /deadbeef/.test(d.getElementById('memOut').textContent),
          'memory demo read at selected Page address', d.getElementById('memOut').textContent.slice(-160));

        // Follow field/addr, cycle/depth guards
        d.querySelector('.ob-obj[data-ob-id="page"]').click();
        await sleep(10);
        d.querySelector('[data-ob-act="follow-field"][data-ob-obj="page"][data-ob-off="72"]').click();
        await sleep(10);
        check(d.querySelector('.ob-title h3').textContent === 'Chrome' && OB.state().follow.depth === 1,
          'following Page+0x48 selects Chrome and increments depth');
        check(d.getElementById('memAddr').value === '0x10e0d8120', 'following target object updates #memAddr',
          d.getElementById('memAddr').value);
        OB.resetFollow();
        var fa = OB.followAddr(0x10f320000n);
        check(fa && fa.ok && OB.state().follow.depth === 1, 'pointer follow increments depth');
        var fb = OB.followAddr(0x10f320000n);
        check(fb && fb.e === 'cycle', 'visited-set stops a pointer cycle', fb && fb.e);
        OB.resetFollow();
        OB.state().follow.maxDepth = 1;
        check(OB.followAddr(0x10f320000n).ok === true, 'first follow at maxDepth 1 allowed');
        var fc = OB.followAddr(0x10e0d8120n);
        check(fc && fc.e === 'depth', 'depth limit refuses deeper follow', fc && fc.e);
        OB.state().follow.maxDepth = 8;
        OB.resetFollow();
        OB.select('page');
        OB.hexJump('0x999999');
        var hv = OB.state().hexOverride ? OB.state().hexOverride.hex : OB.state().view.hex;
        check(hv.off <= hv.span - 8 && OB.state().note === 'jump clamped to span', 'jump is clamped to span');

        // WebPage selection + fields + #memAddr sync
        OB.select('webPage');
        await sleep(10);
        var snapWp = OB.snapshot();
        check(snapWp.addr === '0x1427f8008' && d.getElementById('memAddr').value === '0x1427f8008',
          'selecting WebPage resolves 0x1427f8008 and updates #memAddr', snapWp.addr + ' / ' + d.getElementById('memAddr').value);
        check(snapWp.fields.some(function(f){ return f.name === 'pageID' && f.ok && f.text.indexOf('0x27') >= 0; }) &&
              snapWp.fields.some(function(f){ return f.name === 'remoteRenderingBackendProxy' && f.ptr === '0x10e18abc0'; }),
          'WebPage pageID + RRBP pointer decoded');

        // Stale / moved marking
        var SP = OB.state().provider;
        SP.set(SP.addr.wrapper + 0x18n, SP.addr.page);
        OB.select('document');
        check(OB.state().status.document.status === 'moved' && OB.state().status.document.movedFrom === 0x10f361000n,
          'changed anchor flagged moved with previous address');
        SP.unset(SP.addr.wrapper + 0x18n);
        OB.select('document');
        check(OB.state().status.document.status === 'stale' && OB.state().status.document.addr === 0x10f320000n,
          'unreadable re-resolution keeps last address as stale');
        SP.set(SP.addr.wrapper + 0x18n, SP.addr.document);
        OB.select('document');
        check(OB.state().status.document.addr === 0x10f361000n,
          'restored anchor resolves to the original address again', OB.state().status.document.status);

        // ImageBufferSet bounded scan + fail-closed metadata
        OB.select('imageBufferSet');
        var ibs = OB.action(SP, function(ctx){ return OB.scanIbs(ctx); });
        check(!ibs.e && ibs.cap === 4 && ibs.entries.length === 1 &&
              ibs.entries[0].key === '0x9f' && ibs.entries[0].proxy === '0x1439ec000' &&
              ibs.entries[0].keyOk && ibs.entries[0].sccOk,
          'bounded IBS scan finds entry key 0x9f / proxy 0x1439ec000 and validates SCC', JSON.stringify(ibs.entries[0] || ibs));
        SP.unset(SP.addr.ibsTable - 8n);
        var ibs2 = OB.action(SP, function(ctx){ return OB.scanIbs(ctx); });
        check(ibs2.e === 'meta-gate', 'IBS metadata gate fails closed', ibs2.e);
        SP.set(SP.addr.ibsTable - 8n, 0x10n);
        var ibs3 = OB.action(SP, function(ctx){ return OB.scanIbs(ctx); });
        check(ibs3.e === 'cap-implausible', 'implausible IBS capacity fails closed', ibs3.e);
        SP.set(SP.addr.ibsTable - 8n, 0x0000000400000001n);

        // Mobile layout at 390 CSS px
        OB.select('page');
        await sleep(10);
        var ac = d.getElementById('appContent');
        var obShell = d.querySelector('.ob-shell');
        var obHexPre = d.querySelector('.ob-hex-pre');
        check(ac.scrollWidth <= ac.clientWidth + 1, 'Memory app has no horizontal overflow at 390px',
          ac.scrollWidth + '/' + ac.clientWidth);
        check(obShell.getBoundingClientRect().right <= iw.innerWidth + 1, 'Objects shell fits phone viewport',
          obShell.getBoundingClientRect().right + '/' + iw.innerWidth);
        check(getComputedStyle(obHexPre).overflowX !== 'visible' && ac.scrollWidth <= ac.clientWidth + 1,
          'hex viewer scrolls internally without widening page');

        // Read-only audit + guarded stub writes
        var srcText = d.scripts[0] ? (d.scripts[0].textContent || '') : '';
        var obStart = srcText.indexOf('Memory / Objects browser (read-only object graph)');
        var obEnd = srcText.indexOf('end Memory / Objects browser (read-only object graph)');
        var obSrc = obStart >= 0 && obEnd > obStart ? srcText.slice(obStart, obEnd) : '';
        check(obSrc.length > 1000, 'OB source slice found for read-only audit', obSrc.length);
        var badCalls = ['write64Any(', 'fakeobj(', 'writeBytes(', 'write64(', 'writeField('];
        check(badCalls.every(function(t){ return obSrc.indexOf(t) < 0; }), 'OB source calls no target write primitive');
        check(obSrc.indexOf('host.retarget(') >= 0 && obSrc.indexOf('host.restorePtr(') >= 0 &&
              obSrc.indexOf('obDisarm(ctx)') >= 0, 'OB keeps carrier retarget/restore and finally disarm only');
        var GP = OB.createStubMemoryProvider();
        var guard = function(){ throw new Error('write primitive called'); };
        GP.host.write64Any = guard; GP.host.fakeobj = guard; GP.host.writeBytes = guard; GP.host.write64 = guard; GP.host.writeField = guard;
        var threw = null;
        try { OB.action(GP, function(ctx){ return OB.obj(ctx, 'page'); }); } catch (e) { threw = String(e && e.message || e); }
        check(!threw, 'OB action never calls guarded write primitives', threw || 'ok');
        var Rrr = OB.action(GP, function(ctx){ return OB.read(ctx, GP.addr.page + 0x28n); });
        check(Rrr.ok && Rrr.v === 0x27n && Rrr.via === 'rr', 'stub read via __rr');
        GP.block(GP.addr.page + 0x28n);
        var Rwin = OB.action(GP, function(ctx){ return OB.read(ctx, GP.addr.page + 0x28n); });
        check(Rwin.ok && Rwin.via === 'win' && GP.armed() === false, 'armed __ARR fallback disarmed in finally');
        GP.block(GP.addr.page + 0x28n, false);
        GP.block(GP.addr.ringBase);
        var Rrt = OB.action(GP, function(ctx){ return OB.read(ctx, GP.addr.ringBase); });
        check(Rrt.ok && Rrt.via === 'retarget' && GP.host.winArmed() === false, 'carrier retarget read restores and leaves window disarmed');
        GP.block(GP.addr.ringBase, false);
        GP.block(GP.addr.frameA + 8n);
        var Rrt2 = OB.action(GP, function(ctx){ return OB.read(ctx, GP.addr.frameA + 8n); });
        check(Rrt2.ok && Rrt2.v === GP.addr.frame && Rrt2.via === 'retarget' && GP.host.winArmed() === false,
          'below-window carrier retarget resolves and restores');
        GP.block(GP.addr.frameA + 8n, false);
        var Rcap = OB.action(GP, function(ctx){ var last = null; for (var i = 0; i < 20; i++) last = OB.read(ctx, GP.addr.page + BigInt((i % 4) * 8)); return last; }, { cap: 5 });
        check(!Rcap.ok && Rcap.e === 'budget', 'per-action read cap stops walk');
        var Ral = OB.action(GP, function(ctx){ return OB.read(ctx, GP.addr.page + 1n); });
        check(!Ral.ok && Ral.e === 'align', 'unaligned read refused');

        // Explicit live-in-standalone fails closed as NO PRIMS
        OB.open({ provider: 'live' });
        await sleep(20);
        check(d.getElementById('obBadge').textContent === 'NO PRIMS', 'explicit live in standalone shows NO PRIMS',
          d.getElementById('obBadge').textContent);
        check(/no memory primitives/.test(d.getElementById('obProvider').textContent) &&
              /No memory-read primitives/.test(d.getElementById('obBody').textContent) &&
              /Chain read primitives unavailable/.test(d.getElementById('obModeNote').textContent),
          'NO PRIMS state explains missing primitives without synthetic addresses');
        check(d.getElementById('memAddr').value === '0x10f320000', 'unresolved selection does not overwrite #memAddr',
          d.getElementById('memAddr').value);
        await closeApp();
        appBtn('memory').click();
        await sleep(200);
        check(appOpen() && d.getElementById('memBadge').textContent === 'DEMO' &&
              d.getElementById('obBadge').textContent === 'DEMO' &&
              d.querySelectorAll('.ob-obj').length >= 16 && d.getElementById('memAddr').value === '0x1b7a4000',
          'closing/reopening Memory resets the Objects session');
        await closeApp();

        // Syscall demo: selector, dynamic args, no-arg methods
        appBtn('sys').click(); await sleep(200);
        check(appOpen() && d.getElementById('appTitle').textContent === 'Syscalls' &&
              /Syscalls/.test(d.querySelector('#appContent h2').textContent), 'syscalls opened with plural title/heading');
        var fnSel = d.getElementById('hbSysfn');
        check(!!fnSel && fnSel.tagName === 'SELECT', 'syscall method selector is a select');
        var sysOpts = Array.from(fnSel.options).map(function(o){ return o.value; });
        check(sysOpts.join(',') === 'geteuid,getuid,getgid,getegid,stat64,fstat64,getcwd,access,probe,readlink,listdir,opendir',
          'syscall selector lists SYS_SAFE', sysOpts.join(','));
        function pickSys(fn) { fnSel.value = fn; fnSel.dispatchEvent(new Event('change', { bubbles: true })); }
        function argVal(k) { var e = d.querySelector('#hbSysArgs [data-arg="' + k + '"]'); return e ? e.value : null; }
        check(fnSel.value === 'geteuid' && !d.querySelector('#hbSysArgs input, #hbSysArgs select') && !!d.getElementById('hbSysNoArgs'),
          'geteuid selected with no argument inputs');
        d.getElementById('btnSysCall').click(); await sleep(50);
        var sysOut = d.getElementById('hbOut3').textContent;
        check(/sys\\.geteuid\\(\\) => 501/.test(sysOut) && !/sys\\.geteuid\\(["']/.test(sysOut), 'geteuid called with no path argument', sysOut.slice(-160));
        pickSys('stat64'); await sleep(20);
        check(argVal('path') === '/etc/hosts', 'stat64 defaults /etc/hosts', argVal('path'));
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.stat64\\("\\/etc\\/hosts"\\)/.test(d.getElementById('hbOut3').textContent), 'stat64 passes path');
        pickSys('fstat64'); await sleep(20);
        check(argVal('fd') === '3', 'fstat64 defaults fd 3', argVal('fd'));
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.fstat64\\(3\\)/.test(d.getElementById('hbOut3').textContent), 'fstat64 passes numeric fd');
        pickSys('access'); await sleep(20);
        check(argVal('path') === '/etc/hosts' && argVal('mode') === '0', 'access defaults /etc/hosts + F_OK mode');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.access\\("\\/etc\\/hosts", 0\\)/.test(d.getElementById('hbOut3').textContent), 'access passes path + numeric mode');
        pickSys('probe'); await sleep(20);
        check(argVal('path') === '/etc/hosts' && argVal('flags') === '0', 'probe defaults /etc/hosts + flags 0');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.probe\\("\\/etc\\/hosts", 0\\)/.test(d.getElementById('hbOut3').textContent), 'probe passes path + numeric flags');
        pickSys('readlink'); await sleep(20);
        check(argVal('path') === '/etc/hosts', 'readlink defaults /etc/hosts');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.readlink\\("\\/etc\\/hosts"\\)/.test(d.getElementById('hbOut3').textContent), 'readlink passes path');
        pickSys('listdir'); await sleep(20);
        check(argVal('path') === '/etc', 'listdir defaults /etc');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.listdir\\("\\/etc"\\)/.test(d.getElementById('hbOut3').textContent), 'listdir passes /etc');
        pickSys('opendir'); await sleep(20);
        check(argVal('path') === '/etc', 'opendir defaults /etc');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.opendir\\("\\/etc"\\)/.test(d.getElementById('hbOut3').textContent), 'opendir passes /etc');
        pickSys('getcwd'); await sleep(20);
        check(!d.querySelector('#hbSysArgs input, #hbSysArgs select'), 'getcwd has no argument inputs');
        d.getElementById('btnSysCall').click(); await sleep(40);
        check(/sys\\.getcwd\\(\\) => /.test(d.getElementById('hbOut3').textContent), 'getcwd called with no args');
        pickSys('geteuid'); await sleep(20);
        d.getElementById('btnSysCall').click(); await sleep(40);
        check((d.getElementById('hbOut3').textContent.match(/sys\\.geteuid\\(\\) => 501/g) || []).length >= 2, 'syscall output keeps call history');
        await closeApp();

        // Browser: sandboxed preview, concise status, safe read-only cookie/DOM reads
        appBtn('browser').click(); await sleep(200);
        check(appOpen() && d.getElementById('appTitle').textContent === 'Browser', 'browser opened');
        check(!!d.querySelector('#appContent .safari-chrome') && !!d.querySelector('#appContent input.safari-addr#brUrl') &&
              d.getElementById('brGo').textContent === 'Go' && d.getElementById('brCookies').textContent === 'Read cookies',
          'browser safari chrome + controls');
        check(d.getElementById('brUrl').value === 'https://' && d.getElementById('brUrl').placeholder === 'https://example.com',
          'browser default URL is https:// with placeholder', d.getElementById('brUrl').value + ' / ' + d.getElementById('brUrl').placeholder);
        check(/\\[demo\\] local preview only/.test(d.getElementById('brOut').textContent) &&
              !/iOS 7 Safari-style preview|preview scripts disabled/.test(d.getElementById('appContent').textContent),
          'browser concise initial status, long iOS7 line absent', d.getElementById('brOut').textContent);
        var chromeBg = getComputedStyle(d.querySelector('.safari-chrome')).backgroundImage;
        check(/gradient/.test(chromeBg), 'safari chrome uses blue/grey gradient bar', chromeBg.slice(0, 90));
        var addrRad = parseFloat(getComputedStyle(d.querySelector('.safari-addr-wrap')).borderTopLeftRadius);
        check(addrRad >= 6, 'safari address field rounded', addrRad);
        var brSandbox = d.getElementById('brFrame').getAttribute('sandbox') || '';
        check(brSandbox === 'allow-same-origin allow-forms', 'initial preview sandbox same-origin + forms only, no scripts/popups/top-nav', brSandbox);
        check(!/172\\.16\\.0\\.20/.test(d.getElementById('appContent').textContent), 'no hardcoded secret target in browser UI');
        var rs = iw.__halfState.resolvePreviewUrl;
        check(rs('example.com/a') === 'https://example.com/a' && rs('http://example.com/x') === 'http://example.com/x' &&
              rs('https://example.com/x?q=1') === 'https://example.com/x?q=1',
          'resolvePreviewUrl auto-prefixes https and keeps explicit http/https');
        check(rs('/status?human=1') === new URL('/status?human=1', location.href).href,
          'resolvePreviewUrl resolves leading / against held origin', rs('/status?human=1'));
        check(rs('javascript:alert(1)') === null && rs('file:///etc/passwd') === null &&
              rs('data:text/html,hi') === null && rs('https://') === null && rs('demo://sample') === null,
          'resolvePreviewUrl rejects unsupported schemes and bare https://');
        var sbFor = iw.__halfState.previewSandboxFor;
        var sameUrl = location.origin + '/status';
        check(sbFor(sameUrl) === 'allow-same-origin allow-forms' && sbFor('https://example.com/x') === '' &&
              sbFor(location.origin + '/xfo-test') === 'allow-same-origin allow-forms',
          'previewSandboxFor allows same-origin except heavy pages; cross-origin sandbox empty',
          sbFor(sameUrl) + ' | ' + sbFor('https://example.com/x') + ' | ' + sbFor(location.origin + '/xfo-test'));
        d.getElementById('brUrl').value = 'javascript:alert(1)';
        d.getElementById('brGo').click(); await sleep(80);
        check(/invalid URL/.test(d.getElementById('brOut').textContent) && !d.getElementById('brFrame').hasAttribute('srcdoc'),
          'browser rejects unsupported scheme without loading', d.getElementById('brOut').textContent);
        d.getElementById('brUrl').value = '/tools/browser-demo.html';
        d.getElementById('brGo').click(); await sleep(140);
        check(d.getElementById('brUrl').value === location.origin + '/tools/browser-demo.html',
          'browser sets input to resolved URL', d.getElementById('brUrl').value);
        check(/Demo preview/.test(d.getElementById('brFrame').getAttribute('srcdoc') || ''), 'browser demo renders local srcdoc preview');
        check(/\\[demo\\] rendered local preview/.test(d.getElementById('brOut').textContent) && /no network request/.test(d.getElementById('brOut').textContent), 'browser demo preview note');
        d.getElementById('brCookies').click(); await sleep(60);
        var brCook = d.getElementById('brOut').textContent;
        check(/source: iframe\\.contentDocument\\.cookie \\(same-origin, read-only\\)/.test(brCook) && /cookies read: \\d+/.test(brCook) && /HttpOnly/.test(brCook),
          'browser safe same-origin cookie read reports actual source', brCook.slice(0, 240));
        d.getElementById('brDom').click(); await sleep(60);
        check(/source: direct iframe DOM \\(same-origin, read-only\\)/.test(d.getElementById('brOut').textContent) && /Demo preview/.test(d.getElementById('brOut').textContent),
          'browser DOM text read same-origin');
        var seqBeforeReload = iw.__halfState.browserState().loadSeq;
        d.getElementById('brReload').click(); await sleep(140);
        check(/Demo preview/.test(d.getElementById('brFrame').getAttribute('srcdoc') || '') &&
              iw.__halfState.browserState().loadSeq > seqBeforeReload,
          'browser reload reloads last resolved URL');
        d.getElementById('brUrl').value = '/tools/browser-demo.html';
        d.getElementById('brGo').click();
        d.getElementById('brClear').click(); await sleep(200);
        var bsClear = iw.__halfState.browserState();
        check(/preview cleared/.test(d.getElementById('brOut').textContent) &&
              (d.getElementById('brFrame').getAttribute('src') || '') === 'about:blank' &&
              bsClear.lastUrl === '' && bsClear.loaded === false && bsClear.loadTimer === false,
          'browser clear cancels timers/load and resets state', JSON.stringify(bsClear));
        d.getElementById('brReload').click(); await sleep(40);
        check(/Load a URL first/.test(d.getElementById('toast').textContent), 'reload after clear prompts for URL');
        await closeApp();

        // CoreIPC app (standalone demo is honest/disabled, no auto-send)
        appBtn('coreipc').click(); await sleep(200);
        check(appOpen() && d.getElementById('appTitle').textContent === 'CoreIPC', 'coreipc opened');
        check(d.getElementById('cipcBadge').textContent === 'DEMO' &&
              d.getElementById('cipcSendUrl').disabled && d.getElementById('cipcSendTitle').disabled &&
              d.getElementById('cipcSendClipStr').disabled && d.getElementById('cipcSendClipUrl').disabled &&
              d.getElementById('cipcSendRaw').disabled && d.getElementById('cipcSendMsg').disabled,
              'coreipc standalone demo disabled');
        check(d.getElementById('cipcStatus').textContent.indexOf('Standalone demo') >= 0 &&
              d.getElementById('cipcStatus').textContent.indexOf('native-call/sys_extras.js') >= 0,
              'coreipc standalone hints sys_extras injection', d.getElementById('cipcStatus').textContent);
        check(/No message sent/.test(d.getElementById('cipcResult').textContent) &&
              /No message sent yet/.test(d.getElementById('cipcLast').textContent),
              'coreipc standalone honest no-send result');
        check(d.getElementById('cipcUrl').value === 'https://example.com/' &&
              d.getElementById('cipcSendUrl').textContent.indexOf('0x0bb3') >= 0 &&
              d.getElementById('cipcSendTitle').textContent.indexOf('0x0baf') >= 0 &&
              d.getElementById('cipcSendClipStr').textContent.indexOf('0x0f3f') >= 0 &&
              d.getElementById('cipcSendClipUrl').textContent.indexOf('0x0f40') >= 0,
              'coreipc lead Set URL default + button labels');
        check(!/side effects, not navigation/i.test(d.getElementById('appContent').textContent) &&
              !/Nothing is sent until you press a button/i.test(d.getElementById('appContent').textContent),
              'coreipc omits the side-effects paragraph');
        check(iw.__halfState.coreipc && iw.__halfState.coreipc.validateUrl('file:///etc/passwd').e === 'file-url-refused' &&
              iw.__halfState.coreipc.validateUrl('https://example.com/').value === 'https://example.com/' &&
              iw.__halfState.coreipc.validateUrl('javascript:alert(1)').e === 'validation',
              'coreipc URL validator refuses file:/unsupported schemes');
        await closeApp();

        // Settings app (merged Device + Settings)
        appBtn('settings').click(); await sleep(250);
        check(appOpen() && d.getElementById('appTitle').textContent === 'Settings', 'settings opened');
        var devListTxt = d.getElementById('devList').textContent;
        check(/User agent/.test(devListTxt) && /Timezone/.test(devListTxt) && /Screen/.test(devListTxt) &&
              /CPU cores/.test(devListTxt) && /Connection/.test(devListTxt), 'settings device info rows');
        check(/OS \\/ build/.test(devListTxt) && /27\\.0 \\(24A437\\)/.test(devListTxt) &&
              /Device \\/ chip/.test(devListTxt) && /A19 Pro/.test(devListTxt),
          'settings demo OS/build and Device/chip rows', devListTxt.slice(0, 240));
        var devContent = d.getElementById('appContent').textContent;
        check(/sl0pra1n/.test(devContent) && /Version 2\\.0/.test(devContent), 'settings header sl0pra1n 2.0');
        check(/Chain State/.test(devContent) && /Host API/.test(devContent) && /parent\\.__halfHost/.test(devContent) &&
              !/Close sl0pra1n/.test(devContent) && !/What is shown/.test(devContent) &&
              !/post-chain launching pad/.test(devContent) && !/Session/.test(devContent),
          'settings sections kept; spiel/What is shown/Close/Session removed');
        check(!!d.getElementById('devRefresh') && !!d.getElementById('setRefresh') &&
              !d.getElementById('setClose') && !d.getElementById('setHome'), 'settings diagnostic controls only');
        await closeApp();
        appBtn('settings').click(); await sleep(200);
        check(appOpen() && /Device Info/.test(d.getElementById('appContent').textContent) && /Chain State/.test(d.getElementById('appContent').textContent), 'settings reopen works');
        await closeApp();

        // Native Files launches directly (no intermediate stub/sample app view)
        appBtn('files').click(); await sleep(250);
        check(!appOpen() && !iw.__halfState.activeApp(), 'files icon does not open intermediate app view');
        check(!d.getElementById('filesOpenBtn') && !/Preview Sample Folder/.test(d.getElementById('appContent').textContent) &&
              !/How it is wired/.test(d.getElementById('appContent').textContent), 'Native Files stub/sample view removed');
        check(d.getElementById('toast').classList.contains('show') && /needs the held page/i.test(d.getElementById('toast').textContent),
          'standalone Native Files shows honest toast', d.getElementById('toast').textContent);

        appBtn('log').click(); await sleep(550);
        check(appOpen() && d.getElementById('appTitle').textContent === 'Log', 'log opened');
        check(/CHAIN COMPLETED/.test(d.getElementById('logLines').textContent), 'chain log demo');
        var logLinesEl = d.getElementById('logLines'), logPanelEl = d.getElementById('logPanel');
        check(getComputedStyle(logLinesEl).overflowY === 'visible' && getComputedStyle(logPanelEl).overflowY === 'visible',
          'log + evidence panels have no nested scrollbars');
        check(logLinesEl.scrollHeight <= logLinesEl.clientHeight + 1 && logPanelEl.scrollHeight <= logPanelEl.clientHeight + 1,
          'log + evidence panels expand to full content height',
          JSON.stringify({ lines: [logLinesEl.scrollHeight, logLinesEl.clientHeight], panel: [logPanelEl.scrollHeight, logPanelEl.clientHeight] }));
        check(!!d.getElementById('logRefresh') && !!d.getElementById('logCopy'), 'log refresh/copy controls kept');
        await closeApp();

        out.ok = out.errors.length === 0;
      } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
      var el = document.createElement('div'); el.id = 'hb-result';
      el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
    })();
  });
})();
</script></body></html>`;
}

function hostedHarness(crossPort) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb hosted</title></head>
<body style="margin:0">
<pre id="result"></pre><div id="w18ui">CHAIN COMPLETED
23 of 23 rows returned a verdict · nc/done was sent

gate S=0x1b7a4000 = 73633792 (slide) Tb=0x1710e2ca8</div>
<button id="nc8x-load-browser" style="display:inline-flex">Load Browser</button>
<script>
window.__log = ["PARSED prims-portable-15 stubs=0/37 status=ready", "build ok -- pool decode next", "pl/restored", "CHAIN COMPLETED"];
window.w18ready = true; window.w18status = "held";
window.w18info = { version: "test", stage: "restored", status: "held", base: "0x10f25ba80" };
window.__pg = { g: 1, S: 0x1b7a4000n, Tb: 0x1710e2ca8n, ut: 0x1710e2b90n, pf: 0x1710e2c80n };
window.__ncTmpRoot = "/private/var/mobile/tmp";
window.BUILD = { key: '27.0', profile: { source: '24A437 iPhone18,4 (static)' } };
window.__mem = { "0x1b7a4000": 0x1122334455667788n, "0x10f25ba80": 0x4141414141414141n,
  "0x60000000": 0x7061676500000027n,
  "0xfffffc000": 0x656761706d6d6f63n, "0xfffffc320": 0x8acf5210b466b05n,
  "0xfffffc328": 0xc7df4666456a598bn, "0xfffffc330": 0x93e78adcded4d3d5n,
  "0xfffffc338": 0xd16c5b76ad99bccfn };
window.read64Any = function(a){ var k = "0x" + BigInt(a).toString(16); return (k in window.__mem) ? window.__mem[k] : null; };
window.write64Any = function(a, v){ var k = "0x" + BigInt(a).toString(16); window.__mem[k] = BigInt(v); return true; };
// fake frame tree for read-only peephole helpers
window.__mm = { cell: 0x90000000n, data: 0x91000000n, u8: null };
window.addrof = function(o){
  if (o && o.BYTES_PER_ELEMENT === 1 && o.buffer && typeof o.byteLength === 'number') { window.__mm.u8 = o; return window.__mm.cell; }
  return (o === document) ? 0x10000000n : 0x20000000n;
};
window.NCX = { f: function(x){ return x; }, bits: function(x){ return 0n; } };
window.read64Any = (function(orig){
  var map = { "0x10000018": 0x20000000n, "0x20000020": 0x9000n, "0x20000280": 0x30000000n,
    "0x30000008": 0x40000000n, "0x400000e8": 0x20000000n, "0x40000018": 0x50000000n,
    "0x50000008": 0x60000000n, "0x600000c8": 0x40000000n, "0x20000388": 0x70000000n,
    "0x70000000": 0x0000000c00000000n, "0x70000008": 0x80000000n, "0x70000010": 4n,
    "0x80000000": 0x72733a74756f6261n, "0x80000008": 0x00000000636f6463n,
    "0x40000088": 0n, "0x40000050": 0n, "0x40000058": 0n,
    "0x90000010": 0x91000000n };
  return function(a){ var k = "0x" + BigInt(a).toString(16); if (k in map) return map[k]; return orig(a); };
})(window.read64Any);
window.__sysCalls = [];
function rec(name, args) { window.__sysCalls.push({ name: name, args: Array.prototype.slice.call(args) }); }
window.__fileData = { "/etc/hosts": "127.0.0.1 localhost\\n::1 localhost\\n", "/etc/passwd": "root:*:0:0:root:/var/root:/bin/sh\\n" };
window.__fds = {}; window.__fdNext = 3;
window.sys = {
  geteuid: function(){ rec("geteuid", arguments); return 501; },
  getuid: function(){ rec("getuid", arguments); return 501; },
  getgid: function(){ rec("getgid", arguments); return 501; },
  getegid: function(){ rec("getegid", arguments); return 501; },
  getcwd: function(){ rec("getcwd", arguments); return "/private/preboot/Cryptexes/OS"; },
  stat64: function(p){ rec("stat64", arguments); return { path: p, mode: "0o100644", size: 42 }; },
  fstat64: function(fd){ rec("fstat64", arguments); var f = window.__fds[fd]; if (!f) return { e: "fd" }; return { size: window.__fileData[f.path].length, mode: "0o100644" }; },
  access: function(p, mode){ rec("access", arguments); return { of: 0, ck2: 2, mode: mode, path: p }; },
  probe: function(p, flags){ rec("probe", arguments); return { denied: false, fd: 3, nm: 1, ino: "0x1", path: p, flags: flags }; },
  readlink: function(p){ rec("readlink", arguments); return { linked: true, ch: "p", byte: 112, path: p }; },
  listdir: function(p){ rec("listdir", arguments);
    if (p === "/etc" || p === "/etc/") return { path: "/etc", entries: [{ name: "hosts", type: "file", ino: "0x1" }, { name: "passwd", type: "file", ino: "0x2" }], count: 2, done: true };
    return { e: "absent", note: "no such dir" };
  },
  opendir: function(p){ rec("opendir", arguments); return { id: 1, dir: "0x1f2e000", path: p, fd: 3 }; },
  status: function(){ return { S: "0x1b7a4000", tb: "0x1710e2ca8", pf: "0x1710e2c80", h: "0x1", b: "0x2", slots: ["geteuid","getuid","stat64"], bad: [], tmp: "/private/var/mobile/tmp" }; },
  memmove: function(dst, src, count){
    var d = BigInt(dst), s = BigInt(src), n = Number(count);
    if (d !== window.__mm.data + 8n || !window.__mm.u8) return { e: "dst" };
    var dv = new DataView(window.__mm.u8.buffer);
    if (dv.getBigUint64(0, true) !== 0x2000000020000000n || dv.getBigUint64(0x40, true) !== 0x2000000020000000n) return { e: "no-hdr" };
    var BASE = 0xfffffc000n;
    for (var i = 0; i < n; i++) {
      var off = s + BigInt(i) - BASE;
      var q = (off >= 0n) ? window.__mem["0x" + (BASE + off - (off & 7n)).toString(16)] : null;
      window.__mm.u8[8 + i] = (q == null) ? 0 : Number((q >> BigInt(8 * Number(off & 7n))) & 0xffn);
    }
    return { ok: true, xe: "", kind: "memmove", read: [] };
  },
  help: function(){ return {}; },
  open: function(p, flags, opts){
    if (!(p in window.__fileData)) return { e: "absent", note: "no such file" };
    var fd = window.__fdNext++;
    window.__fds[fd] = { path: p, off: 0 };
    return { fd: fd, fds: [fd], nm: 1, ino: "0x1" };
  },
  lseek: function(fd, delta){ var f = window.__fds[fd]; if (!f) return { e: "fd" }; if (delta === 0) return { n: f.off, skipped: 1 }; f.off += delta; return { n: f.off }; },
  read: function(fd, n){
    var f = window.__fds[fd]; if (!f) return { e: "fd" };
    var s = window.__fileData[f.path]; var take = Math.min(n || 96, 96, s.length - f.off);
    if (take <= 0) return { bytes: [], hex: "", eof: true };
    var sub = s.slice(f.off, f.off + take); f.off += take;
    var hx = ""; for (var i = 0; i < sub.length; i++) hx += (sub.charCodeAt(i) < 16 ? "0" : "") + sub.charCodeAt(i).toString(16);
    return { bytes: Array.from(sub).map(function(c){ return c.charCodeAt(0); }), hex: hx, n: sub.length, eof: f.off >= s.length };
  },
  close: function(fd){ if (!window.__fds[fd]) return { e: "fd" }; delete window.__fds[fd]; return { closed: true }; }
};
window.__coreipcCalls = [];
window.__coreipcFake = {
  title: function(text){
    window.__coreipcCalls.push({ m: "title", args: Array.prototype.slice.call(arguments) });
    if (text === "FAILME") return { ok: false, e: "gate", note: "simulated gate closed", delivered: false };
    return { ok: true, name: "0x0baf", delivered: true, sendAttempts: 1, wake: { ok: true, trigger: { trig: "queryCommandEnabled" } } };
  },
  urlbar: function(url){
    window.__coreipcCalls.push({ m: "urlbar", args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: "0x0bb3", delivered: true, sendAttempts: 1, wake: { ok: true, trigger: { trig: "queryCommandEnabled" } } };
  },
  clipboardString: function(text){
    window.__coreipcCalls.push({ m: "clipboardString", args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: "0x0f3f", delivered: true, sendAttempts: 1, wake: { ok: true } };
  },
  clipboardURL: function(url, titleText){
    window.__coreipcCalls.push({ m: "clipboardURL", args: Array.prototype.slice.call(arguments) });
    return { ok: true, name: "0x0f40", delivered: true, sendAttempts: 1, wake: { ok: true } };
  },
  send: function(msg, opts){
    window.__coreipcCalls.push({ m: "send", args: Array.prototype.slice.call(arguments), msg: msg, opts: opts });
    return { ok: true, name: msg && msg.name || "raw", delivered: true, sendAttempts: 1, wake: { ok: true }, dry: !!(opts && opts.dry) };
  },
  sendRaw: function(msg, opts){
    window.__coreipcCalls.push({ m: "sendRaw", args: Array.prototype.slice.call(arguments), msg: msg, opts: opts });
    return { ok: true, name: msg && msg.name || "raw", delivered: true, sendAttempts: 1, wake: { ok: true }, dry: !!(opts && opts.dry) };
  }
};
Object.defineProperty(window.sys, "coreipc", { value: window.__coreipcFake, enumerable: false, configurable: true, writable: true });
window.__fbCalls = 0;
window.__fbButton = document.getElementById("nc8x-load-browser");
window.__ncLoadBrowser = function(){ window.__fbCalls++; window.__fbButton.style.display = "none"; return true; };
window.__ncCloseBrowser = function(){ window.__fbButton.style.display = ""; return true; };
window.__copyCalls = 0;
var origExec = document.execCommand ? document.execCommand.bind(document) : null;
document.execCommand = function(cmd){
  if (cmd === "copy") { window.__copyCalls++; window.__copyVal = (document.activeElement && document.activeElement.value) || ""; return true; }
  return origExec ? origExec(cmd) : false;
};
</script>
<script src="/tools/halfboard_inject.js"></script>
<script>
(function(){
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }
  window.addEventListener('error', function(e){ out.errors.push('parent error: ' + (e.message || e.error)); });
  window.addEventListener('unhandledrejection', function(e){ out.errors.push('parent rejection: ' + e.reason); });
  (async function(){
    try {
      for (var i = 0; i < 120 && !window.__halfReady; i++) await sleep(50);
      check(!!window.__halfHost, 'injector installed parent.__halfHost');
      check(window.__halfHost && typeof window.__halfHost.openFileBrowser === 'function' &&
            typeof window.__halfHost.getChainLog === 'function' && typeof window.__halfHost.getStatus === 'function' &&
            typeof window.__halfHost.getCapabilities === 'function' && typeof window.__halfHost.memRead === 'function' &&
            typeof window.__halfHost.memWrite === 'function' && typeof window.__halfHost.getTargetFlags === 'function' &&
            typeof window.__halfHost.copyText === 'function' &&
            typeof window.__halfHost.netFetch === 'function' && typeof window.__halfHost.readFile === 'function' &&
            typeof window.__halfHost.listFiles === 'function' && typeof window.__halfHost.postUrl === 'function' &&
            typeof window.__halfHost.getDeviceInfo === 'function' && typeof window.__halfHost.snapshotPage === 'function',
            'host API has all 14 methods');
      check(!!window.__halfFrame, 'injector mounted __halfFrame');
      check(!!window.__halfReady, 'halfboard iframe loaded');
      check(window.__halfAutoShown === true && /CHAIN COMPLETED/.test(String(window.__halfAutoShownSignal)), 'auto-opened immediately when already complete', window.__halfAutoShownSignal);
      var ov = document.getElementById('nc8x-hb-overlay');
      check(!!ov && ov.style.display === 'block', 'overlay visible');
      var vm = document.querySelector('meta[name="viewport"]');
      check(!!vm && /width=device-width/.test(vm.getAttribute('content') || ''), 'mount adds device-width viewport meta');
      check(getComputedStyle(document.documentElement).overflow === 'hidden' &&
            getComputedStyle(document.body).overflow === 'hidden',
            'mount locks html/body document scroll');
      check(window.__halfScale && window.__halfScale.contentW === 390 && Math.abs(window.__halfScale.scale - window.innerWidth / 390) < 0.01, 'scaled 390 CSS px overlay');
      check(window.__fbButton.style.display === 'none', 'host Load Browser button hidden');

      var st = window.__halfHost.getStatus();
      check(st.live === true && st.S === '0x1b7a4000' && st.slots === 3 && st.bad === 0, 'getStatus live fields');
      check(st.complete === true && st.autoShown === true, 'getStatus complete/autoShown', JSON.stringify({c:st.complete,a:st.autoShown,sig:st.completeSignal}));
      check(st.helpers && st.helpers.read64Any === 'function' && st.helpers.write64Any === 'function', 'getStatus helpers', JSON.stringify(st.helpers));
      var caps = window.__halfHost.getCapabilities();
      check(caps.complete === true && caps.sysPresent === true && caps.sysMethods.length === 19, 'getCapabilities sys methods', caps.sysMethods.length);
      check(caps.helpers.read64Any === 'function' && caps.globals.sys === 'object', 'getCapabilities helpers/globals');
      var mr = window.__halfHost.memRead('0x1b7a4000');
      check(mr.ok && mr.hex === '0x1122334455667788', 'host memRead', JSON.stringify(mr));
      var mw = window.__halfHost.memWrite('0x1b7a4000', '0xdeadbeef');
      check(mw.ok && mw.verified && mw.readback === '0xdeadbeef', 'host memWrite verified', JSON.stringify(mw));
      window.__mem['0x1b7a4000'] = 0x1122334455667788n;
      var tf = window.__halfHost.getTargetFlags();
      check(tf.ok && tf.user === '0x8acf5210b466b05' && tf.kern === '0x93e78adcded4d3d5' && tf.base === '0xfffffc000', 'host getTargetFlags', JSON.stringify(tf));
      check(tf.addrUser === '0xc7df4666456a598b' && tf.addrKern === '0xd16c5b76ad99bccf', 'host getTargetFlags target addresses', JSON.stringify({au:tf.addrUser,ak:tf.addrKern}));
      check(/sys\\.memmove/.test(String(tf.note)), 'host getTargetFlags uses sys.memmove', tf.note);
      window.__mem['0xfffffc000'] = 0n;
      var tf2 = window.__halfHost.getTargetFlags();
      check(tf2.ok === false && /signature mismatch/.test(String(tf2.note)), 'getTargetFlags fails safe on bad signature', JSON.stringify(tf2));
      window.__mem['0xfffffc000'] = 0x656761706d6d6f63n;
      var savedPg = window.__pg; window.__pg = { g: 0, S: 0x1b7a4000n };
      var tf3 = window.__halfHost.getTargetFlags();
      check(tf3.ok === false && /mapping gate closed/.test(String(tf3.note)), 'getTargetFlags fails safe on closed gate', JSON.stringify(tf3));
      window.__pg = savedPg;
      var savedMm = window.sys.memmove; delete window.sys.memmove;
      var tf4 = window.__halfHost.getTargetFlags();
      check(tf4.ok === false && /sys\\.memmove/.test(String(tf4.note)), 'getTargetFlags fails safe without sys.memmove', JSON.stringify(tf4));
      window.sys.memmove = savedMm;
      var lg = window.__halfHost.getChainLog();
      check(lg.live === true && lg.lines.length === 4 && /CHAIN COMPLETED|CHAIN COMPLETED/.test(lg.lines.join('\\n')), 'getChainLog live lines', lg.source);
      var hrf = await window.__halfHost.readFile('/etc/hosts', 65536);
      check(hrf.ok && hrf.bytes === 34 && /127\\.0\\.0\\.1/.test(hrf.text || ''), 'host readFile', JSON.stringify({ok:hrf.ok,bytes:hrf.bytes,err:hrf.error}));
      var hlf = await window.__halfHost.listFiles('/etc');
      check(hlf.ok && hlf.count === 2 && hlf.entries[0].name === 'hosts', 'host listFiles', JSON.stringify({ok:hlf.ok,n:hlf.count,err:hlf.error}));
      var hpo = await window.__halfHost.postUrl('/post-test', '6869', 'text/plain', true);
      check(hpo.ok && hpo.status === 201 && hpo.responseBytes === 7 && hpo.sentBytes === 2, 'host postUrl', JSON.stringify(hpo));
      var hdi = window.__halfHost.getDeviceInfo();
      check(hdi.ok && /hb hosted/.test(hdi.title || '') && typeof hdi.userAgent === 'string', 'host getDeviceInfo');
      check(hdi.osVersion === '27.0' && hdi.osBuild === '24A437' && hdi.osDisplay === '27.0 (24A437)' &&
            hdi.deviceModel === 'iPhone18,4' && hdi.chip === 'A19 Pro' && hdi.deviceDisplay === 'A19 Pro',
        'host getDeviceInfo derives OS/build/model/chip from BUILD',
        JSON.stringify({ os: hdi.osDisplay, build: hdi.osBuild, model: hdi.deviceModel, chip: hdi.chip, dev: hdi.deviceDisplay }));
      var hsn = window.__halfHost.snapshotPage();
      check(hsn.ok && hsn.width > 0 && hsn.html.indexOf('<script') < 0 && hsn.html.indexOf('nc8x-hb-overlay') < 0, 'host snapshotPage', JSON.stringify({ok:hsn.ok,w:hsn.width,len:(hsn.html||'').length}));

      var f = window.__halfFrame, iw = f.contentWindow, d = iw.document;
      check(iw.innerWidth === 390, 'iframe content viewport 390', iw.innerWidth);
      iw.addEventListener('error', function(e){ out.errors.push('iframe error: ' + (e.message || e.error)); });
      iw.addEventListener('unhandledrejection', function(e){ out.errors.push('iframe rejection: ' + e.reason); });
      check(iw.__halfState && iw.__halfState.mode === 'host', 'iframe detects host mode');
      var autoSeen = window.__coreipcCalls.some(function(c){ return c.m === 'urlbar' && c.args && c.args[0] === 'https://sl0p.ra1n'; });
      for (var autoWait = 0; autoWait < 140 && !autoSeen; autoWait++) {
        await sleep(50);
        autoSeen = window.__coreipcCalls.some(function(c){ return c.m === 'urlbar' && c.args && c.args[0] === 'https://sl0p.ra1n'; });
      }
      check(autoSeen && iw.__halfState.coreipc && iw.__halfState.coreipc.autoUrlTarget === 'https://sl0p.ra1n' &&
            iw.__halfState.coreipc.autoUrlDelayMs === 5000,
            'CoreIPC auto Set URL fires 5s after Halfboard load', JSON.stringify(window.__coreipcCalls.slice(0, 3)));
      window.__coreipcCalls.length = 0;
      var hostedGridIds = Array.from(d.querySelectorAll('#appGrid .app')).map(function(b){ return b.getAttribute('data-app'); });
      check(d.querySelectorAll('#appGrid .app').length === 8 && hostedGridIds.join(',') === 'files,log,console,memory,sys,browser,coreipc,settings' &&
            d.querySelectorAll('.dock .dockbtn').length === 4 &&
            d.querySelectorAll('.dock .dockbtn')[3].getAttribute('data-app') === 'settings' &&
            !!d.querySelector('.dock [data-app="settings"] .icon-settings') &&
            !d.querySelector('[data-app="device"], [data-app="sop"], [data-app="spy"], [data-app="clipboard"]'),
            'hosted grid 8 (CoreIPC before Settings) + dock 4, hidden/device apps absent');
      check(d.getElementById('wBadge').textContent === 'LIVE', 'widget LIVE badge');
      check(d.getElementById('wS').textContent === '0x1b7a4000', 'widget live S');
      check(d.getElementById('wTfUsr').textContent === '0x08acf5210b466b05' && d.getElementById('wTfKern').textContent === '0x93e78adcded4d3d5', 'widget live target flags padded to 64-bit');
      check(d.getElementById('wTf').getAttribute('data-live') === '1', 'widget target flags marked live');
      check(d.getElementById('wClockOs').textContent === '27.0 (24A437)' &&
            d.getElementById('wClockChip').textContent === 'A19 Pro · iPhone18,4' &&
            /live from held page/.test(d.getElementById('wClockDeviceInfo').title || ''),
        'hosted clock header shows live OS/device', d.getElementById('wClockOs').textContent + ' / ' + d.getElementById('wClockChip').textContent);
      var htfU = d.getElementById('wTfUsr'), htfK = d.getElementById('wTfKern');
      check(Math.abs(htfU.getBoundingClientRect().width - htfK.getBoundingClientRect().width) < 0.5,
        'live target flag hex values render equal width');
      check(htfU.scrollWidth <= htfU.clientWidth + 1 && htfK.scrollWidth <= htfK.clientWidth + 1, 'live target flag values not truncated',
        JSON.stringify({ u: [htfU.scrollWidth, htfU.clientWidth], k: [htfK.scrollWidth, htfK.clientWidth] }));
      var tfLabels = Array.from(d.querySelectorAll('#wTf .w-tf-row .k')).map(function(x){ return x.textContent; });
      check(tfLabels.join('/') === 'USER/KERN', 'live target flags labels USER/KERN', tfLabels.join('/'));
      var footTxt = d.getElementById('wFoot').textContent;
      check(/19 calls/.test(footTxt) && !/syscalls/.test(footTxt), 'footer says calls not syscalls', footTxt);
      for (var bi = 0; bi < 60; bi++) {
        if (d.getElementById('wBoot').getAttribute('data-state') === 'good') break;
        await sleep(50);
      }
      check(d.getElementById('wBoot').getAttribute('data-state') === 'good' && /BOOT GOOD/.test(d.getElementById('wBoot').textContent),
        'boot indicator reads honest /status boot_mode GOOD', d.getElementById('wBoot').textContent + ' · ' + d.getElementById('wBoot').title);

      function appBtn(id) { return d.querySelector('#appGrid [data-app="' + id + '"]'); }
      function appOpen() { return d.getElementById('appView').style.display === 'flex' && d.getElementById('appView').getAttribute('aria-hidden') === 'false'; }
      async function closeApp() { d.getElementById('appBack').click(); await sleep(470); }

      // Console live in parent main world
      appBtn('console').click(); await sleep(200);
      check(appOpen() && d.getElementById('conBadge').textContent === 'LIVE', 'console live opened');
      check(/held page’s main world/.test(d.getElementById('conMode').textContent), 'console labelled live page console');
      var hConContent = d.getElementById('appContent');
      check(hConContent.classList.contains('console-mode') && getComputedStyle(hConContent).overflowY === 'hidden',
        'live console full-screen app view does not scroll');
      var hIn = d.getElementById('conIn').getBoundingClientRect();
      var hRun = d.getElementById('conRun').closest('.btnrow').getBoundingClientRect();
      var hOut = d.getElementById('conOut').getBoundingClientRect();
      var hChips = d.getElementById('conSnippets').getBoundingClientRect();
      check(hIn.bottom <= hRun.top + 1 && hRun.bottom <= hOut.top + 1 && hOut.bottom <= hChips.top + 1,
        'live console order input/run/output/chips', JSON.stringify({ inB: hIn.bottom, runT: hRun.top, runB: hRun.bottom, outT: hOut.top, outB: hOut.bottom, chipsT: hChips.top }));
      check(d.getElementById('conOut').offsetHeight > 150 && getComputedStyle(d.getElementById('conOut')).overflowY === 'auto',
        'live console output fills remaining space and scrolls', d.getElementById('conOut').offsetHeight);
      check(/Safari Web Inspector/.test(d.getElementById('conHint').textContent) && /Develop/.test(d.getElementById('conHint').textContent),
        'live console mentions Safari Web Inspector note');
      var ci = d.getElementById('conIn');
      ci.value = 'window.__testVal = 41; window.__testVal + 1';
      d.getElementById('conRun').click(); await sleep(150);
      check(/← 42/.test(d.getElementById('conOut').textContent), 'console evaluates in parent main world', d.getElementById('conOut').textContent.slice(-120));
      check(window.__testVal === 41, 'console side effect in parent global', window.__testVal);
      ci.value = 'typeof window.sys';
      d.getElementById('conRun').click(); await sleep(120);
      check(/← "object"/.test(d.getElementById('conOut').textContent), 'console typeof window.sys');
      ci.value = 'const x = await Promise.resolve(21); x * 2';
      d.getElementById('conRun').click(); await sleep(180);
      check(/← 42/.test(d.getElementById('conOut').textContent), 'console top-level await statements');
      ci.value = '({a:1, b:[2,3], s:"ok"})';
      d.getElementById('conRun').click(); await sleep(120);
      check(/a: 1, b: \\[2, 3\\], s: "ok"/.test(d.getElementById('conOut').textContent), 'console pretty object');
      ci.value = 'throw new TypeError("bad thing")';
      d.getElementById('conRun').click(); await sleep(120);
      check(/! TypeError: bad thing/.test(d.getElementById('conOut').textContent), 'console exception message');
      var chips = Array.from(d.querySelectorAll('#conSnippets .chip')).map(function(c){ return c.textContent; });
      check(chips.indexOf('sys.status()') >= 0 && chips.indexOf('typeof sys') >= 0 &&
            chips.indexOf('window.sys.status()') < 0 && chips.indexOf('typeof window.sys') < 0 &&
            chips.indexOf('typeof read64Any') >= 0, 'console snippets include sys/status/read helpers', chips.join(' | '));
      await closeApp();

      // Memory live + embedded Objects
      var origWrite64 = window.write64Any, obWriteCalls = 0;
      window.write64Any = function(){ obWriteCalls++; throw new Error('write64Any called during OB'); };
      appBtn('memory').click(); await sleep(200);
      check(appOpen() && d.getElementById('memBadge').textContent === 'LIVE', 'memory live opened');
      check(/primitives live/.test(d.getElementById('memStatus').textContent), 'memory live primitives status', d.getElementById('memStatus').textContent);
      check(d.getElementById('memAddr').value === '0x10f25ba80', 'memory live default address uses held base', d.getElementById('memAddr').value);
      var HOB = iw.__halfState.objects;
      check(!!HOB && !!d.getElementById('obCard') && !!d.getElementById('obBody') && !!d.querySelector('#appContent .ob-root'),
        'Memory app embeds Objects browser inline in hosted mode');
      check(!/How it works/.test(d.getElementById('appContent').textContent), 'hosted old Memory How it works card removed');
      check(d.getElementById('obBadge').textContent === 'LIVE' && /live page/.test(d.getElementById('obProvider').textContent),
        'hosted Objects LIVE badge/provider', d.getElementById('obBadge').textContent + ' / ' + d.getElementById('obProvider').textContent);
      check(/Live held page/.test(d.getElementById('obModeNote').textContent), 'hosted Objects live mode note');
      check(d.querySelectorAll('.ob-obj').length >= 16, 'hosted Objects lists 16 objects', d.querySelectorAll('.ob-obj').length);
      var hsnap0 = HOB.snapshot();
      check(hsnap0 && hsnap0.provider === 'live' && hsnap0.status.document.addr === '0x20000000' &&
            hsnap0.status.frame.addr === '0x40000000' && hsnap0.status.page.addr === '0x60000000',
        'hosted Objects resolves Document/LocalFrame/Page via parent primitives',
        JSON.stringify({ d: hsnap0 && hsnap0.status.document.addr, f: hsnap0 && hsnap0.status.frame.addr, p: hsnap0 && hsnap0.status.page.addr }));
      d.querySelector('.ob-obj[data-ob-id="page"]').click(); await sleep(30);
      check(/0x60000000/.test(d.querySelector('.ob-addr').textContent), 'hosted selecting Page renders 0x60000000',
        d.querySelector('.ob-addr').textContent);
      check(d.getElementById('memAddr').value === '0x60000000', 'hosted selecting Page updates #memAddr to resolved address',
        d.getElementById('memAddr').value);
      var hsnap = HOB.snapshot();
      check(hsnap.checks.some(function(c){ return c.id === 'page-main-frame' && c.ok === true; }), 'hosted page-main-frame check PASS');
      check(obWriteCalls === 0, 'OB object browsing/selection calls zero write64Any', obWriteCalls);
      window.write64Any = origWrite64;
      d.getElementById('memAddr').value = '0x1b7a4000';
      d.getElementById('memReadBtn').click(); await sleep(80);
      check(/0x1122334455667788/.test(d.getElementById('memOut').textContent), 'memory live read', d.getElementById('memOut').textContent.slice(-160));
      d.getElementById('memVal').value = '0x123456789abcdef0';
      d.getElementById('memWriteBtn').click(); await sleep(80);
      check(/verified=true/.test(d.getElementById('memOut').textContent) && /123456789abcdef0/.test(d.getElementById('memOut').textContent), 'memory live write verified', d.getElementById('memOut').textContent.slice(-160));
      d.querySelector('.ob-obj[data-ob-id="page"]').click(); await sleep(20);
      check(d.getElementById('memAddr').value === '0x60000000', 're-selecting Page restores #memAddr to 0x60000000');
      d.getElementById('memReadBtn').click(); await sleep(80);
      check(/0x7061676500000027/.test(d.getElementById('memOut').textContent), 'memory live read at selected Page address', d.getElementById('memOut').textContent.slice(-160));
      d.getElementById('memVal').value = '0xfeedfacecafebeef';
      d.getElementById('memWriteBtn').click(); await sleep(80);
      check(/verified=true/.test(d.getElementById('memOut').textContent) && /feedfacecafebeef/.test(d.getElementById('memOut').textContent) &&
            /60000000/.test(d.getElementById('memOut').textContent), 'memory live write at selected Page address verified', d.getElementById('memOut').textContent.slice(-160));
      var savedRead64 = window.read64Any, savedAddrof = window.addrof;
      delete window.read64Any; delete window.addrof;
      d.querySelector('[data-ob-act="rescan"]').click(); await sleep(50);
      check(d.getElementById('obBadge').textContent === 'NO PRIMS' &&
            /No memory-read primitives/.test(d.getElementById('obBody').textContent) &&
            /no memory primitives/.test(d.getElementById('obProvider').textContent),
        'hosted missing primitives fail closed as NO PRIMS', d.getElementById('obBadge').textContent);
      check(d.getElementById('memAddr').value === '0x60000000', 'NO PRIMS keeps current #memAddr', d.getElementById('memAddr').value);
      var addrTxt = Array.from(d.querySelectorAll('.ob-obj-addr')).map(function(x){ return x.textContent; }).join(',');
      check(addrTxt.split(',').every(function(x){ return x === '—'; }), 'NO PRIMS shows no fake object addresses', addrTxt.slice(0, 80));
      window.read64Any = savedRead64; window.addrof = savedAddrof;
      d.querySelector('[data-ob-act="rescan"]').click(); await sleep(80);
      check(d.getElementById('obBadge').textContent === 'LIVE' && HOB.snapshot().status.document.addr === '0x20000000',
        'restoring primitives + Rescan recovers LIVE', d.getElementById('obBadge').textContent);
      await closeApp();

      // Syscall live: selector + dynamic args + no-arg geteuid
      appBtn('sys').click(); await sleep(200);
      check(appOpen() && d.getElementById('sysBadge').textContent === 'LIVE', 'syscall live opened');
      var hFnSel = d.getElementById('hbSysfn');
      check(!!hFnSel && hFnSel.tagName === 'SELECT' && hFnSel.value === 'geteuid', 'live syscall selector default geteuid');
      function pickSys(fn) { hFnSel.value = fn; hFnSel.dispatchEvent(new Event('change', { bubbles: true })); }
      function lastSysCall() { return window.__sysCalls[window.__sysCalls.length - 1]; }
      window.__sysCalls.length = 0;
      d.getElementById('btnSysCall').click(); await sleep(60);
      check(/sys\\.geteuid\\(\\) => 501/.test(d.getElementById('hbOut3').textContent) && !/sys\\.geteuid\\(["']/.test(d.getElementById('hbOut3').textContent), 'live geteuid called with no path');
      check(window.__sysCalls.length === 1 && lastSysCall().name === 'geteuid' && lastSysCall().args.length === 0, 'live geteuid sent zero arguments', JSON.stringify(lastSysCall()));
      pickSys('stat64'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.stat64\\("\\/etc\\/hosts"\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'stat64' &&
            lastSysCall().args.length === 1 && lastSysCall().args[0] === '/etc/hosts', 'live stat64 default path passed', JSON.stringify(lastSysCall()));
      pickSys('fstat64'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.fstat64\\(3\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'fstat64' &&
            lastSysCall().args.length === 1 && lastSysCall().args[0] === 3, 'live fstat64 default fd 3 numeric', JSON.stringify(lastSysCall()));
      pickSys('access'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.access\\("\\/etc\\/hosts", 0\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'access' &&
            lastSysCall().args[0] === '/etc/hosts' && lastSysCall().args[1] === 0, 'live access default path+mode', JSON.stringify(lastSysCall()));
      pickSys('probe'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.probe\\("\\/etc\\/hosts", 0\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'probe' &&
            lastSysCall().args[0] === '/etc/hosts' && lastSysCall().args[1] === 0, 'live probe default path+flags', JSON.stringify(lastSysCall()));
      pickSys('readlink'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.readlink\\("\\/etc\\/hosts"\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'readlink' &&
            lastSysCall().args[0] === '/etc/hosts', 'live readlink default path', JSON.stringify(lastSysCall()));
      pickSys('listdir'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.listdir\\("\\/etc"\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'listdir' &&
            lastSysCall().args[0] === '/etc', 'live listdir default /etc', JSON.stringify(lastSysCall()));
      pickSys('opendir'); await sleep(20);
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.opendir\\("\\/etc"\\)/.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'opendir' &&
            lastSysCall().args[0] === '/etc', 'live opendir default /etc', JSON.stringify(lastSysCall()));
      pickSys('getcwd'); await sleep(20);
      check(!d.querySelector('#hbSysArgs input, #hbSysArgs select'), 'live getcwd no arg inputs');
      d.getElementById('btnSysCall').click(); await sleep(50);
      check(/sys\\.getcwd\\(\\) => /.test(d.getElementById('hbOut3').textContent) && lastSysCall().name === 'getcwd' &&
            lastSysCall().args.length === 0, 'live getcwd sent zero arguments', JSON.stringify(lastSysCall()));
      await closeApp();

      // Browser live: sandbox switch, demo cookie page, XFO/CSP detection, cross-origin SOP honest block
      appBtn('browser').click(); await sleep(200);
      check(appOpen() && d.getElementById('brBadge').textContent === 'LIVE', 'browser live opened');
      check(d.getElementById('appTitle').textContent === 'Browser' && !!d.querySelector('#appContent .safari-chrome') &&
            d.getElementById('brCookies').textContent === 'Read cookies', 'browser live has safari chrome + cookie control');
      check(d.getElementById('brUrl').value === 'https://' && d.getElementById('brUrl').placeholder === 'https://example.com',
        'browser live default URL https:// with placeholder');
      check(d.getElementById('brOut').textContent.indexOf('ready · enter a URL') >= 0 &&
            !/iOS 7 Safari-style preview|preview scripts disabled/.test(d.getElementById('appContent').textContent),
        'browser live concise initial status', d.getElementById('brOut').textContent);
      var hbSandbox = d.getElementById('brFrame').getAttribute('sandbox') || '';
      check(hbSandbox === 'allow-same-origin allow-forms', 'live browser initial sandbox same-origin + forms only', hbSandbox);
      async function waitBrowserLoad() {
        for (var wi = 0; wi < 120 && /loading /.test(d.getElementById('brOut').textContent); wi++) await sleep(100);
        await sleep(80);
      }
      var hrs = iw.__halfState.resolvePreviewUrl;
      check(hrs('example.com/a') === 'https://example.com/a' && hrs('http://example.com/x') === 'http://example.com/x' &&
            hrs('/status?human=1') === location.origin + '/status?human=1' &&
            hrs('javascript:alert(1)') === null && hrs('file:///etc/passwd') === null &&
            hrs('data:text/html,hi') === null && hrs('https://') === null,
        'live resolvePreviewUrl auto-https/relative/reject unsupported+bare');
      d.getElementById('brUrl').value = '/status?human=1';
      d.getElementById('brGo').click(); await waitBrowserLoad();
      check(d.getElementById('brUrl').value === location.origin + '/status?human=1' &&
            /\\/status\\?human=1/.test(d.getElementById('brFrame').getAttribute('src') || ''),
        'browser live resolves leading / against held origin and sets input/src', d.getElementById('brUrl').value);
      check((d.getElementById('brFrame').getAttribute('sandbox') || '') === 'allow-same-origin allow-forms',
        'same-origin URL uses allow-same-origin allow-forms (no scripts/popups/top-nav)', d.getElementById('brFrame').getAttribute('sandbox'));
      check(/loaded · /.test(d.getElementById('brOut').textContent),
        'same-origin /status loads with concise loaded status', d.getElementById('brOut').textContent.slice(0, 160));
      d.getElementById('brCookies').click(); await sleep(80);
      var hbStatusCook = d.getElementById('brOut').textContent;
      check(/source: iframe\\.contentDocument\\.cookie \\(same-origin, read-only\\)/.test(hbStatusCook) &&
            /cookies read: 0 · \\(none\\)/.test(hbStatusCook) && !/hb_demo=alpha/.test(hbStatusCook),
        'non-demo page does not get demo cookie; 0 cookies shows (none)', hbStatusCook.slice(0, 240));
      d.getElementById('brUrl').value = '/tools/browser-demo.html';
      d.getElementById('brGo').click(); await waitBrowserLoad();
      check(d.getElementById('brUrl').value === location.origin + '/tools/browser-demo.html' &&
            /\\/tools\\/browser-demo\\.html/.test(d.getElementById('brFrame').getAttribute('src') || ''),
        'browser demo page src/input resolved same-origin');
      check((d.getElementById('brFrame').getAttribute('sandbox') || '') === 'allow-same-origin allow-forms',
        'demo same-origin sandbox has no scripts/popups/top-nav');
      var hbDemoLoad = d.getElementById('brOut').textContent;
      check(/loaded · /.test(hbDemoLoad) && /browser-demo\\.html/.test(hbDemoLoad) && /Browser demo/.test(hbDemoLoad),
        'demo page loaded status includes URL + title', hbDemoLoad.slice(0, 180));
      d.getElementById('brCookies').click(); await sleep(100);
      var hbCookieOut = d.getElementById('brOut').textContent;
      check(/source: iframe\\.contentDocument\\.cookie \\(same-origin, read-only\\)/.test(hbCookieOut) &&
            /hb_demo=alpha/.test(hbCookieOut) && /cookies read: 1/.test(hbCookieOut) && /HttpOnly/.test(hbCookieOut),
        'browser live reads hb_demo=alpha via direct contentDocument.cookie', hbCookieOut.slice(0, 260));
      d.getElementById('brDom').click(); await sleep(80);
      var hbDomOut = d.getElementById('brOut').textContent;
      check(/source: direct iframe DOM \\(same-origin, read-only\\)/.test(hbDomOut) &&
            /Browser demo/.test(hbDomOut) && /hb_demo=alpha/.test(hbDomOut),
        'browser live reads demo DOM text same-origin', hbDomOut.slice(0, 240));
      var hbSeq = iw.__halfState.browserState().loadSeq;
      d.getElementById('brReload').click(); await waitBrowserLoad();
      check(iw.__halfState.browserState().loadSeq > hbSeq && /loaded · /.test(d.getElementById('brOut').textContent),
        'browser live reload reloads demo page');
      d.getElementById('brUrl').value = '/tools/browser-demo.html';
      d.getElementById('brGo').click();
      d.getElementById('brClear').click(); await sleep(500);
      var hbBs = iw.__halfState.browserState();
      check(/preview cleared/.test(d.getElementById('brOut').textContent) &&
            (d.getElementById('brFrame').getAttribute('src') || '') === 'about:blank' &&
            hbBs.lastUrl === '' && hbBs.loadTimer === false,
        'browser live clear cancels pending load/timer', JSON.stringify(hbBs));
      d.getElementById('brUrl').value = '/xfo-test';
      d.getElementById('brGo').click(); await waitBrowserLoad();
      var hbXfo = d.getElementById('brOut').textContent;
      check(/blank\\/blocked/.test(hbXfo) && /X-Frame-Options or CSP frame-ancestors/.test(hbXfo) && !/loaded · /.test(hbXfo),
        'XFO DENY reports blank/blocked not loaded', hbXfo.slice(0, 180));
      d.getElementById('brCookies').click(); await sleep(80);
      var hbXfoCook = d.getElementById('brOut').textContent;
      check(/direct cookie read unavailable \\(blank\\/blocked or no document\\)/.test(hbXfoCook) &&
            !/cross-origin SOP/.test(hbXfoCook),
        'same-origin blank/XFO cookie read says unavailable not cross-origin SOP', hbXfoCook.slice(0, 220));
      d.getElementById('brUrl').value = '/csp-test';
      d.getElementById('brGo').click(); await waitBrowserLoad();
      var hbCsp = d.getElementById('brOut').textContent;
      check(/blank\\/blocked/.test(hbCsp) && !/loaded · /.test(hbCsp),
        'CSP frame-ancestors none reports blank/blocked not loaded', hbCsp.slice(0, 180));
      // ---- validated universalAccess helper + cross-origin fetch -> srcdoc tests ----
      var mock = { policy: 0x22000000n, origin: 0x23000000n, uaAddr: 0x23000038n, oldQ: 0x100n };
      function writeMockStr(addr, dataAddr, str) {
        var len = str.length;
        window.__mem["0x" + addr.toString(16)] = (BigInt(len) << 32n);
        window.__mem["0x" + (addr + 8n).toString(16)] = dataAddr;
        window.__mem["0x" + (addr + 0x10n).toString(16)] = 4n;
        for (var i = 0; i < len; i += 8) {
          var qv = 0n;
          for (var j = 0; j < 8 && i + j < len; j++) qv |= BigInt(str.charCodeAt(i + j)) << BigInt(8 * j);
          window.__mem["0x" + (dataAddr + BigInt(i)).toString(16)] = qv;
        }
      }
      var protoImpl = 0x100000000n, hostImpl = 0x100000040n, protoData = 0x25000000n, hostData = 0x25000100n;
      function setMockProto() { writeMockStr(protoImpl, protoData, location.protocol.replace(':', '')); }
      function setMockHost() { writeMockStr(hostImpl, hostData, location.hostname); }
      setMockProto(); setMockHost();
      function seedMockOrigin() {
        window.__mem["0x200000e8"] = mock.policy;
        window.__mem["0x" + mock.policy.toString(16)] = 1n;
        window.__mem["0x" + (mock.policy + 8n).toString(16)] = mock.origin;
        window.__mem["0x" + mock.origin.toString(16)] = 1n;
        window.__mem["0x" + (mock.origin + 8n).toString(16)] = protoImpl;
        window.__mem["0x" + (mock.origin + 0x10n).toString(16)] = hostImpl;
        var portVal = BigInt(Number(location.port || (location.protocol === 'https:' ? 443 : 80)));
        window.__mem["0x" + (mock.origin + 0x18n).toString(16)] = (1n << 16n) | portVal;
        window.__mem["0x" + (mock.origin + 0x20n).toString(16)] = 0n;
        window.__mem["0x" + (mock.origin + 0x28n).toString(16)] = hostImpl;
        window.__mem["0x" + (mock.origin + 0x38n).toString(16)] = mock.oldQ;
      }
      seedMockOrigin();
      var writeLog = [];
      var origWrite64Any = window.write64Any;
      window.write64Any = function(a, v) { writeLog.push({ a: BigInt(a), v: BigInt(v) }); return origWrite64Any(a, v); };
      function resetWrites() { writeLog.length = 0; }
      var origAddrof = window.addrof;
      window.addrof = function(o){ if (o === iw.document) return 0x10000000n; return origAddrof(o); };
      var ua = iw.__halfState.ua;
      check(!!ua && typeof ua.withAccess === 'function' && ua.offset === '0x38', 'ua helper exposed for validation');
      var inspected = ua.inspect();
      check(inspected.ok === true && inspected.protocol === location.protocol.replace(':', '') && inspected.host === location.hostname &&
            inspected.port === Number(location.port) && inspected.origin === mock.origin &&
            inspected.policy === mock.policy && inspected.docUrl === 'about:srcdoc' && inspected.oldQ === mock.oldQ,
        'ua inspect validates Document->SecurityOriginPolicy->SecurityOrigin chain + origin match',
        JSON.stringify({ ok: inspected.ok, e: inspected.error, p: inspected.protocol, h: inspected.host, port: inspected.port, docUrl: inspected.docUrl }));
      // Live Air srcdoc layout: SecurityOrigin+0 (refcount+padding), +8 (static
      // protocol StringImpl pointer), and +0x20 (variant index + padding) can
      // decode as non-number JSValues, so read64Any returns null for those
      // qwords. Validation must fall back to the host/port tuple + doc
      // URL/parent origin and still write/restore.
      delete window.__mem["0x" + mock.origin.toString(16)];
      delete window.__mem["0x" + (mock.origin + 8n).toString(16)];
      delete window.__mem["0x" + (mock.origin + 0x20n).toString(16)];
      var inspUnread = ua.inspect();
      check(inspUnread.ok === true && inspUnread.originRefUnreadable === true &&
            inspUnread.originRef === null && inspUnread.protocolUnreadable === true &&
            inspUnread.protocol === null && inspUnread.variantIndexUnreadable === true &&
            inspUnread.variantIndex === null &&
            inspUnread.host === location.hostname && inspUnread.port === Number(location.port) &&
            inspUnread.portEngaged === true &&
            inspUnread.oldQ === mock.oldQ && inspUnread.protocolFallback &&
            inspUnread.protocolFallback.ok === true && inspUnread.protocolFallback.source,
        'ua inspect tolerates unreadable padded refcount + protocol + variant qwords with doc/parent origin fallback',
        JSON.stringify({ ok: inspUnread.ok, e: inspUnread.error, refU: inspUnread.originRefUnreadable, protoU: inspUnread.protocolUnreadable, varU: inspUnread.variantIndexUnreadable, fb: inspUnread.protocolFallback }));
      resetWrites();
      var unreadGood = ua.withAccess(function(){ return 'live-shape'; });
      check(unreadGood.ok && unreadGood.enabled && unreadGood.restored && unreadGood.result === 'live-shape' &&
            unreadGood.oldQ === mock.oldQ && unreadGood.newQ === (mock.oldQ | 1n) &&
            writeLog.length === 2 && writeLog[0].v === (mock.oldQ | 1n) && writeLog[1].v === mock.oldQ &&
            window.read64Any(mock.uaAddr) === mock.oldQ,
        'ua withAccess writes/restores on live-like unreadable refcount/protocol layout',
        JSON.stringify({ ok: unreadGood.ok, en: unreadGood.enabled, r: unreadGood.restored, err: unreadGood.error, writes: writeLog.length }));
      // Live Air +0x38 layout: read64Any(origin+0x38) returns null because the
      // IndexingHeader at origin+0x30 (m_filePath, null on https tuple origins)
      // is not a usable forged header. withUniversalAccess must validate the
      // host/domain/filePath preconditions, forge a finite header at +0x30,
      // read the real allowed bool qword, set low bit, restore bit first, then
      // restore +0x30 to 0n and verify every readback.
      seedMockOrigin();
      var hiddenBoolQ = 0x0001010000000000n; // https tuple origin: trustworthy engaged+true
      window.__mem["0x" + mock.uaAddr.toString(16)] = hiddenBoolQ;
      window.__mem["0x" + (mock.origin + 0x30n).toString(16)] = 0n;
      var savedRead64Any = window.read64Any;
      var FORGE_HDR = 0x0000000100000001n;
      window.read64Any = function(a) {
        var ba = BigInt(a);
        if (ba === mock.uaAddr) {
          var hdr = window.__mem["0x" + (mock.origin + 0x30n).toString(16)];
          if (hdr !== FORGE_HDR) return null;
          var k = "0x" + mock.uaAddr.toString(16);
          return (k in window.__mem) ? window.__mem[k] : null;
        }
        return savedRead64Any(a);
      };
      var inspUaUnread = ua.inspect();
      check(inspUaUnread.ok === true && inspUaUnread.oldQUnreadable === true &&
            inspUaUnread.oldQ === null && inspUaUnread.hostPtr === hostImpl &&
            inspUaUnread.uaAddr === mock.uaAddr && !inspUaUnread.error &&
            inspUaUnread.host === location.hostname && inspUaUnread.port === Number(location.port),
        'ua inspect reports unreadable out-of-window +0x38 as oldQ null without forging header',
        JSON.stringify({ ok: inspUaUnread.ok, e: inspUaUnread.error, oldQ: String(inspUaUnread.oldQ), u: inspUaUnread.oldQUnreadable, hp: String(inspUaUnread.hostPtr) }));
      resetWrites();
      var uaUnreadGood = ua.withAccess(function(){
        var bitSet = window.__mem["0x" + mock.uaAddr.toString(16)] === (hiddenBoolQ | 1n);
        var hdrClear = window.__mem["0x" + (mock.origin + 0x30n).toString(16)] === 0n;
        return (bitSet && hdrClear) ? 'ua-forged-shape' : ('bad:' + String(bitSet) + '/' + String(hdrClear));
      });
      var afterHidden = window.__mem["0x" + mock.uaAddr.toString(16)];
      var afterHeader = window.__mem["0x" + (mock.origin + 0x30n).toString(16)];
      check(uaUnreadGood.ok && uaUnreadGood.enabled && uaUnreadGood.restored &&
            uaUnreadGood.oldQUnreadable === true && uaUnreadGood.headerForge === true &&
            uaUnreadGood.oldQ === hiddenBoolQ && uaUnreadGood.newQ === (hiddenBoolQ | 1n) &&
            uaUnreadGood.readback === (hiddenBoolQ | 1n) && uaUnreadGood.restoredReadback === hiddenBoolQ &&
            uaUnreadGood.headerForgeWrite === true && uaUnreadGood.headerForgeReadback === FORGE_HDR &&
            uaUnreadGood.headerPreOpRestoreWrite === true && uaUnreadGood.headerPreOpRestoreReadback === 0n &&
            uaUnreadGood.headerRestoredWrite === true && uaUnreadGood.headerRestoredReadback === 0n &&
            uaUnreadGood.result === 'ua-forged-shape' &&
            writeLog.length === 6 &&
            writeLog[0].a === mock.origin + 0x30n && writeLog[0].v === FORGE_HDR &&
            writeLog[1].a === mock.uaAddr && writeLog[1].v === (hiddenBoolQ | 1n) &&
            writeLog[2].a === mock.origin + 0x30n && writeLog[2].v === 0n &&
            writeLog[3].a === mock.origin + 0x30n && writeLog[3].v === FORGE_HDR &&
            writeLog[4].a === mock.uaAddr && writeLog[4].v === hiddenBoolQ &&
            writeLog[5].a === mock.origin + 0x30n && writeLog[5].v === 0n &&
            afterHidden === hiddenBoolQ && afterHeader === 0n &&
            window.read64Any(mock.uaAddr) === null,
        'ua withAccess forges +0x30 header, validates/restores +0x38 bit, then restores +0x30 header',
        JSON.stringify({ ok: uaUnreadGood.ok, en: uaUnreadGood.enabled, r: uaUnreadGood.restored, err: uaUnreadGood.error, oldQ: String(uaUnreadGood.oldQ), newQ: String(uaUnreadGood.newQ), hf: uaUnreadGood.headerForgeReadback && uaUnreadGood.headerForgeReadback.toString(16), hr: String(uaUnreadGood.headerRestoredReadback), writes: writeLog.length }));
      // A readable m_domain that differs from hostPtr still fails closed before
      // any header write.
      window.__mem["0x" + (mock.origin + 0x28n).toString(16)] = hostImpl + 8n;
      resetWrites();
      var uaWrongDomain = ua.withAccess(function(){ return 'should-not-run'; });
      var wdAfterHeader = window.__mem["0x" + (mock.origin + 0x30n).toString(16)];
      check(!uaWrongDomain.ok && !uaWrongDomain.enabled && !uaWrongDomain.result &&
            /domain header mismatch/.test(uaWrongDomain.error || '') &&
            writeLog.length === 0 && wdAfterHeader === 0n,
        'ua withAccess fails closed on readable mismatched m_domain header with zero writes',
        JSON.stringify({ ok: uaWrongDomain.ok, en: uaWrongDomain.enabled, err: uaWrongDomain.error, hdr: String(wdAfterHeader), writes: writeLog.length }));
      window.__mem["0x" + (mock.origin + 0x28n).toString(16)] = hostImpl;
      // Live Air can also make the m_domain qword at +0x28 unreadable when its
      // preceding header qword has non-header padding. withAccess must tolerate
      // null there (marking domainHeaderUnreadable) while still forging +0x30.
      delete window.__mem["0x" + (mock.origin + 0x28n).toString(16)];
      resetWrites();
      var uaDomainUnread = ua.withAccess(function(){
        var bitSet = window.__mem["0x" + mock.uaAddr.toString(16)] === (hiddenBoolQ | 1n);
        var hdrClear = window.__mem["0x" + (mock.origin + 0x30n).toString(16)] === 0n;
        return (bitSet && hdrClear) ? 'ua-domain-unreadable' : ('bad:' + String(bitSet) + '/' + String(hdrClear));
      });
      var duAfterHidden = window.__mem["0x" + mock.uaAddr.toString(16)];
      var duAfterHeader = window.__mem["0x" + (mock.origin + 0x30n).toString(16)];
      check(uaDomainUnread.ok && uaDomainUnread.enabled && uaDomainUnread.restored &&
            uaDomainUnread.oldQUnreadable === true && uaDomainUnread.headerForge === true &&
            uaDomainUnread.domainHeaderUnreadable === true &&
            uaDomainUnread.result === 'ua-domain-unreadable' &&
            writeLog.length === 6 && duAfterHidden === hiddenBoolQ && duAfterHeader === 0n,
        'ua withAccess tolerates unreadable m_domain header qword and restores bit/header',
        JSON.stringify({ ok: uaDomainUnread.ok, en: uaDomainUnread.enabled, r: uaDomainUnread.restored, err: uaDomainUnread.error, du: uaDomainUnread.domainHeaderUnreadable, writes: writeLog.length }));
      seedMockOrigin();
      window.__mem["0x" + (mock.origin + 0x30n).toString(16)] = 0n;
      // Unexpected +0x38 value fails closed after restoring the forged header.
      window.__mem["0x" + mock.uaAddr.toString(16)] = 0x100n;
      resetWrites();
      var uaBadBool = ua.withAccess(function(){ return 'should-not-run'; });
      var badAfterHeader = window.__mem["0x" + (mock.origin + 0x30n).toString(16)];
      var badAfterBool = window.__mem["0x" + mock.uaAddr.toString(16)];
      check(!uaBadBool.ok && !uaBadBool.enabled && !uaBadBool.result &&
            /unexpected value/.test(uaBadBool.error || '') &&
            badAfterHeader === 0n && badAfterBool === 0x100n &&
            writeLog.length === 2 && writeLog[0].v === FORGE_HDR && writeLog[1].v === 0n,
        'ua helper fails closed on unexpected +0x38 value and restores forged header',
        JSON.stringify({ ok: uaBadBool.ok, en: uaBadBool.enabled, err: uaBadBool.error, hdr: String(badAfterHeader), q: String(badAfterBool), writes: writeLog.length }));
      window.read64Any = savedRead64Any;
      seedMockOrigin();
      var savedW64 = window.write64Any;
      var failRestoreCount = 0;
      window.write64Any = function(a, v) {
        writeLog.push({ a: BigInt(a), v: BigInt(v) });
        failRestoreCount++;
        if (failRestoreCount === 2) return false;
        return origWrite64Any(a, v);
      };
      resetWrites();
      var rf = ua.withAccess(function(){ return 'ran'; });
      window.write64Any = savedW64;
      check(!rf.ok && rf.enabled && !rf.restored && /restore/.test(rf.error || '') &&
            window.read64Any(mock.uaAddr) === (mock.oldQ | 1n),
        'ua helper fails closed when restore verification fails',
        JSON.stringify({ ok: rf.ok, en: rf.enabled, r: rf.restored, err: rf.error, q: String(window.read64Any(mock.uaAddr)) }));
      seedMockOrigin();
      var badCases = [
        ['invalid policy pointer', function(){ window.__mem["0x200000e8"] = mock.policy + 4n; }, seedMockOrigin],
        ['zero policy refcount', function(){ window.__mem["0x" + mock.policy.toString(16)] = 0n; }, seedMockOrigin],
        ['invalid origin pointer', function(){ window.__mem["0x" + (mock.policy + 8n).toString(16)] = 0x22000004n; }, seedMockOrigin],
        ['wrong protocol', function(){ writeMockStr(protoImpl, protoData, 'https'); }, setMockProto],
        ['wrong host', function(){ writeMockStr(hostImpl, hostData, 'evil.example'); }, setMockHost],
        ['wrong port', function(){ var pv = BigInt(Number(location.port || 80)); window.__mem["0x" + (mock.origin + 0x18n).toString(16)] = (1n << 16n) | (pv + 1n); }, seedMockOrigin],
        ['opaque variant', function(){ window.__mem["0x" + (mock.origin + 0x20n).toString(16)] = 1n; }, seedMockOrigin],
        ['bit already set', function(){ window.__mem["0x" + (mock.origin + 0x38n).toString(16)] = mock.oldQ | 1n; }, seedMockOrigin]
      ];
      var badOk = true, badDetail = [];
      for (var bi = 0; bi < badCases.length; bi++) {
        var bc = badCases[bi];
        bc[1]();
        resetWrites();
        var called = false;
        var br = ua.withAccess(function(){ called = true; return 'should-not-run'; });
        if (br.ok || br.enabled || br.restored || called || writeLog.length !== 0) {
          badOk = false;
          badDetail.push(bc[0] + ': ok=' + br.ok + ' en=' + br.enabled + ' called=' + called + ' writes=' + writeLog.length + ' err=' + br.error);
        }
        bc[2]();
      }
      seedMockOrigin();
      check(badOk, 'ua helper fails closed with zero writes on invalid chain/protocol/host/port/variant/already-set', badDetail.join(' | '));
      resetWrites();
      var bitDuring = false, opRan = false;
      var good = ua.withAccess(function(){ opRan = true; bitDuring = ((window.read64Any(mock.uaAddr) & 1n) === 1n); return 42; });
      var afterQ = window.read64Any(mock.uaAddr);
      check(good.ok && good.enabled && good.restored && good.result === 42 && opRan && bitDuring &&
            good.pointer === mock.uaAddr && good.pointerHex === '0x' + mock.uaAddr.toString(16) &&
            good.oldQ === mock.oldQ && good.newQ === (mock.oldQ | 1n) && good.readback === (mock.oldQ | 1n) &&
            afterQ === mock.oldQ && good.restoredReadback === mock.oldQ &&
            writeLog.length === 2 && writeLog[0].a === mock.uaAddr && writeLog[0].v === (mock.oldQ | 1n) &&
            writeLog[1].a === mock.uaAddr && writeLog[1].v === mock.oldQ,
        'ua helper sets only low bit, verifies readback, restores exact old qword synchronously',
        JSON.stringify({ ok: good.ok, en: good.enabled, r: good.restored, err: good.error, after: String(afterQ), writes: writeLog.length }));

      // Cross-origin fetch success -> capped text-only sandboxed srcdoc preview (no live iframe/subresources)
      var fetchCalls = [];
      var savedFetch = iw.fetch;
      var fakeHeaders = {
        get: function(k){ var m = { 'content-type': 'text/html; charset=utf-8', 'x-demo': 'yes' }; return m[String(k).toLowerCase()] || null; },
        forEach: function(cb){ cb('text/html; charset=utf-8', 'content-type'); cb('yes', 'x-demo'); }
      };
      var fakeHtml = '<!doctype html><html><head><title>Fetched Remote</title><style>body{background:url(https://evil.example/x)}</style><script>window.evil=1<\\/script></head><body><h1>Hello fetched remote</h1><p>target body text</p><img src="https://evil.example/i.png"></body></html>';
      iw.fetch = function(u, opts) {
        fetchCalls.push({ url: String(u), opts: opts || {}, bit: ((window.read64Any(mock.uaAddr) & 1n) === 1n) });
        return Promise.resolve({
          status: 200, statusText: 'OK', ok: true, type: 'basic', url: 'https://example.com/final/page',
          headers: fakeHeaders, text: function(){ return Promise.resolve(fakeHtml); }
        });
      };
      resetWrites();
      d.getElementById('brUrl').value = 'https://example.com/start';
      d.getElementById('brGo').click();
      for (var fw = 0; fw < 60 && iw.__halfState.browserState().previewSource !== 'srcdoc-text'; fw++) await sleep(50);
      await sleep(80);
      var fetchedSt = iw.__halfState.browserState();
      var fetchedOut = d.getElementById('brOut').textContent;
      var fetchedSrcdoc = d.getElementById('brFrame').getAttribute('srcdoc') || '';
      check(fetchCalls.length === 1 && fetchCalls[0].url === 'https://example.com/start' &&
            fetchCalls[0].opts.credentials === 'include' && fetchCalls[0].opts.cache === 'no-store' &&
            fetchCalls[0].opts.redirect === 'follow' && fetchCalls[0].bit === true &&
            window.read64Any(mock.uaAddr) === mock.oldQ &&
            writeLog.length === 2 && writeLog[0].v === (mock.oldQ | 1n) && writeLog[1].v === mock.oldQ,
        'browser cross-origin text fetch runs with UA bit set then restores old qword immediately',
        JSON.stringify({ calls: fetchCalls.length, bit: fetchCalls[0] && fetchCalls[0].bit, writes: writeLog.length, q: String(window.read64Any(mock.uaAddr)) }));
      check(fetchedSt.previewSource === 'srcdoc-rich' && fetchedSt.mode === 'cross-origin-rich' && fetchedSt.loaded === true &&
            fetchedSt.fetchedInfo && fetchedSt.fetchedInfo.ok === true && fetchedSt.fetchedInfo.status === 200 &&
            fetchedSt.fetchedInfo.finalUrl === 'https://example.com/final/page' && fetchedSt.fetchedInfo.textOnly === false &&
            fetchedSt.fetchedInfo.rich === true &&
            fetchedSt.fetchedInfo.ua && fetchedSt.fetchedInfo.ua.enabled === true && fetchedSt.fetchedInfo.ua.restored === true,
        'browser fetch records structured rich-preview result + restored UA state',
        JSON.stringify({ src: fetchedSt.previewSource, mode: fetchedSt.mode, info: fetchedSt.fetchedInfo && { s: fetchedSt.fetchedInfo.status, b: fetchedSt.fetchedInfo.bytes, e: fetchedSt.fetchedInfo.error, f: fetchedSt.fetchedInfo.finalUrl, t: fetchedSt.fetchedInfo.textOnly, r: fetchedSt.fetchedInfo.rich, ua: fetchedSt.fetchedInfo.ua && { e: fetchedSt.fetchedInfo.ua.enabled, r: fetchedSt.fetchedInfo.ua.restored } } }));
      check(fetchedSrcdoc.indexOf('Hello fetched remote') >= 0 && fetchedSrcdoc.indexOf('target body text') >= 0 &&
            fetchedSrcdoc.indexOf('Fetched Remote') >= 0 &&
            fetchedSrcdoc.indexOf('<base href="https://example.com/final/page">') >= 0 &&
            fetchedSrcdoc.indexOf('<script') < 0 && fetchedSrcdoc.indexOf('<iframe') < 0 &&
            fetchedSrcdoc.indexOf('<style>') >= 0 && fetchedSrcdoc.indexOf('<img') >= 0 &&
            fetchedSrcdoc.indexOf('evil.example') >= 0 &&
            (d.getElementById('brFrame').getAttribute('sandbox') || '') === 'allow-same-origin allow-forms' &&
            !/allow-scripts/.test(d.getElementById('brFrame').getAttribute('sandbox') || '') &&
            /Content-Security-Policy/.test(fetchedSrcdoc) && /default-src 'none'/.test(fetchedSrcdoc) &&
            /img-src https: http: data: blob:/.test(fetchedSrcdoc) && /script-src/.test(fetchedSrcdoc),
        'browser fetch renders rich HTML: keeps CSS/images/base, strips scripts/iframes, CSP blocks scripts/frames/connect', fetchedSrcdoc.slice(0, 180));
      check(/universalAccess on -> fetched \\d+ bytes -> restored/.test(fetchedOut) &&
            /preview: rendered HTML \\(scripts blocked; images\\/CSS\\/fonts allowed\\)/.test(fetchedOut) &&
            /200 OK/.test(fetchedOut) && /universalAccess: origin=0x23000000 \\+0x38 old=0x100 new=0x101 readback=ok restore=ok/.test(fetchedOut),
        'browser fetch status shows universalAccess on -> fetched bytes -> restored + rich preview', fetchedOut.slice(0, 280));
      d.getElementById('brCookies').click(); await sleep(80);
      var fetchedCook = d.getElementById('brOut').textContent;
      check(/rendered preview is sandboxed/.test(fetchedCook) && !/hb_demo=alpha/.test(fetchedCook),
        'Read cookies on rendered preview touches no sandboxed document', fetchedCook.slice(0, 240));
      d.getElementById('brDom').click(); await sleep(80);
      var fetchedDom = d.getElementById('brOut').textContent;
      check(/rendered preview is sandboxed/.test(fetchedDom) && !/hb_demo=alpha/.test(fetchedDom),
        'DOM text on rendered preview touches no sandboxed document', fetchedDom.slice(0, 240));
      // fetch failure shows local notice, no live iframe, UA restored
      iw.fetch = function(){ return Promise.reject(new Error('simulated network down')); };
      resetWrites();
      d.getElementById('brUrl').value = 'http://127.0.0.1:${crossPort}/cross-test';
      d.getElementById('brGo').click();
      for (var fw2 = 0; fw2 < 60 && iw.__halfState.browserState().previewSource !== 'local-notice'; fw2++) await sleep(50);
      await sleep(80);
      var failOut = d.getElementById('brOut').textContent;
      var failBs = iw.__halfState.browserState();
      check(failBs.previewSource === 'local-notice' && failBs.mode === 'local-notice' &&
            failBs.fetchedInfo && failBs.fetchedInfo.ok === false && /simulated network down/.test(failBs.fetchedInfo.error || '') &&
            failBs.fetchedInfo.ua && failBs.fetchedInfo.ua.restored === true &&
            (d.getElementById('brFrame').getAttribute('src') || '') === '' &&
            (d.getElementById('brFrame').getAttribute('sandbox') || '') === '' &&
            window.read64Any(mock.uaAddr) === mock.oldQ,
        'fetch failure shows local notice only, no live iframe, UA restored',
        JSON.stringify({ src: failBs.previewSource, err: failBs.fetchedInfo && failBs.fetchedInfo.error }));
      check(/blocked · cross-origin fetch unavailable/.test(failOut) && /simulated network down/.test(failOut) &&
            !/loaded · /.test(failOut) && !/cross_cookie=beta/.test(failOut),
        'fetch failure fallback status is honest (no false loaded)', failOut.slice(0, 320));
      iw.fetch = savedFetch;
      window.write64Any = origWrite64Any;
      window.addrof = origAddrof;
      check(location.pathname === '/hosted.html', 'held page was not navigated by browser');
      await closeApp();

      // CoreIPC live: whitelisted adapter, user-clicked sends, UI validation + missing state
      window.__coreipcCalls.length = 0;
      appBtn('coreipc').click(); await sleep(200);
      check(appOpen() && d.getElementById('appTitle').textContent === 'CoreIPC', 'coreipc live opened');
      check(d.getElementById('cipcBadge').textContent === 'LIVE' && !d.getElementById('cipcSendUrl').disabled &&
            !d.getElementById('cipcSendTitle').disabled && !d.getElementById('cipcSendClipStr').disabled &&
            !d.getElementById('cipcSendClipUrl').disabled && !d.getElementById('cipcSendRaw').disabled &&
            !d.getElementById('cipcSendMsg').disabled, 'coreipc available badge + enabled buttons');
      check(d.getElementById('cipcUrl').value === 'https://example.com/' &&
            d.getElementById('cipcTitle').value.length > 0 && d.getElementById('cipcClipStr').value.length > 0 &&
            d.getElementById('cipcClipUrl').value === 'https://example.com/',
            'coreipc defaults filled');
      check(window.__coreipcCalls.length === 0 && /No message sent yet/.test(d.getElementById('cipcResult').textContent),
            'coreipc does not auto-send on open', JSON.stringify(window.__coreipcCalls));
      var cipcContent = d.getElementById('appContent').textContent;
      check(!/side effects, not navigation/i.test(cipcContent) &&
            !/Nothing is sent until you press a button/i.test(cipcContent) &&
            cipcContent.indexOf('0x0bb3') >= 0 && cipcContent.indexOf('0x0baf') >= 0 &&
            cipcContent.indexOf('0x0f3f') >= 0 && cipcContent.indexOf('0x0f40') >= 0,
            'coreipc labels all four messages and omits side-effect paragraph');
      d.getElementById('cipcUrl').value = 'file:///etc/passwd';
      d.getElementById('cipcSendUrl').click(); await sleep(30);
      check(window.__coreipcCalls.length === 0 && /Refused:/.test(d.getElementById('cipcLast').textContent) &&
            d.getElementById('cipcLast').textContent.indexOf('file:') >= 0 &&
            d.getElementById('cipcResult').textContent.indexOf('file-url-refused') >= 0,
            'coreipc UI refuses file: URL without calling urlbar', d.getElementById('cipcLast').textContent);
      d.getElementById('cipcTitle').value = '   ';
      d.getElementById('cipcSendTitle').click(); await sleep(20);
      check(window.__coreipcCalls.length === 0 && /Title text is required/.test(d.getElementById('cipcLast').textContent),
            'coreipc UI validates empty title');
      d.getElementById('cipcUrl').value = 'https://oe.test/path';
      d.getElementById('cipcSendUrl').click(); await sleep(30);
      var cUrl = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cUrl && cUrl.m === 'urlbar' && cUrl.args.length === 1 && cUrl.args[0] === 'https://oe.test/path' &&
            d.getElementById('cipcResult').textContent.indexOf('"ok": true') >= 0 &&
            d.getElementById('cipcResult').textContent.indexOf('"delivered": true') >= 0 &&
            d.getElementById('cipcResult').textContent.indexOf('"sendAttempts": 1') >= 0 &&
            d.getElementById('cipcResult').textContent.indexOf('"wake"') >= 0 &&
            d.getElementById('cipcLast').textContent.indexOf('0x0bb3') >= 0 &&
            d.getElementById('cipcResultBadge').textContent === 'DELIVERED',
            'coreipc Set URL calls urlbar and shows pretty JSON result', JSON.stringify(cUrl));
      d.getElementById('cipcTitle').value = 'sl0pra1n title';
      d.getElementById('cipcSendTitle').click(); await sleep(30);
      var cTitle = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cTitle && cTitle.m === 'title' && cTitle.args.length === 1 && cTitle.args[0] === 'sl0pra1n title' &&
            d.getElementById('cipcResult').textContent.indexOf('0x0baf') >= 0 &&
            d.getElementById('cipcLast').textContent.indexOf('0x0baf') >= 0,
            'coreipc Set Title calls title with input', JSON.stringify(cTitle));
      d.getElementById('cipcClipStr').value = 'CLIP-STRING';
      d.getElementById('cipcSendClipStr').click(); await sleep(30);
      var cStr = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cStr && cStr.m === 'clipboardString' && cStr.args.length === 1 && cStr.args[0] === 'CLIP-STRING' &&
            d.getElementById('cipcResult').textContent.indexOf('0x0f3f') >= 0,
            'coreipc Clipboard String calls clipboardString with input', JSON.stringify(cStr));
      d.getElementById('cipcClipUrl').value = 'https://oe.test/clip';
      d.getElementById('cipcClipTitle').value = 'OE Clip';
      d.getElementById('cipcSendClipUrl').click(); await sleep(30);
      var cClipUrl = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cClipUrl && cClipUrl.m === 'clipboardURL' && cClipUrl.args.length === 2 &&
            cClipUrl.args[0] === 'https://oe.test/clip' && cClipUrl.args[1] === 'OE Clip' &&
            d.getElementById('cipcResult').textContent.indexOf('0x0f40') >= 0,
            'coreipc Clipboard URL calls clipboardURL with URL + title', JSON.stringify(cClipUrl));
      var clipCallsBefore = window.__coreipcCalls.length;
      d.getElementById('cipcClipUrl').value = 'file:///etc/passwd';
      d.getElementById('cipcSendClipUrl').click(); await sleep(20);
      check(window.__coreipcCalls.length === clipCallsBefore &&
            d.getElementById('cipcResult').textContent.indexOf('file-url-refused') >= 0,
            'coreipc UI refuses file: URL for clipboard URL too');
      d.getElementById('cipcRawMode').value = 'payload';
      d.getElementById('cipcRawName').value = '0x0baf';
      d.getElementById('cipcRawDest').value = '0x27';
      d.getElementById('cipcRawHex').value = '0x00';
      d.getElementById('cipcRawDry').checked = true;
      d.getElementById('cipcRawConn').value = 'parent';
      d.getElementById('cipcSendRaw').click(); await sleep(30);
      var cRaw = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cRaw && cRaw.m === 'sendRaw' && cRaw.msg && cRaw.msg.name === '0xbaf' &&
            cRaw.msg.dest === '0x27' && cRaw.msg.payload === '0x00' &&
            cRaw.opts && cRaw.opts.dry === true &&
            d.getElementById('cipcResult').textContent.indexOf('"dry": true') >= 0 &&
            d.getElementById('cipcLast').textContent.indexOf('Send raw') >= 0,
            'coreipc raw UI calls sendRaw with message object + dry option', JSON.stringify(cRaw));
      d.getElementById('cipcRawMode').value = 'body';
      d.getElementById('cipcRawName').value = '';
      d.getElementById('cipcRawDest').value = '';
      d.getElementById('cipcRawHex').value = '0000b30b000000002700000000000000010000000200000000000000';
      d.getElementById('cipcRawDry').checked = false;
      d.getElementById('cipcRawConn').value = 'net';
      d.getElementById('cipcSendMsg').click(); await sleep(30);
      var cRaw2 = window.__coreipcCalls[window.__coreipcCalls.length - 1];
      check(cRaw2 && cRaw2.m === 'send' && cRaw2.msg && cRaw2.msg.body === '0x0000b30b000000002700000000000000010000000200000000000000' &&
            cRaw2.opts && cRaw2.opts.connection === 'net' &&
            d.getElementById('cipcResult').textContent.indexOf('"ok": true') >= 0,
            'coreipc raw UI calls send with full body + net connection', JSON.stringify(cRaw2));
      var callsBeforeBadRaw = window.__coreipcCalls.length;
      d.getElementById('cipcRawMode').value = 'body';
      d.getElementById('cipcRawHex').value = '0x00';
      d.getElementById('cipcSendMsg').click(); await sleep(20);
      check(window.__coreipcCalls.length === callsBeforeBadRaw &&
            /at least 16 bytes/.test(d.getElementById('cipcLast').textContent),
            'coreipc raw UI validates full body minimum header length');
      d.getElementById('cipcRawMode').value = 'payload';
      d.getElementById('cipcRawName').value = '0xzz';
      d.getElementById('cipcRawHex').value = '0x00';
      d.getElementById('cipcSendRaw').click(); await sleep(20);
      check(window.__coreipcCalls.length === callsBeforeBadRaw &&
            /Message name must be/.test(d.getElementById('cipcLast').textContent) &&
            /hex/.test(d.getElementById('cipcLast').textContent),
            'coreipc raw UI validates message name', d.getElementById('cipcLast').textContent);
      var callsBeforeErr = window.__coreipcCalls.length;
      d.getElementById('cipcTitle').value = 'FAILME';
      d.getElementById('cipcSendTitle').click(); await sleep(30);
      check(window.__coreipcCalls.length === callsBeforeErr + 1 &&
            /FAILED/.test(d.getElementById('cipcLast').textContent) &&
            d.getElementById('cipcLast').textContent.indexOf('e=gate') >= 0 &&
            d.getElementById('cipcResult').textContent.indexOf('"e": "gate"') >= 0 &&
            d.getElementById('cipcResultBadge').textContent === 'ERROR',
            'coreipc shows helper failure honestly', d.getElementById('cipcLast').textContent);
      var savedCore = window.__coreipcFake;
      delete window.sys.coreipc;
      d.getElementById('cipcRefresh').click(); await sleep(30);
      check(d.getElementById('cipcBadge').textContent === 'NO COREIPC' &&
            d.getElementById('cipcSendUrl').disabled && d.getElementById('cipcSendTitle').disabled &&
            d.getElementById('cipcSendClipStr').disabled && d.getElementById('cipcSendClipUrl').disabled,
            'coreipc missing coreipc disables sends + NO COREIPC badge');
      check(d.getElementById('cipcStatus').textContent.indexOf('native-call/sys_extras.js') >= 0 &&
            d.getElementById('cipcStatus').textContent.indexOf('Inject') >= 0,
            'coreipc missing state gives sys_extras injection hint', d.getElementById('cipcStatus').textContent);
      var callsMissing = window.__coreipcCalls.length;
      d.getElementById('cipcSendUrl').click(); await sleep(20);
      check(window.__coreipcCalls.length === callsMissing, 'disabled coreipc button does not send');
      Object.defineProperty(window.sys, 'coreipc', { value: savedCore, enumerable: false, configurable: true, writable: true });
      d.getElementById('cipcRefresh').click(); await sleep(30);
      check(d.getElementById('cipcBadge').textContent === 'LIVE' && !d.getElementById('cipcSendUrl').disabled,
            'coreipc refresh recovers after coreipc returns');
      await closeApp();

      // Settings live (merged Device + Settings)
      appBtn('settings').click(); await sleep(250);
      check(appOpen() && d.getElementById('appTitle').textContent === 'Settings' && d.getElementById('devBadge').textContent === 'LIVE',
        'settings live opened');
      var dvo = d.getElementById('devList').textContent;
      check(/hb hosted/.test(dvo) && /User agent/.test(dvo) && /Timezone/.test(dvo) && /Screen/.test(dvo), 'settings live held page info', dvo.slice(0, 200));
      check(/OS \\/ build/.test(dvo) && /27\\.0 \\(24A437\\)/.test(dvo) &&
            /Device \\/ chip/.test(dvo) && /A19 Pro/.test(dvo) && /iPhone18,4/.test(dvo),
        'settings live OS/build and Device/chip rows', dvo.slice(0, 320));
      var dvc = d.getElementById('appContent').textContent;
      check(/sl0pra1n/.test(dvc) && /Version 2\\.0/.test(dvc) && /Chain State/.test(dvc) && /Host API/.test(dvc) &&
            /parent\\.__halfHost/.test(dvc) && !/Close sl0pra1n/.test(dvc) && !/What is shown/.test(dvc) &&
            !/post-chain launching pad/.test(dvc), 'settings live includes clean merged content');
      check(!!d.getElementById('setRefresh') && !!d.getElementById('devRefresh') &&
            !d.getElementById('setClose') && !d.getElementById('setHome'), 'settings live controls');
      d.getElementById('setRefresh').click(); await sleep(80);
      check(/Chain State/.test(d.getElementById('appContent').textContent) && /Mode/.test(d.getElementById('setState').textContent),
        'settings live chain state refresh works');
      await closeApp();

      // Files live: direct launch, close returns to Halfboard home + host button restored
      appBtn('files').click(); await sleep(180);
      check(!appOpen() && !iw.__halfState.activeApp(), 'hosted files launches directly without intermediate app view');
      check(window.__fbCalls === 1, 'files calls __ncLoadBrowser once');
      check(window.__fbButton.style.display === 'none', 'host Load Browser button hidden while browser open');
      window.__ncCloseBrowser();
      check(window.__fbButton.style.display !== 'none', 'host Load Browser button restored after browser close');
      check(!appOpen() && !iw.__halfState.activeApp(), 'closing file browser returns directly to Halfboard home');
      appBtn('files').click(); await sleep(80);
      check(window.__fbCalls === 2 && window.__fbButton.style.display === 'none', 'files tap reopens embedded browser');
      window.__ncCloseBrowser();
      window.__ncCloseHalfboard();
      check(ov.style.display === 'none', 'closeHalfboard hides overlay');
      check(window.__fbButton.style.display !== 'none', 'host Load Browser button restored');
      var frameBefore = window.__halfFrame;
      window.__ncOpenHalfboard();
      check(ov.style.display === 'block' && window.__halfFrame === frameBefore, 'reopen reuses same iframe');
      check(window.__fbButton.style.display === 'none', 'host button hidden again');

      // Settings has no redundant Close/Session card; top Home still closes it
      appBtn('settings').click(); await sleep(200);
      check(appOpen() && d.getElementById('appTitle').textContent === 'Settings', 'settings reopened');
      check(!d.getElementById('setClose') && !d.getElementById('setHome'), 'settings has no Close sl0pra1n or redundant Home button');
      await closeApp();

      out.ok = out.errors.length === 0;
    } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
    var el = document.createElement('div'); el.id = 'hb-result';
    el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
  })();
})();
</script></body></html>`;
}

function watcherHarness() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb watcher</title></head>
<body style="margin:0">
<pre id="result">incomplete chain</pre>
<script>
window.__log = [];
</script>
<script src="/tools/halfboard_inject.js"></script>
<script>
(function(){
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }
  window.addEventListener('error', function(e){ out.errors.push('parent error: ' + (e.message || e.error)); });
  window.addEventListener('unhandledrejection', function(e){ out.errors.push('parent rejection: ' + e.reason); });
  (async function(){
    try {
      await sleep(650);
      check(!window.__halfFrame && !document.getElementById('nc8x-hb-overlay'), 'pre-completion: no overlay/frame created');
      check(window.__halfAutoShown === false, 'pre-completion: autoShown false');
      check(!!window.__halfHost, 'host adapter installed early');
      // complete the chain
      window.__pg = { g: 1, S: 0x1b7a4000n };
      window.w18ready = true; window.w18status = "held";
      window.sys = { status: function(){ return { S: "0x1b7a4000", slots: [], bad: [] }; } };
      window.__ncLoadBrowser = function(){ return true; };
      var panel = document.createElement('div'); panel.id = 'w18ui';
      panel.textContent = 'CHAIN COMPLETED\\n23 of 23 rows returned a verdict';
      document.body.appendChild(panel);
      for (var i = 0; i < 80 && !window.__halfAutoShown; i++) await sleep(50);
      check(window.__halfAutoShown === true, 'auto-opened after chain completion', window.__halfAutoShownSignal);
      for (var j = 0; j < 80 && !window.__halfReady; j++) await sleep(50);
      check(!!window.__halfFrame && !!window.__halfReady, 'watcher mounted halfboard frame');
      var ov = document.getElementById('nc8x-hb-overlay');
      check(!!ov && ov.style.display === 'block', 'overlay visible after auto-open');
      check(window.__halfAutoShownSignal === 'panel:CHAIN COMPLETED', 'auto-show signal recorded', window.__halfAutoShownSignal);
      window.__ncCloseHalfboard();
      check(ov.style.display === 'none', 'close hides auto-opened overlay');
      await sleep(500);
      check(ov.style.display === 'none', 'watcher does not reopen after user close');
      out.ok = out.errors.length === 0;
    } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
    var el = document.createElement('div'); el.id = 'hb-result';
    el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
  })();
})();
</script></body></html>`;
}

function bootHarness(opts) {
  const status = JSON.stringify(opts.status);
  const live = JSON.stringify(opts.live);
  const wantState = JSON.stringify(opts.wantState);
  const wantLabel = JSON.stringify(opts.wantLabel);
  const expectInferred = opts.expectInferred ? 'true' : 'false';
  const expectReason = opts.expectReason || '';
  const reasonCheck = opts.expectInferred ? ` && /${expectReason}/.test(wb.title)` : '';
  return `<!doctype html><html><head><meta charset="utf-8"><title>hb boot ${opts.name}</title></head>
<body style="margin:0;background:#222">
<script>
var __bootStatus = ${status};
var __bootLive = ${live};
window.__halfHost = {
  getStatus: function(){ return JSON.parse(JSON.stringify(__bootLive)); },
  netFetch: function(url){
    if (url === '/status') return Promise.resolve({ ok: true, status: 200, body: JSON.stringify(__bootStatus) });
    return Promise.resolve({ ok: false, status: 404, error: 'not found' });
  },
  getTargetFlags: function(){ return { ok: false, note: 'test' }; },
  getDeviceInfo: function(){ return { ok: false, error: 'test' }; }
};
</script>
<iframe id="hb" src="/tools/halfboard.html" style="width:390px;height:844px;border:0" title="halfboard"></iframe>
<script>
(function(){
  var out = { ok: false, checks: [], errors: [] };
  function check(c, n, d) { out.checks.push({ ok: !!c, name: n, detail: d == null ? '' : String(d) }); }
  function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }
  var f = document.getElementById('hb');
  f.addEventListener('load', function(){
    (async function(){
      try {
        var iw = f.contentWindow, d = iw.document;
        iw.addEventListener('error', function(e){ out.errors.push('iframe error: ' + (e.message || e.error)); });
        iw.addEventListener('unhandledrejection', function(e){ out.errors.push('iframe rejection: ' + e.reason); });
        for (var i = 0; i < 50; i++) {
          if (d.getElementById('wBoot').getAttribute('data-state') === ${wantState}) break;
          await sleep(60);
        }
        var wb = d.getElementById('wBoot');
        check(wb.getAttribute('data-state') === ${wantState} && wb.textContent.indexOf(${wantLabel}) >= 0,
          '${opts.name} boot UI state/label', wb.getAttribute('data-state') + ' / ' + wb.textContent + ' / ' + wb.title);
        if (${expectInferred}) {
          check(/inferred/i.test(wb.title) && /boot_mode=unknown/.test(wb.title) && /uc1\\/pe/.test(wb.title)${reasonCheck},
                '${opts.name} boot tooltip explains inference', wb.title);
        } else {
          check(/not inferred/i.test(wb.title) && !/inferred GOOD/i.test(wb.title),
            '${opts.name} boot tooltip stays honest (not inferred)', wb.title);
        }
        out.ok = out.errors.length === 0;
      } catch (e) { out.errors.push(String(e && (e.stack || e.message) || e)); }
      var el = document.createElement('div'); el.id = 'hb-result';
      el.textContent = 'HBRESULT ' + JSON.stringify(out); document.body.appendChild(el);
    })();
  });
})();
</script></body></html>`;
}

function run(url) {
  return new Promise(function (resolve) {
    const args = [
      '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
      '--enable-logging=stderr', '--log-level=0',
      '--window-size=980,1741', '--virtual-time-budget=40000', '--dump-dom', url
    ];
    const p = spawn(CHROME, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', function (d) { out += d; });
    p.stderr.on('data', function (d) { err += d; });
    p.on('close', function (code) {
      const m = /HBRESULT (\{[\s\S]*?\})<\/div>/.exec(out) || /HBRESULT (\{[\s\S]*?\})/.exec(out);
      if (!m) resolve({ parseError: 'no HBRESULT (rc=' + code + ') stderr=' + err.slice(-1500) });
      else {
        try {
          const txt = m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
          resolve({ rep: JSON.parse(txt), stderr: err });
        } catch (e) { resolve({ parseError: 'bad HBRESULT json: ' + e + ' ' + m[1].slice(0, 400) }); }
      }
    });
  });
}

(async function main() {
  const crossServer = http.createServer(function (req, res) {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/cross-test') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'set-cookie': 'cross_cookie=beta; Path=/' });
      res.end('<!doctype html><html><head><title>cross test</title></head><body>cross origin secret page</body></html>');
      return;
    }
    res.writeHead(404); res.end('not found');
  });
  await new Promise(function (r) { crossServer.listen(0, '127.0.0.1', r); });
  const crossPort = crossServer.address().port;
  const server = http.createServer(function (req, res) {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/tools/halfboard.html') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(HB); return; }
    if (u.pathname === '/tools/halfboard_inject.js') { res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' }); res.end(INJ); return; }
    if (u.pathname === '/standalone.html') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(standaloneHarness()); return; }
    if (u.pathname === '/hosted.html') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(hostedHarness(crossPort)); return; }
    if (u.pathname === '/watcher.html') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(watcherHarness()); return; }
    if (u.pathname === '/boot-ready.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(bootHarness({
        name: 'boot-ready',
        status: { count: 7, last: 'manual/done', tag: 'manual', stage: 'held', verdict: 'CHAIN COMPLETED',
          boot: '⚠ UNKNOWN (no-data)', boot_mode: 'unknown', recovery: 'none', doc: '✅ LANDED',
          run_verdict: '✅ READY', missing: ['uc1', 'pe'] },
        live: { live: true, S: '0x1b7a4000', slots: 32, bad: 0, chainReady: false, gate: false,
          complete: false, chainStatus: 'held', stage: 'restored', sysMethodCount: 32, uptimeMs: 1000 },
        wantState: 'good', wantLabel: 'BOOT GOOD', expectInferred: true,
        expectReason: 'doc LANDED \\+ run_verdict READY'
      })); return;
    }
    if (u.pathname === '/boot-livechain.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(bootHarness({
        name: 'boot-livechain',
        status: { count: 7, last: 'manual/done', tag: 'manual', stage: 'held', verdict: 'CHAIN COMPLETED',
          boot: '⚠ UNKNOWN (no-data)', boot_mode: 'unknown', recovery: 'none', doc: 'L2_UNKNOWN',
          run_verdict: 'NOT READY', missing: ['uc1', 'pe'] },
        live: { live: true, S: '0x1b7a4000', slots: 32, bad: 0, chainReady: true, gate: true,
          complete: true, chainStatus: 'held', stage: 'restored', sysMethodCount: 32, uptimeMs: 1000 },
        wantState: 'good', wantLabel: 'BOOT GOOD', expectInferred: true,
        expectReason: 'live page chain ready \\+ gate open \\+ chain complete'
      })); return;
    }
    if (u.pathname === '/boot-unknown.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(bootHarness({
        name: 'boot-unknown',
        status: { count: 7, last: 'manual/done', tag: 'manual', stage: 'held', verdict: 'CHAIN COMPLETED',
          boot: '⚠ UNKNOWN (no-data)', boot_mode: 'unknown', recovery: 'reload', doc: 'L2_UNKNOWN',
          run_verdict: 'NOT READY', missing: ['uc1', 'pe', 'D'] },
        live: { live: true, S: '0x1b7a4000', slots: 32, bad: 0, chainReady: false, gate: false,
          complete: false, chainStatus: 'running', stage: 'restored', sysMethodCount: 32, uptimeMs: 1000 },
        wantState: 'unknown', wantLabel: 'BOOT UNKNOWN', expectInferred: false
      })); return;
    }
    if (u.pathname === '/net-test') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'x-halfboard-test': 'yes' });
      res.end('0123456789abcdef'); return;
    }
    if (u.pathname === '/tools/browser-demo.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(BROWSER_DEMO); return;
    }
    if (u.pathname === '/xfo-test') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-frame-options': 'DENY' });
      res.end('<!doctype html><html><head><title>xfo test</title></head><body>xfo blocked body</body></html>'); return;
    }
    if (u.pathname === '/csp-test') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "frame-ancestors 'none'" });
      res.end('<!doctype html><html><head><title>csp test</title></head><body>csp blocked body</body></html>'); return;
    }
    if (u.pathname === '/cookie-test') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'set-cookie': 'hb_demo=alpha; Path=/' });
      res.end('<!doctype html><html><head><title>cookie test</title></head><body>cookie test page</body></html>'); return;
    }
    if (u.pathname === '/status') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ count: 7, last: 'test/done', at: '2026-12-20T00:00:00Z', ip: '127.0.0.1', tag: 't', stage: 'held', verdict: 'CHAIN COMPLETED',
        boot: '✅ GOOD', boot_mode: 'good', recovery: 'none', doc: '✅ LANDED', run_verdict: '✅ READY' })); return;
    }
    if (u.pathname === '/post-test') {
      let body = [];
      req.on('data', function (c) { body.push(c); });
      req.on('end', function () {
        res.writeHead(201, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('ok-post'); return;
      });
      return;
    }
    res.writeHead(404); res.end('not found');
  });
  await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
  const port = server.address().port;
  let totalPass = 0, totalFail = 0;
  for (const name of ['standalone', 'hosted', 'watcher', 'boot-ready', 'boot-livechain', 'boot-unknown']) {
    console.log('--- ' + name + ' ---');
    const res = await run('http://127.0.0.1:' + port + '/' + name + '.html');
    if (res.parseError) { console.log('FAIL ' + res.parseError); totalFail++; continue; }
    for (const c of res.rep.checks || []) {
      if (c.ok) { totalPass++; console.log('ok   ' + c.name + (c.detail ? ' — ' + c.detail.slice(0, 140) : '')); }
      else { totalFail++; console.log('FAIL ' + c.name + (c.detail ? ' — ' + c.detail.slice(0, 300) : '')); }
    }
    for (const e of res.rep.errors || []) { totalFail++; console.log('FAIL ' + name + ' error: ' + e); }
    const consoleErr = (res.stderr || '').split('\n').filter(function (l) { return /CONSOLE|Uncaught|TypeError|ReferenceError|SyntaxError/i.test(l); });
    if (consoleErr.length) { console.log('STDERR console lines:\n' + consoleErr.slice(0, 12).join('\n')); }
    if (!res.rep.ok && !(res.rep.errors || []).length) { totalFail++; console.log('FAIL rep.ok=false'); }
  }
  server.close();
  crossServer.close();
  console.log('halfboard_validate: ' + (totalPass + totalFail) + ' checks, ' + totalFail + ' failed');
  process.exit(totalFail ? 1 : 0);
})();
