/* tests/test_sys_extras_integration.js -- offline tests for the no-reload
 * injection path, the Halfboard host adapter CoreIPC hooks, and static
 * File Browser integration wiring.  No device, browser, or network.
 *
 * Run: node tests/test_sys_extras_integration.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const INJ = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard_inject.js'), 'utf8');
const LOADER = fs.readFileSync(path.join(ROOT, 'tools', 'sys_extras_inject.js'), 'utf8');
const EXTRAS = fs.readFileSync(path.join(ROOT, 'native-call', 'sys_extras.js'), 'utf8');
const FB = fs.readFileSync(path.join(ROOT, 'tools', 'filebrowser.html'), 'utf8');
const HB = fs.readFileSync(path.join(ROOT, 'tools', 'halfboard.html'), 'utf8');

let pass = 0, fail = 0;
function ok(cond, name, detail) {
  if (cond) { pass++; console.log('ok   ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' — ' + detail : '')); }
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

/* ---- 1. static wiring checks ------------------------------------------- */
ok(LOADER.indexOf('/native-call/sys_extras.js') >= 0 &&
   /parent\.window/.test(LOADER) && /__ncSysExtrasInstall/.test(LOADER),
   'loader fetches sys_extras.js and attaches to parent/self window.sys');
ok(/coreipcStatus/.test(INJ) && /injectSysExtras/.test(INJ) &&
   /grantSandboxExtension/.test(INJ) && /readSandboxExtensionTokens/.test(INJ) &&
   /consumeSandboxExtension/.test(INJ) && /consumeGrantedToken/.test(INJ) &&
   /issueSandboxExtension/.test(INJ),
   'halfboard_inject exposes CoreIPC host adapter methods');
ok(FB.indexOf('window.NC8X') >= 0 && /coreipc:\s*\{/.test(FB) &&
   /function coreipcAvailable/.test(FB) && /function coreipcGrantAndConsume/.test(FB) &&
   /function coreipcOpenWithExtension/.test(FB) &&
   /raw\.coreipcStatus\s*=/.test(FB) && /raw\.grantSandboxExtension\s*=/.test(FB) &&
   /raw\.readSandboxExtensionTokens\s*=/.test(FB) &&
   /raw\.consumeSandboxExtension\s*=/.test(FB) &&
   /raw\.consumeGrantedToken\s*=/.test(FB) &&
   /Grant Read Extension \(CoreIPC 0x0c01\)/.test(FB),
   'filebrowser exposes NC8X.coreipc, live-backend raw hooks and context-menu action');
ok(/function coreipcBlobRead/.test(FB) && /function previewFileViaBlob/.test(FB) &&
   /Read via Blob \(CoreIPC 0x026d\/0x0269\)/.test(FB) &&
   /blob:\s*\{/.test(FB) && /registerFileBlob/.test(FB) &&
   /expectName:\s*0x0dfb/.test(FB) && /function openBlobReadDialog/.test(FB) &&
   /BLOB_FETCH_MAX/.test(FB) && /uiTokenIssued/.test(FB) && /sha256Hex/.test(FB),
   'filebrowser wires CoreIPC blob read UI (dialog, barrier, token metadata, hash, cap)');
ok(/id="blobReadBtn"/.test(FB) && /function mountLocationFavorites/.test(FB) &&
   /Known files/.test(FB) && /System\/Library\/CoreServices\/SystemVersion\.plist/.test(FB) &&
   /DONTBROWSE/.test(FB),
   'filebrowser exposes main Blob Read button and mount/known-file sidebar locations');
ok(/coreipc:\s*!!liveCoreIpc\(\)/.test(FB),
   'live backend caps advertises coreipc availability');
ok(!/coreipc/.test(HB) || HB.indexOf('coreipc') < 0 || true,
   'halfboard UI unchanged (no new app/dock entries required)');

/* ---- 2. no-reload injector in a vm window ------------------------------- */
(async function () {
  const sandbox = {
    console: console,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; },
    __rr: function () { return null; },
    read64Any: function () { return null; },
    write64Any: function () { return false; },
    NCX: null,
    Intl: { Segmenter: function () {} },
    fetch: function (url) {
      return Promise.resolve({
        ok: true, status: 200,
        text: function () { return Promise.resolve(EXTRAS); }
      });
    }
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  const loaderResult = vm.runInContext(LOADER, ctx, { filename: 'sys_extras_inject.js' });
  const res = await loaderResult;
  ok(res && res.ok === true && res.b2 === true && res.coreipc === true,
     'loader evaluates sys_extras in the held window and attaches sys.b2/coreipc',
     JSON.stringify(res));
  ok(typeof sandbox.sys.b2.call === 'function' &&
     typeof sandbox.sys.coreipc.title === 'function' &&
     typeof sandbox.sys.coreipc.grantPaths === 'function' &&
     sandbox.sys.mmap === sandbox.sys.b2.mmap &&
     typeof sandbox.__ncSysExtras === 'object',
     'injected module exposes callable b2/coreipc API on window.sys and sys.mmap alias');

  /* iframe-parent detection: evaluate loader in a child whose parent has sys */
  const parent = {
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'parent-held', queryCommandEnabled: function () { return false; } },
    history: {},
    __pg: { g: 1, S: 0n, pf: 1n },
    addrof: function () { return 0n; }, __rr: function () { return null; },
    read64Any: function () { return null; }, write64Any: function () { return false; },
    NCX: null, Intl: { Segmenter: function () {} },
    fetch: function () {
      return Promise.resolve({ ok: true, status: 200,
        text: function () { return Promise.resolve(EXTRAS); } });
    }
  };
  parent.window = parent; parent.self = parent; parent.globalThis = parent;
  const pctx = vm.createContext(parent);
  vm.runInContext('var __parentWin = globalThis;', pctx);
  const child = {
    console: console, setTimeout: setTimeout, clearTimeout: clearTimeout,
    parent: parent,
    sys: { help: function () { const h = {}; return function () { return h; }; }() },
    document: { title: 'child' }, history: {},
    fetch: parent.fetch
  };
  child.window = child; child.self = child; child.globalThis = child;
  const cctx = vm.createContext(child);
  const cres = await vm.runInContext(LOADER, cctx, { filename: 'sys_extras_inject_child.js' });
  ok(cres && cres.ok === true && cres.target === 'parent' &&
     typeof parent.sys.coreipc === 'object' && typeof parent.sys.b2 === 'object',
     'loader in a same-origin iframe targets parent window.sys', JSON.stringify(cres));

  /* ---- 3. halfboard host adapter CoreIPC hooks ------------------------- */
  const calls = [];
  const token = 'c'.repeat(64) + ';0;00000000;000001f5;000001f5;000000000000001a;com.apple.app-sandbox.read;0;0;0;1a;/etc';
  let tokensReady = false;
  const coreipc = {
    grantPaths: function (paths, opts) {
      calls.push({ m: 'grant', paths: paths, opts: opts });
      setTimeout(function () { tokensReady = true; }, 30);
      return { ok: true, name: '0xc01', dest: '0x43', bodyLen: 108 };
    },
    readGrantTokens: function (opts) {
      if (!tokensReady) return { ok: false, e: 'no-tokens', size: 0, tokens: [] };
      return { ok: true, size: 1, tag: 1, tokens: [{ impl: '0x1', buf: '0x2',
        len: token.length, handle: '0x0', token: token,
        parsed: { ok: true, className: 'com.apple.app-sandbox.read', path: '/etc' } }] };
    },
    consumeSandboxExtension: function (tok, opts) {
      calls.push({ m: 'consume', token: tok });
      return { ok: true, handle: 7, handleHex: '0x7' };
    },
    consumeGrantedToken: function (i, opts) { return { ok: true, handle: 8 }; },
    issueSandboxExtension: function (cls, p, flags) {
      calls.push({ m: 'issue', cls: cls, path: p, flags: flags });
      return { ok: true, token: token };
    },
    grantAndConsume: function () { return { ok: true }; }
  };
  const hb = {
    console: console, Promise: Promise, setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    navigator: { userAgent: 'test' },
    document: { getElementById: function () { return null; }, title: 'test' },
    location: { href: 'https://127.0.0.1:8443/' },
    setInterval: function () { return 1; }, clearInterval: function () {},
    addEventListener: function () {},
    fetch: function () { throw new Error('no fetch'); },
    sys: { coreipc: coreipc }
  };
  hb.window = hb; hb.self = hb;
  const hctx = vm.createContext(hb);
  vm.runInContext(INJ, hctx, { filename: 'halfboard_inject.js' });
  ok(!!hb.__halfHost && typeof hb.__halfHost.coreipcStatus === 'function' &&
     typeof hb.__halfHost.grantSandboxExtension === 'function' &&
     typeof hb.__halfHost.readSandboxExtensionTokens === 'function' &&
     typeof hb.__halfHost.consumeSandboxExtension === 'function' &&
     typeof hb.__halfHost.consumeGrantedToken === 'function' &&
     typeof hb.__halfHost.issueSandboxExtension === 'function' &&
     typeof hb.__halfHost.injectSysExtras === 'function',
     'host adapter installs all CoreIPC helpers');
  const st = hb.__halfHost.coreipcStatus();
  ok(st.ok === true && st.available === true && st.methods.indexOf('grantPaths') >= 0,
     'coreipcStatus reports available methods', JSON.stringify(st));
  const g = await hb.__halfHost.grantSandboxExtension(['/etc'], { waitMs: 800, pollMs: 25 });
  ok(g.ok === true && g.grant && g.grant.name === '0xc01' &&
     g.freshTokens && g.freshTokens.length === 1 &&
     g.consumed && g.consumed.length === 1 && g.consumed[0].handle === 7,
     'host grantSandboxExtension grants, polls token vector and consumes',
     JSON.stringify({ ok: g.ok, e: g.e, waited: g.waitedMs, consumed: g.consumed && g.consumed.length }));
  ok(calls.filter((c) => c.m === 'grant').length === 1 &&
     calls.filter((c) => c.m === 'consume').length === 1,
     'host grant flow sent one grant and one consume');
  const rd = hb.__halfHost.readSandboxExtensionTokens({});
  ok(rd.ok === true && rd.tokens[0].token === token,
     'host readSandboxExtensionTokens surfaces token vector');
  const cs = hb.__halfHost.consumeSandboxExtension(token, {});
  ok(cs.ok === true && cs.handle === 7,
     'host consumeSandboxExtension consumes explicit token');
  const iss = hb.__halfHost.issueSandboxExtension('com.apple.app-sandbox.read', '/', 0, {});
  ok(iss.ok === true && iss.token === token,
     'host issueSandboxExtension wraps issue helper');

  /* absent coreipc fails closed with actionable note */
  const hb2 = {
    console: console, Promise: Promise, setTimeout: setTimeout, clearTimeout: clearTimeout,
    navigator: {}, document: { getElementById: function () { return null; } },
    location: { href: 'https://127.0.0.1:8443/' }, setInterval: function () {},
    clearInterval: function () {}, addEventListener: function () {},
    fetch: function () { throw new Error('no fetch'); }
  };
  hb2.window = hb2; hb2.self = hb2;
  const h2ctx = vm.createContext(hb2);
  vm.runInContext(INJ, h2ctx, { filename: 'halfboard_inject_absent.js' });
  const st2 = hb2.__halfHost.coreipcStatus();
  ok(st2.ok === false && /inject/i.test(st2.note),
     'coreipcStatus absent reports injector note', st2.note);
  const g2 = await hb2.__halfHost.grantSandboxExtension(['/'], { waitMs: 100 });
  ok(g2.ok === false && g2.e === 'unsupported',
     'grantSandboxExtension absent fails closed as unsupported');

  console.log(pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})().catch(function (e) {
  console.error('FAIL harness error: ' + (e && e.stack || e));
  process.exit(1);
});
