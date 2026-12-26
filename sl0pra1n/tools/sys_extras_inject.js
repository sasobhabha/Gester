/* tools/sys_extras_inject.js -- live injector for native-call/sys_extras.js.
 *
 * Safe, no-reload loader for an already-held Air page.  It fetches the
 * standalone module and evaluates it in the held parent window (or the
 * current window when already there).  The module attaches window.sys.b2 and
 * window.sys.coreipc itself; this loader only reports what happened.
 *
 * Use from Safari Web Inspector / the eval channel:
 *   (0,eval)(await (await fetch('/tools/sys_extras_inject.js?v=' + Date.now())).text())
 * or mount/eval it from a same-origin Halfboard srcdoc iframe (it targets
 * window.parent when the parent has window.sys).
 *
 * Returns a Promise resolving to {ok, target, module, b2, coreipc, methods, error?}.
 */
(function () {
  "use strict";
  var W = (typeof window !== "undefined") ? window : this;
  var target = W;
  try {
    if (W.parent && W.parent !== W && W.parent.window &&
        (W.parent.window.sys || W.parent.window.NCSYS)) target = W.parent;
  } catch (e0) {}
  var url = "/native-call/sys_extras.js?v=" + Date.now();
  var p = fetch(url, { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("fetch " + url + " -> HTTP " + r.status);
    return r.text();
  }).then(function (text) {
    var ev = (target && typeof target.eval === "function") ?
             target.eval.bind(target) : function (t) { return (0, eval)(t); };
    ev(text);
    var sys = target.sys || target.NCSYS || null;
    try {
      if (typeof target.__ncSysExtrasInstall === "function")
        target.__ncSysExtrasInstall(sys, target);
    } catch (eI) {}
    var ok = !!(sys && sys.b2 && sys.coreipc);
    var out = {
      ok: ok,
      target: (target === W) ? "self" : "parent",
      module: target.__ncSysExtras ? target.__ncSysExtras.VERSION : null,
      b2: !!(sys && sys.b2),
      coreipc: !!(sys && sys.coreipc),
      methods: sys ? Object.keys(sys) : [],
      error: ok ? null : "module loaded but window.sys.b2/coreipc missing (is window.sys mounted?)"
    };
    return out;
  }).catch(function (e) {
    return { ok: false, target: (target === W) ? "self" : "parent",
             error: String(e && e.message || e) };
  });
  try { W.__ncLoadSysExtras = function () { return p; }; } catch (e1) {}
  try { target.__ncLoadSysExtras = function () { return p; }; } catch (e2) {}
  return p;
})();
