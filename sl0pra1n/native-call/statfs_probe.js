/* statfs_probe.js -- standalone live probe for nc127 (window.sys statfs/
   fstatfs/mounts + dup + mkpath + notify_*).

   Usage on the held Guava/Air page (eval channel, or paste into the Inspector
   after /nc-native.js has loaded):

     var r = await (0, eval)(await (await fetch('/statfs_probe.js')).text());

   or directly through the row hook:
     window.__nc.sftestLive(logFn, {tmp: '/private/var/mobile/.../tmp'})

   Stages (each posted as /beacon/nc/sf_eval_<stage>?v=... BEFORE the next
   native call, so a death mid-stage leaves the prior stage on the wire):
     p0           gate(_statfs/_fstatfs/_dup/_mkpath_np/_notify_*): slot,
                  masked qword, target (static or live-measured), ok
     statfs_N     statfs("/", "/private/var", "/System/Cryptexes/OS",
                  "/private/preboot", "/dev", "/private/tmp") decoded fields
     statfs_missing  an absent path -> fail-closed {e:'failed'}
     mounts       sys.mounts() deduped by f_mntonname
     open_dir_try / fstatfs_dir   fstatfs(opendir fd)
     dup_file     open /etc/hosts -> sys.dup -> fstat compare -> close dup,
                  source still alive -> close source
     dup_dir      opendir -> sys.dup(dir fd) -> readdirFd one batch on the dup
     tmp_parent / tmp_pick  PluginKit tmp discovery (listdir parent + stat)
     dup_write_read  tmp file: write via source, dup, write via dup, fstat
                  both, close dup/source, reopen+read back
     mkpath       _mkpath_np(<tmp>/nca/ncb/ncc, 0755) + stat64 modes/levels
     notify_*     register_check -> set_state(1) -> get_state -> set(0x1234)
                  -> get -> post(allowed AppleLanguagePreferencesChangedNotification)
     done         compact summary
   The return value is the full JSON summary; the last beacon 'result' carries
   it too (truncated to 1200 chars like readdir_probe).
*/
(function () {
  "use strict";
  var opts = {};
  try {
    if (typeof window !== "undefined" && window.__sfOpts) opts = window.__sfOpts;
  } catch (e) {}
  function post(tag, val) {
    var s;
    try { s = typeof val === "string" ? val : JSON.stringify(val); }
    catch (e) { s = String(val); }
    var u = "/beacon/" + encodeURIComponent("nc/sf_eval_" + tag) +
            "?v=" + encodeURIComponent(String(s).slice(0, 1200));
    try { if (navigator.sendBeacon && navigator.sendBeacon(u)) return; } catch (e) {}
    try { (new Image()).src = u; } catch (e) {}
  }
  if (typeof window === "undefined" || !window.__nc ||
      typeof window.__nc.sftestLive !== "function") {
    post("error", "window.__nc.sftestLive missing (nc-native.js not loaded?)");
    return { e: "nolive" };
  }
  var out = window.__nc.sftestLive(function (tag, val) { post(tag, val); }, opts);
  post("result", out);
  return out;
})();
