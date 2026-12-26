/* Interactive demo overlay injector for a held chain page (same pattern as
 * tools/fb_inject.js). Fetches /tools/demo.html and mounts it in a same-origin
 * srcdoc iframe at phone width (390 CSS px) scaled to cover the host layout
 * viewport. No host DOM/navigation changes outside the overlay.
 *
 * Run via the eval channel on the held page:
 *   (0,eval)(atob("<base64 of this file>"))
 */
(function () {
  try {
    var CONTENT_W = window.__demoContentW || 390;
    var LW = window.innerWidth || CONTENT_W;
    var LH = window.innerHeight || 0;
    var scale = LW / CONTENT_W;
    var contentH = Math.round((LH / scale) * 100) / 100;

    function closeDemo() {
      var ov = document.getElementById("nc8x-demo-overlay");
      if (ov) ov.style.display = "none";
    }
    window.__ncCloseDemo = closeDemo;
    window.__ncOpenDemo = function () {
      var ov = document.getElementById("nc8x-demo-overlay");
      if (ov) { ov.style.display = "block"; refit(); }
    };

    if (window.__demoFrame) {
      window.__ncOpenDemo();
      return "reuse demo frame";
    }

    var ov = document.createElement("div");
    ov.id = "nc8x-demo-overlay";
    ov.style.cssText = "position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:2147483647;background:#0d1117;overflow:hidden;display:block;";
    var f = document.createElement("iframe");
    f.id = "nc8x-demo-frame";
    f.title = "Chain interactive demo";
    f.style.cssText = "position:absolute;left:0;top:0;margin:0;border:0;background:#0d1117;" +
      "width:" + CONTENT_W + "px;height:" + contentH + "px;" +
      "transform-origin:0 0;transform:scale(" + scale + ");";

    function refit() {
      var lw = window.innerWidth || CONTENT_W;
      var lh = window.innerHeight || 0;
      var s = lw / CONTENT_W;
      f.style.width = CONTENT_W + "px";
      f.style.height = Math.round((lh / s) * 100) / 100 + "px";
      f.style.transform = "scale(" + s + ")";
    }
    window.addEventListener("resize", refit);

    ov.appendChild(f);
    document.body.appendChild(ov);
    window.__demoFrame = f;
    window.__demoScale = { contentW: CONTENT_W, contentH: contentH, scale: scale };

    fetch("/tools/demo.html?v=" + Date.now(), { cache: "no-store" })
      .then(function (r) { return r.text(); })
      .then(function (t) {
        f.srcdoc = t;
        window.__demoReady = true;
        return "mounted demo w=" + CONTENT_W + " h=" + contentH + " scale=" + scale.toFixed(4);
      })
      .catch(function (e) { window.__demoErr = String(e); });
    return "mounting demo w=" + CONTENT_W + " h=" + contentH + " scale=" + scale.toFixed(4);
  } catch (e) {
    return "ERR " + String(e);
  }
})();
