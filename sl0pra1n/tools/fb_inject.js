/* Mobile-scaled file-browser injector for a held page without a viewport meta.
 *
 * The host page (the chain page held on Air) has no <meta name="viewport">, so
 * its layout viewport is ~980 CSS px wide and the file browser would render its
 * desktop layout, shrunk to fit the phone. Instead we mount the iframe at a
 * phone content width (390 CSS px) and scale it up to fill the layout viewport:
 * the iframe's own media queries fire at phone width while the transformed
 * iframe still covers the whole screen. The host page layout is never touched
 * (no viewport meta is added, nothing outside the iframe changes).
 *
 * Run on the page via WebInspector eval (see RESEARCH.md §3.4.5):
 *   eval(atob("<base64 of this file>"))
 */
(function () {
  try {
    var CONTENT_W = window.__fbContentW || 390;      // phone content width, CSS px
    var LW = window.innerWidth || CONTENT_W;         // host layout viewport (980)
    var LH = window.innerHeight || 0;
    var scale = LW / CONTENT_W;
    var contentH = Math.round((LH / scale) * 100) / 100;
    var LIVE_TMP = "/private/var/mobile/Containers/Data/PluginKitPlugin/F59AB143-D37E-4AF6-BEB2-224BEB131109/tmp";

    if (window.__fbFrame) {
      try { window.__fbFrame.remove(); } catch (e) {}
      window.__fbFrame = null;
    }

    var f = document.createElement("iframe");
    f.id = "nc8x-fb";
    f.title = "Files - mobile file browser";
    f.style.cssText =
      "position:fixed;left:0;top:0;margin:0;border:0;z-index:2147483647;background:#111113;" +
      "width:" + CONTENT_W + "px;height:" + contentH + "px;" +
      "transform-origin:0 0;transform:scale(" + scale + ");";

    /* Re-fit if the host viewport changes (rotation / visual viewport). */
    window.addEventListener("resize", function () {
      var lw = window.innerWidth || CONTENT_W;
      var lh = window.innerHeight || 0;
      var s = lw / CONTENT_W;
      f.style.width = CONTENT_W + "px";
      f.style.height = Math.round((lh / s) * 100) / 100 + "px";
      f.style.transform = "scale(" + s + ")";
    });

    fetch("/tools/filebrowser.html?v=" + Date.now(), { cache: "no-store" })
      .then(function (r) { return r.text(); })
      .then(function (t) {
        var boot = "<script>try{" +
          "window.sys=parent.window.sys||window.sys;" +
          "window.NCSYS=parent.NCSYS||window.NCSYS;" +
          "window.w18info=parent.w18info||window.w18info;" +
          "window.__ncTmpRoot=parent.__ncTmpRoot||\"" + LIVE_TMP + "\";" +
          "if(parent.__ncDefaultPath)window.__ncDefaultPath=parent.__ncDefaultPath;" +
          "if(parent.__fbDefaultPath)window.__fbDefaultPath=parent.__fbDefaultPath;" +
          "}catch(e){}</" + "script>";
        f.srcdoc = t.replace("<head>", "<head>" + boot);
        document.body.appendChild(f);
        window.__fbFrame = f;
        window.__fbScale = { contentW: CONTENT_W, contentH: contentH, scale: scale };
      })
      .catch(function (e) { window.__fbErr = String(e); });
    return "mounting w=" + CONTENT_W + " h=" + contentH + " scale=" + scale.toFixed(4);
  } catch (e) {
    return "ERR " + String(e);
  }
})()
