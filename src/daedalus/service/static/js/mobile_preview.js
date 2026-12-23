/**
 * Externalized script for the loopback-only multi-screen Android preview studio.
 */
(function () {
  "use strict";

  function initMobilePreview() {
    var deviceEl = document.getElementById("mp-device");
    var wrapEl = document.getElementById("mp-wrap");
    var stageEl = document.getElementById("mp-stage");
    var frameEl = document.getElementById("mp-frame");
    var statusEl = document.getElementById("mp-statusbar");
    var navbarEl = document.getElementById("mp-navbar");
    var widthInput = document.getElementById("mp-width");
    var heightInput = document.getElementById("mp-height");
    var imeEl = document.getElementById("mp-ime");
    var imeBtn = document.getElementById("mp-keyboard");
    var fitBtn = document.getElementById("mp-fit");
    var sheetEl = document.getElementById("mp-native-sheet");
    var toastEl = document.getElementById("mp-toast");
    if (!deviceEl || !wrapEl || !stageEl || !frameEl) return;

    var autoFit = true;

    function showToast(msg) {
      if (!toastEl) return;
      toastEl.textContent = String(msg || "");
      toastEl.classList.add("show");
      setTimeout(function () {
        toastEl.classList.remove("show");
      }, 2600);
    }

    function updateScale(outerW, outerH) {
      if (!autoFit) {
        wrapEl.style.transform = "scale(1)";
        return;
      }
      var availW = stageEl.clientWidth - 24;
      var availH = stageEl.clientHeight - 24;
      var ow = outerW || parseFloat(deviceEl.style.width) || 414;
      var oh = outerH || parseFloat(deviceEl.style.height) || 920;
      var scale = Math.min(1, availW / ow, availH / oh);
      wrapEl.style.transform = "scale(" + scale.toFixed(4) + ")";
    }

    function applySize(w, h) {
      var cw = Math.max(280, Math.min(1600, Number(w) || 390));
      var ch = Math.max(480, Math.min(1400, Number(h) || 844));
      if (widthInput) widthInput.value = String(cw);
      if (heightInput) heightInput.value = String(ch);
      var outerW = cw + 24;
      var outerH = ch + 76;
      deviceEl.style.width = outerW + "px";
      deviceEl.style.height = outerH + "px";
      updateScale(outerW, outerH);
    }

    var presetsEl = document.getElementById("mp-presets");
    if (presetsEl) {
      presetsEl.addEventListener("click", function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest("[data-w]") : null;
        if (!btn) return;
        document.querySelectorAll("#mp-presets .mp-btn").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
        applySize(btn.dataset.w, btn.dataset.h);
      });
    }

    if (widthInput) {
      widthInput.addEventListener("change", function () {
        applySize(widthInput.value, heightInput ? heightInput.value : 844);
      });
    }
    if (heightInput) {
      heightInput.addEventListener("change", function () {
        applySize(widthInput ? widthInput.value : 390, heightInput.value);
      });
    }

    var rotateBtn = document.getElementById("mp-rotate");
    if (rotateBtn) {
      rotateBtn.addEventListener("click", function () {
        applySize(heightInput ? heightInput.value : 844, widthInput ? widthInput.value : 390);
      });
    }

    if (imeBtn && imeEl) {
      imeBtn.addEventListener("click", function () {
        var next = !imeEl.classList.contains("open");
        imeEl.classList.toggle("open", next);
        imeBtn.classList.toggle("active", next);
      });
    }

    var imeCloseBtn = document.getElementById("mp-ime-close");
    if (imeCloseBtn && imeEl && imeBtn) {
      imeCloseBtn.addEventListener("click", function () {
        imeEl.classList.remove("open");
        imeBtn.classList.remove("active");
      });
    }

    if (fitBtn) {
      fitBtn.addEventListener("click", function () {
        autoFit = !autoFit;
        fitBtn.classList.toggle("active", autoFit);
        updateScale();
      });
    }

    var reloadBtn = document.getElementById("mp-reload");
    if (reloadBtn) {
      reloadBtn.addEventListener("click", function () {
        frameEl.src = "/wings?android_preview=1&t=" + Date.now();
        showToast("已重新加载最新前端文件");
      });
    }

    function simShare() {
      fetch("/api/dots/mobile/share", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "手机端调试分享条目",
          text: "来自本地安卓调试台的快速分享测试，验证收件箱与成果雷达联动。",
          source_app: "微信（调试模拟）",
          auto_chat: false,
        }),
      })
        .then(function (r) {
          return r.json();
        })
        .then(function () {
          showToast("已模拟分享入库，可在收件箱或泡泡查看");
        })
        .catch(function () {
          showToast("模拟分享失败");
        });
    }

    function simNotif() {
      fetch("/api/dots/mobile/notifications", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app_package: "com.tencent.mm",
          app_label: "微信",
          title: "团队群：请确认今晚版本发布节点",
          body: "待办确认：测试通过即可发布 v0.8.x。",
        }),
      })
        .then(function (r) {
          return r.json();
        })
        .then(function () {
          showToast("已模拟捕捉白名单通知至动态雷达");
        })
        .catch(function () {
          showToast("模拟通知失败");
        });
    }

    var simShareBtn = document.getElementById("mp-sim-share");
    if (simShareBtn) simShareBtn.addEventListener("click", simShare);
    var simNotifBtn = document.getElementById("mp-sim-notif");
    if (simNotifBtn) simNotifBtn.addEventListener("click", simNotif);

    var sheetShareBtn = document.getElementById("mp-sheet-share");
    if (sheetShareBtn && sheetEl) {
      sheetShareBtn.addEventListener("click", function () {
        sheetEl.classList.remove("open");
        simShare();
      });
    }
    var sheetNotifBtn = document.getElementById("mp-sheet-notif");
    if (sheetNotifBtn && sheetEl) {
      sheetNotifBtn.addEventListener("click", function () {
        sheetEl.classList.remove("open");
        simNotif();
      });
    }
    var sheetCloseBtn = document.getElementById("mp-sheet-close");
    if (sheetCloseBtn && sheetEl) {
      sheetCloseBtn.addEventListener("click", function () {
        sheetEl.classList.remove("open");
      });
    }

    window.addEventListener("message", function (ev) {
      if (ev.origin !== window.location.origin || !ev.data) return;
      if (ev.data.type === "daewings_preview_theme") {
        var isDark = ev.data.theme === "dark";
        if (statusEl) statusEl.classList.toggle("dark", isDark);
        if (navbarEl) navbarEl.classList.toggle("dark", isDark);
      } else if (ev.data.type === "daewings_preview_open_settings" && sheetEl) {
        sheetEl.classList.add("open");
      }
    });

    window.addEventListener("resize", function () {
      updateScale();
    });

    applySize(390, 844);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMobilePreview);
  } else {
    initMobilePreview();
  }
})();
