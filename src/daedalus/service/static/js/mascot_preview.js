/**
 * Externalized script for the loopback-only 3D mascot preview gallery.
 */
(function () {
  "use strict";

  var LINES = [
    { text: "周报数据还没理？把碎片笔记交给我，两分钟出表！", cta: "写一份本周周报 →" },
    { text: "刚开完会脑壳嗡嗡的？贴一段流水账我帮你抓重点。", cta: "提炼会议纪要 →" },
    { text: "今天事情有点杂？戳我帮你按轻重缓急排个先后顺序～", cta: "梳理今日待办 →" },
    { text: "要查竞品或专题资料？我顺便帮你把对比维度搭好。", cta: "整理调研综述 →" },
    { text: "嘿！昨天 Git 和本机任务我都记着呢，要不要瞅一眼成果？", cta: "打开昨日复盘 →" },
    { text: "别硬扛啦，有什么想交代的直接在底部打字跟搭子说就好", cta: "立即开始对话 →" },
  ];

  function initMascotPreview() {
    var lastIdx = { A: -1, B: -1, C: -1, D: -1 };
    document.querySelectorAll(".mc-stage").forEach(function (stage) {
      var key = stage.dataset.card;
      var sprite = stage.querySelector(".mc-sprite");
      var bubble = stage.querySelector(".mc-bubble");
      if (!sprite || !bubble) return;
      stage.addEventListener("click", function () {
        sprite.classList.remove("is-poked");
        void sprite.offsetWidth;
        sprite.classList.add("is-poked");
        setTimeout(function () {
          sprite.classList.remove("is-poked");
        }, 760);
        var idx = Math.floor(Math.random() * LINES.length);
        if (idx === lastIdx[key]) idx = (idx + 1) % LINES.length;
        lastIdx[key] = idx;
        var item = LINES[idx];
        bubble.style.animation = "none";
        void bubble.offsetHeight;
        bubble.style.animation = "";
        var textEl = bubble.querySelector(".mc-bubble-text");
        var ctaEl = bubble.querySelector(".mc-bubble-cta");
        if (textEl) textEl.textContent = item.text;
        if (ctaEl) ctaEl.textContent = item.cta;
      });
    });

    var themeBtn = document.getElementById("gal-theme-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var isDark = document.body.dataset.theme === "dark";
        document.body.dataset.theme = isDark ? "light" : "dark";
        themeBtn.textContent = isDark ? "切换深色" : "切换浅色";
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMascotPreview);
  } else {
    initMascotPreview();
  }
})();
