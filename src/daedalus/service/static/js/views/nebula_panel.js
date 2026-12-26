/**
 * Memory Nebula 2.0 in-document panel (P2-REQ-12).
 * Invariants:
 * - Zero idle requestAnimationFrame (strictly on-demand rendering).
 * - Switches seamlessly within the same document without closing SSE.
 * - Provides BOTH 2K sanitized PNG and SVG card exports.
 * - Safe DOM only (zero innerHTML / CDN).
 */

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "className") node.className = String(v);
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, String(v));
  }
  for (const ch of children) {
    if (typeof ch === "string") node.appendChild(document.createTextNode(ch));
    else if (ch) node.appendChild(ch);
  }
  return node;
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function createNebulaPanelView({ rootEl, api, toast }) {
  if (!rootEl) return { refresh: async () => {} };

  const statusOut = el("pre", { className: "p2-status-output", text: "准备就绪（零空闲 rAF）" });
  const dossiersBox = el("div", { className: "p2-card-body" });
  const conflictsBox = el("div", { className: "p2-card-body" });
  const timelineBox = el("div", { className: "p2-card-body" });
  const previewCanvas = el("canvas", { width: 2048, height: 1152, className: "p2-card-canvas" });
  let latestCardData = null;

  const notify = (msg) => {
    statusOut.textContent = msg;
    if (toast && typeof toast.info === "function") toast.info(msg);
  };

  function drawCardOnDemand(cardData) {
    const ctx = previewCanvas.getContext ? previewCanvas.getContext("2d") : null;
    if (!ctx || !cardData) return;
    const w = Math.max(2048, Number(cardData.width || 2048));
    const h = Math.max(1024, Number(cardData.height || 1152));
    previewCanvas.width = w;
    previewCanvas.height = h;
    ctx.fillStyle = "#0b1020";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#f8fafc";
    ctx.font = "bold 48px sans-serif";
    ctx.fillText(String(cardData.title || "Dae-Wings Memory Nebula"), 80, 96);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "24px sans-serif";
    const stats = cardData.stats || {};
    ctx.fillText(`Sanitized · ${stats.dossier_count || 0} dossiers · zero tainted`, 80, 142);
    for (const node of cardData.nodes || []) {
      ctx.beginPath();
      ctx.arc(Number(node.x || 200), Number(node.y || 300), Number(node.r || 32), 0, Math.PI * 2);
      ctx.fillStyle = node.band === "hot" ? "rgba(249,115,22,0.75)" : node.band === "cold" ? "rgba(56,189,248,0.75)" : "rgba(168,85,247,0.75)";
      ctx.fill();
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "20px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(String(node.topic_key || ""), Number(node.x || 200), Number(node.y || 300) + Number(node.r || 32) + 26);
    }
    ctx.textAlign = "left";
  }

  async function ensureCardData() {
    if (latestCardData) return latestCardData;
    latestCardData = await api.getNebulaCardData(2048, 1152);
    drawCardOnDemand(latestCardData);
    return latestCardData;
  }

  async function exportPng() {
    try {
      const data = await ensureCardData();
      drawCardOnDemand(data);
      if (typeof previewCanvas.toBlob === "function") {
        previewCanvas.toBlob((blob) => {
          if (blob) triggerDownload(blob, "dae-wings-nebula-2k.png");
        }, "image/png");
      }
      notify(`已生成 2K 脱敏 PNG 名片（${data.width}x${data.height}）`);
    } catch (e) {
      notify(`PNG 导出失败：${e.message}`);
    }
  }

  async function exportSvg() {
    try {
      const data = await ensureCardData();
      const svgText = String(data.svg || "");
      const blob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
      triggerDownload(blob, "dae-wings-nebula-2k.svg");
      notify(`已生成 2K 脱敏 SVG 名片（${data.width}x${data.height}）`);
    } catch (e) {
      notify(`SVG 导出失败：${e.message}`);
    }
  }

  async function refresh() {
    dossiersBox.replaceChildren();
    conflictsBox.replaceChildren();
    timelineBox.replaceChildren();
    latestCardData = null;

    await Promise.all([
      api.getNebulaDossiers().then((res) => {
        const list = (res && res.dossiers) || [];
        if (!list.length) dossiersBox.appendChild(el("p", { text: "暂无活体主题档案。" }));
        for (const d of list.slice(0, 20)) {
          dossiersBox.appendChild(
            el("div", {
              className: "p2-row",
              text: `[${d.band}] ${d.topic_key} · 历史版本 ${d.history_count}`,
            })
          );
        }
      }).catch((e) => dossiersBox.appendChild(el("p", { text: `档案加载失败：${e.message}` }))),
      api.getNebulaConflicts().then((res) => {
        const list = (res && res.conflicts) || [];
        if (!list.length) conflictsBox.appendChild(el("p", { text: "当前无未解决决策冲突。" }));
        for (const c of list) {
          conflictsBox.appendChild(el("div", { className: "p2-row", text: `⚠️ ${c.topic_key}（冲突项 ${c.count}）` }));
        }
      }).catch((e) => conflictsBox.appendChild(el("p", { text: `冲突检测失败：${e.message}` }))),
      api.getNebulaTimeline(30).then((res) => {
        const snaps = (res && res.snapshots) || [];
        timelineBox.appendChild(el("p", { text: `只读 30 天快照点：${snaps.length}（read_only=${Boolean(res.read_only)}）` }));
      }).catch((e) => timelineBox.appendChild(el("p", { text: `时光机加载失败：${e.message}` }))),
      ensureCardData().catch(() => {}),
    ]);
  }

  const layout = el("div", { className: "p2-panel-grid" }, [
    el("header", { className: "p2-panel-head" }, [
      el("h2", { text: "记忆星云 2.0（同源无缝切换 · 零空闲 rAF）" }),
      el("div", { className: "p2-row" }, [
        el("button", { type: "button", className: "wings-btn ghost small", text: "刷新星云", onClick: () => refresh() }),
        el("button", { type: "button", className: "wings-btn primary small", text: "导出 2K PNG 名片", onClick: () => exportPng() }),
        el("button", { type: "button", className: "wings-btn ghost small", text: "导出 2K SVG 名片", onClick: () => exportSvg() }),
      ]),
    ]),
    statusOut,
    el("section", { className: "p2-card" }, [el("h3", { text: "2K 脱敏名片预览（2048×1152）" }), previewCanvas]),
    el("section", { className: "p2-card" }, [el("h3", { text: "活体主题档案" }), dossiersBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "决策冲突预警账本" }), conflictsBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "30 天只读时光机" }), timelineBox]),
  ]);

  rootEl.replaceChildren(layout);
  return { refresh };
}
