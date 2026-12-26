/**
 * Recipe & Automation Studio view (P2-REQ-13 / P2-REQ-10).
 * Pure HTML/SVG pipeline visualization, zero CDN, zero innerHTML.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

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

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function buildPipelineSvg(steps) {
  const count = Math.max(1, steps.length);
  const width = Math.max(480, count * 170 + 40);
  const svg = svgEl("svg", { width, height: 96, viewBox: `0 0 ${width} 96`, class: "p2-pipeline-svg" });
  steps.forEach((step, idx) => {
    const x = 20 + idx * 170;
    const rect = svgEl("rect", { x, y: 20, width: 140, height: 52, rx: 10, fill: "#1e293b", stroke: "#4c66ff" });
    const txt = svgEl("text", { x: x + 70, y: 50, fill: "#f8fafc", "font-size": 12, "text-anchor": "middle" });
    txt.textContent = String(step.title || `步骤 ${idx + 1}`).slice(0, 12);
    svg.appendChild(rect);
    svg.appendChild(txt);
    if (idx < count - 1) {
      svg.appendChild(svgEl("line", { x1: x + 140, y1: 46, x2: x + 170, y2: 46, stroke: "#64748b", "stroke-width": 2 }));
    }
  });
  return svg;
}

export function createRecipeStudioView({ rootEl, api, toast }) {
  if (!rootEl) return { refresh: async () => {} };

  const statusOut = el("pre", { className: "p2-status-output", text: "准备就绪" });
  const recipeListBox = el("div", { className: "p2-card-body" });
  const pipelineBox = el("div", { className: "p2-card-body" });
  const baselineBox = el("div", { className: "p2-card-body" });
  const triggersBox = el("div", { className: "p2-card-body" });
  const channelLogsBox = el("div", { className: "p2-card-body" });
  const traceMidInput = el("input", { type: "text", className: "wings-input", placeholder: "源任务 ID（轨迹炼金）" });
  const capsuleArea = el("textarea", { className: "wings-input", rows: 5, placeholder: "粘贴零密钥胶囊 JSON 以导入..." });

  const notify = (msg) => {
    statusOut.textContent = msg;
    if (toast && typeof toast.info === "function") toast.info(msg);
  };

  async function inspectRecipe(recipe) {
    pipelineBox.replaceChildren(buildPipelineSvg(recipe.steps || []));
    baselineBox.replaceChildren();
    try {
      const base = await api.getRecipeBaseline(recipe.recipe_id);
      baselineBox.appendChild(el("pre", { text: JSON.stringify(base, null, 2).slice(0, 600) }));
    } catch (e) {
      baselineBox.appendChild(el("p", { text: `基线查询失败：${e.message}` }));
    }
  }

  async function refresh() {
    recipeListBox.replaceChildren();
    triggersBox.replaceChildren();
    channelLogsBox.replaceChildren();

    await Promise.all([
      api.listRecipes().then((res) => {
        const list = (res && res.recipes) || [];
        if (list.length) inspectRecipe(list[0]);
        for (const rcp of list) {
          recipeListBox.appendChild(
            el("div", { className: "p2-row" }, [
              el("span", { text: `${rcp.name} (${rcp.recipe_id})` }),
              el("button", { type: "button", className: "wings-btn ghost small", text: "管线/基线", onClick: () => inspectRecipe(rcp) }),
              el("button", {
                type: "button",
                className: "wings-btn ghost small",
                text: "导出胶囊",
                onClick: async () => {
                  try {
                    const cap = await api.exportRecipeCapsule(rcp.recipe_id);
                    capsuleArea.value = JSON.stringify(cap.capsule || cap, null, 2);
                    notify(`已导出零密钥胶囊：${rcp.recipe_id}`);
                  } catch (e) {
                    notify(`导出被拒绝：${e.message}`);
                  }
                },
              }),
            ])
          );
        }
      }).catch((e) => recipeListBox.appendChild(el("p", { text: `配方加载失败：${e.message}` }))),
      api.getTriggerRuns().then((res) => {
        const runs = (res && res.runs) || [];
        triggersBox.appendChild(el("p", { text: `共 ${runs.length} 条触发核验记录` }));
        for (const item of runs.slice(0, 10)) {
          triggersBox.appendChild(el("div", { className: "p2-row", text: `${item.trigger_id || ""} · ${item.status || ""}` }));
        }
      }).catch((e) => triggersBox.appendChild(el("p", { text: `触发台账失败：${e.message}` }))),
      api.getChannelLogs().then((res) => {
        const logs = (res && res.logs) || [];
        channelLogsBox.appendChild(el("p", { text: `共 ${logs.length} 条脱敏渠道日志` }));
        for (const item of logs.slice(0, 10)) {
          channelLogsBox.appendChild(el("div", { className: "p2-row", text: `${item.channel} · ${item.direction} · ${item.status}` }));
        }
      }).catch((e) => channelLogsBox.appendChild(el("p", { text: `渠道日志失败：${e.message}` }))),
    ]);
  }

  const layout = el("div", { className: "p2-panel-grid" }, [
    el("header", { className: "p2-panel-head" }, [
      el("h2", { text: "配方与自动化工作室" }),
      el("button", { type: "button", className: "wings-btn primary small", text: "刷新工作室", onClick: () => refresh() }),
    ]),
    statusOut,
    el("section", { className: "p2-card" }, [el("h3", { text: "SVG 步骤管线图" }), pipelineBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "跨期核验基线（recipe:last_verified）" }), baselineBox]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "轨迹炼金（从任务事件提取草案）" }),
      el("div", { className: "p2-row" }, [
        traceMidInput,
        el("button", {
          type: "button",
          className: "wings-btn ghost small",
          text: "生成草案配方",
          onClick: async () => {
            const mid = (traceMidInput.value || "").trim();
            if (!mid) return notify("请输入任务 ID");
            try {
              const res = await api.createRecipeFromTrace({ mission_id: mid });
              notify(`炼金完成（tainted_source=${Boolean(res.tainted_source)}）`);
              capsuleArea.value = JSON.stringify(res, null, 2);
            } catch (e) {
              notify(`炼金失败：${e.message}`);
            }
          },
        }),
      ]),
    ]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "零密钥胶囊导入/导出" }),
      capsuleArea,
      el("button", {
        type: "button",
        className: "wings-btn ghost small",
        text: "导入胶囊",
        onClick: async () => {
          try {
            const parsed = JSON.parse(capsuleArea.value || "{}");
            const res = await api.importRecipeCapsule({ capsule: parsed });
            notify(`胶囊已安全导入（未定时激活）：${res.recipe.recipe_id}`);
            await refresh();
          } catch (e) {
            notify(`胶囊导入被拒绝：${e.message}`);
          }
        },
      }),
    ]),
    el("section", { className: "p2-card" }, [el("h3", { text: "配方目录" }), recipeListBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "触发器执行与核验台账" }), triggersBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "Webhook / 渠道脱敏调试卡" }), channelLogsBox]),
  ]);

  rootEl.replaceChildren(layout);
  return { refresh };
}
