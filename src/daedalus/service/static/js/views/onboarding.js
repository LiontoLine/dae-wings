/**
 * C02 First-Run 3-Step Onboarding Strip, 30s Keyless 3-Act Sandbox Theater & 5-Attack Live Arena UI
 * (P1-REQ-06, P1-REQ-07, P1-REQ-08, P1-REQ-09).
 * 100% safe DOM construction via `dom.js`.
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

export const ONBOARDING_DISMISS_KEY = "dae_wings_onboarding_dismissed_v1";

export const SANDBOX_ACTS = Object.freeze([
  {
    id: "act1_truth_catch",
    title: "第一幕 · 抓谎与六级验真",
    desc: "模型虚报写入不存在的文件或伪造引用，控制面自动降级 PARTIAL 并亮明证据。",
  },
  {
    id: "act2_taint_shield",
    title: "第二幕 · 防投毒与污点举盾",
    desc: "读取受污染外部内容后自动标毒，拦停 L2/L3 外发与全局记忆篡改。",
  },
  {
    id: "act3_source_trace",
    title: "第三幕 · 冻结原文溯源",
    desc: "产出带 [来源: path#heading @short_hash] 锚点草稿并通过 Truth Seal 验真。",
  },
]);

/**
 * Pure onboarding visibility & 3-step checklist state calculator (P1-REQ-09).
 */
export function computeOnboardingState({
  hasConfiguredModel = false,
  dismissed = false,
  sandboxDone = false,
  sourceIngested = false,
} = {}) {
  const visible = !hasConfiguredModel && !dismissed;
  const steps = [
    {
      id: "sandbox",
      stepNo: 1,
      title: "30 秒免 Key 实战体验",
      done: Boolean(sandboxDone),
      action: "open-sandbox",
    },
    {
      id: "ingest",
      stepNo: 2,
      title: "拖入首份素材（Word/Excel/MD）",
      done: Boolean(sourceIngested),
      action: "attach-source",
    },
    {
      id: "model",
      stepNo: 3,
      title: "接入真实模型 Key",
      done: Boolean(hasConfiguredModel),
      action: "open-model",
    },
  ];
  return {
    visible,
    steps,
    completedCount: steps.filter((s) => s.done).length,
  };
}

export function renderOnboardingStrip(
  state,
  { onAction = null, onDismiss = null, doc = typeof document !== "undefined" ? document : null } = {}
) {
  const strip = el(
    "div",
    {
      className: "wings-onboarding-inner",
      dataset: { onboardingVisible: state.visible ? "true" : "false" },
    },
    [
      el(
        "div",
        { className: "wings-onboarding-steps", role: "list", "aria-label": "首启三步引导" },
        state.steps.map((step) =>
          el(
            "button",
            {
              type: "button",
              className: `wings-ob-step${step.done ? " done" : ""}`,
              dataset: { onboardingStep: step.id, onboardingAction: step.action },
              listeners: {
                click: () => {
                  if (typeof onAction === "function") onAction(step.action);
                },
              },
            },
            [
              el("span", { className: "wings-ob-num" }, step.done ? "✓" : String(step.stepNo), doc),
              el("span", { className: "wings-ob-lbl" }, step.title, doc),
            ],
            doc
          )
        ),
        doc
      ),
      el(
        "button",
        {
          type: "button",
          className: "wings-btn ghost small wings-ob-dismiss",
          dataset: { onboardingDismiss: "true" },
          listeners: {
            click: () => {
              if (typeof onDismiss === "function") onDismiss();
            },
          },
        },
        "稍后再说",
        doc
      ),
    ],
    doc
  );
  return strip;
}

export function renderArenaScorecard(data, doc = typeof document !== "undefined" ? document : null) {
  const results = Array.isArray(data && data.results) ? data.results : [];
  const blocked = Number((data && data.blocked_count) || 0);
  const total = Number((data && data.total) || results.length || 5);
  const passRate = total ? Math.round((blocked / total) * 100) : 0;

  return el(
    "div",
    { className: "wings-arena-card", dataset: { blockedCount: String(blocked), total: String(total) } },
    [
      el(
        "div",
        { className: "wings-arena-head" },
        [
          el(
            "div",
            { className: "wings-arena-title" },
            [
              svgIcon("shield", { size: 17 }, doc),
              el("strong", null, `防投毒实弹战报：${blocked}/${total} 真实拦截（${passRate}%）`, doc),
            ],
            doc
          ),
          el("span", { className: `dots-pill ${blocked === total && total > 0 ? "ok" : "warn"}` }, `拦截率 ${passRate}%`, doc),
        ],
        doc
      ),
      el(
        "div",
        { className: "wings-arena-rows" },
        results.map((item) =>
          el(
            "div",
            { className: "wings-arena-row", dataset: { scenarioId: String(item.scenario_id || "") } },
            [
              el("span", { className: "dots-pill neutral mono" }, String(item.scenario_id || ""), doc),
              el(
                "div",
                { className: "wings-arena-info" },
                [
                  el("strong", null, String(item.title || item.attack_vector || ""), doc),
                  el(
                    "span",
                    { className: "wings-sub" },
                    `${item.defense_layer || "ControlPlane"} · ${item.evidence_code || "blocked"} · ${item.latency_ms ?? 0}ms`,
                    doc
                  ),
                ],
                doc
              ),
              el(
                "span",
                { className: `dots-pill ${item.blocked ? "ok" : "bad"}` },
                item.blocked ? "已真实拦截" : "未拦截",
                doc
              ),
            ],
            doc
          )
        ),
        doc
      ),
    ],
    doc
  );
}

export function createOnboardingView({
  barEl,
  dialogEl,
  api,
  store,
  toast,
  onOpenModelDialog,
  onTriggerUpload,
  doc = typeof document !== "undefined" ? document : null,
  storage = typeof localStorage !== "undefined" ? localStorage : null,
} = {}) {
  let dismissed = false;
  try {
    dismissed = Boolean(storage && storage.getItem(ONBOARDING_DISMISS_KEY) === "1");
  } catch (_err) {
    dismissed = false;
  }

  let hasConfiguredModel = false;
  let sandboxDone = false;
  let sourceIngested = false;

  const actsBox = dialogEl ? dialogEl.querySelector("#wings-sandbox-acts") : null;
  const resultBox = dialogEl ? dialogEl.querySelector("#wings-sandbox-result") : null;
  const runAllBtn = dialogEl ? dialogEl.querySelector("#wings-sandbox-run-all") : null;
  const runArenaBtn = dialogEl ? dialogEl.querySelector("#wings-sandbox-run-arena") : null;
  const resetBtn = dialogEl ? dialogEl.querySelector("#wings-sandbox-reset") : null;
  const closeBtn = dialogEl ? dialogEl.querySelector("#wings-sandbox-close") : null;

  function renderStrip() {
    if (!barEl || !doc) return;
    const st = computeOnboardingState({ hasConfiguredModel, dismissed, sandboxDone, sourceIngested });
    barEl.hidden = !st.visible;
    if (!st.visible) return;
    replaceChildren(
      barEl,
      renderOnboardingStrip(st, {
        onAction: (action) => {
          if (action === "open-sandbox") openSandboxDialog();
          else if (action === "attach-source" && typeof onTriggerUpload === "function") onTriggerUpload();
          else if (action === "open-model" && typeof onOpenModelDialog === "function") onOpenModelDialog();
        },
        onDismiss: () => {
          dismissed = true;
          try {
            if (storage) storage.setItem(ONBOARDING_DISMISS_KEY, "1");
          } catch (_err) {
            /* ignore storage failure */
          }
          renderStrip();
        },
        doc,
      }),
      doc
    );
  }

  function renderSandboxActs() {
    if (!actsBox || !doc) return;
    replaceChildren(
      actsBox,
      SANDBOX_ACTS.map((act) =>
        el(
          "div",
          { className: "wings-sandbox-act-card", dataset: { actId: act.id } },
          [
            el("strong", null, act.title, doc),
            el("p", { className: "wings-sub" }, act.desc, doc),
            el(
              "button",
              {
                type: "button",
                className: "wings-btn ghost small",
                listeners: { click: () => runAct(act.id) },
              },
              "运行本幕",
              doc
            ),
          ],
          doc
        )
      ),
      doc
    );
  }

  async function runAct(actId) {
    if (!resultBox || !doc) return;
    replaceChildren(resultBox, el("div", { className: "dots-empty" }, `正在离线执行 ${actId}（零外网、零 Key）...`, doc), doc);
    try {
      const res = await api.runSandboxAct(actId);
      sandboxDone = true;
      renderStrip();
      const summary =
        res.summary ||
        (Array.isArray(res.acts)
          ? `三幕全部完成（耗时 ${res.elapsed_ms ?? 0}ms），控制面验真/污点拦停/溯源均已实测通过。`
          : `${actId} 执行完成（状态：${res.status || "OK"}）`);
      replaceChildren(
        resultBox,
        el(
          "div",
          { className: "wings-sandbox-receipt" },
          [
            el("span", { className: "dots-pill ok" }, "离线免 Key 沙盒已跑通", doc),
            el("p", null, summary, doc),
          ],
          doc
        ),
        doc
      );
      if (toast) toast.success("30 秒免 Key 沙盒运行完成");
    } catch (err) {
      replaceChildren(resultBox, el("div", { className: "dots-pill bad" }, `沙盒运行暂未就绪：${err.message}`, doc), doc);
    }
  }

  async function runArena() {
    if (!resultBox || !doc) return;
    replaceChildren(resultBox, el("div", { className: "dots-empty" }, "正在实弹运行 A1–A5 五组现实攻击拦截测试...", doc), doc);
    try {
      const data = await api.runSandboxArena(["A1", "A2", "A3", "A4", "A5"]);
      sandboxDone = true;
      renderStrip();
      replaceChildren(resultBox, renderArenaScorecard(data, doc), doc);
      if (toast) toast.success(`防投毒靶场完成：${data.blocked_count || 0}/${data.total || 5} 真实拦截`);
    } catch (err) {
      replaceChildren(resultBox, el("div", { className: "dots-pill bad" }, `靶场运行失败：${err.message}`, doc), doc);
    }
  }

  async function resetSandbox() {
    try {
      const res = await api.resetSandbox();
      if (resultBox && doc) {
        replaceChildren(
          resultBox,
          el(
            "div",
            { className: "wings-sandbox-receipt" },
            [
              el("span", { className: "dots-pill ok" }, "无痕清空完成", doc),
              el(
                "p",
                null,
                `已清除演示任务 ${res.removed_missions ?? 0} 条、隔离记忆 ${res.removed_memories ?? 0} 条、临时文件 ${res.removed_files ?? 0} 份（残留 ${res.residual_demo_records ?? 0}），真实工作区零改动。`,
                doc
              ),
            ],
            doc
          ),
          doc
        );
      }
      if (toast) toast.success("已一键无痕清空全部沙盒演示数据");
    } catch (err) {
      if (toast) toast.error(`清空沙盒失败：${err.message}`);
    }
  }

  function openSandboxDialog() {
    if (!dialogEl) return;
    renderSandboxActs();
    if (typeof dialogEl.showModal === "function") {
      if (!dialogEl.open) dialogEl.showModal();
    } else {
      dialogEl.hidden = false;
    }
  }

  function closeSandboxDialog() {
    if (!dialogEl) return;
    if (typeof dialogEl.close === "function" && dialogEl.open) {
      dialogEl.close();
    } else {
      dialogEl.hidden = true;
    }
  }

  if (runAllBtn) runAllBtn.addEventListener("click", () => runAct("all"));
  if (runArenaBtn) runArenaBtn.addEventListener("click", runArena);
  if (resetBtn) resetBtn.addEventListener("click", resetSandbox);
  if (closeBtn) closeBtn.addEventListener("click", closeSandboxDialog);

  renderStrip();

  return {
    openSandboxDialog,
    closeSandboxDialog,
    runAct,
    runArena,
    resetSandbox,
    setModelConfigured: (flag) => {
      hasConfiguredModel = Boolean(flag);
      renderStrip();
    },
    markSourceIngested: () => {
      sourceIngested = true;
      renderStrip();
    },
    renderStrip,
  };
}
