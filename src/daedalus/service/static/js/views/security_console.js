/**
 * Security & Sovereignty Console view (P2-REQ-02 / P2-REQ-03 / P2-REQ-04 / P2-REQ-05 / P2-REQ-06).
 * Safe DOM only (zero innerHTML / outerHTML / eval / CDN).
 * Exposes all 8 previously hidden backend endpoints plus batch approval & 3-state reconciliation UI.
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

export function createSecurityConsoleView({ rootEl, api, store, toast }) {
  if (!rootEl) return { refresh: async () => {} };

  const statusOut = el("pre", { className: "p2-status-output", text: "准备就绪" });
  const digestBox = el("div", { className: "p2-card-body" });
  const briefBox = el("div", { className: "p2-card-body" });
  const triggerRunsBox = el("div", { className: "p2-card-body" });
  const recallBox = el("div", { className: "p2-card-body" });
  const approvalsBox = el("div", { className: "p2-card-body" });
  const grantsBox = el("div", { className: "p2-card-body" });
  const redactionBox = el("div", { className: "p2-card-body" });
  const quietEnabledInput = el("input", { type: "checkbox" });
  const quietStartInput = el("input", { type: "text", className: "wings-input", value: "22:00", placeholder: "开始 HH:MM" });
  const quietEndInput = el("input", { type: "text", className: "wings-input", value: "08:00", placeholder: "结束 HH:MM" });
  const quietTzInput = el("input", { type: "text", className: "wings-input", value: "UTC", placeholder: "IANA 时区" });
  const selectedOutbox = new Map();

  const missionIdInput = el("input", {
    type: "text",
    className: "wings-input",
    placeholder: "任务 ID（默认当前任务）",
  });
  const deviceIdInput = el("input", {
    type: "text",
    className: "wings-input",
    placeholder: "伴侣设备 ID",
  });
  const recallInput = el("input", {
    type: "text",
    className: "wings-input",
    placeholder: "检索关键词...",
  });
  const ruleIdInput = el("input", {
    type: "text",
    className: "wings-input",
    placeholder: "规则 ID",
  });
  const rulePatInput = el("input", {
    type: "text",
    className: "wings-input",
    placeholder: "正则模式（禁止嵌套量词）",
  });

  const notify = (msg) => {
    statusOut.textContent = msg;
    if (toast && typeof toast.info === "function") toast.info(msg);
  };

  function resolveMissionId() {
    return (missionIdInput.value || "").trim() || (store && store.getState ? store.getState().activeMissionId || "" : "");
  }

  async function sha256Hex(text) {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }
    return "";
  }

  async function buildManifestDigest(items) {
    const sorted = [...items]
      .sort((a, b) => a.outbox_id.localeCompare(b.outbox_id))
      .map((it) => ({
        expected_args_digest: String(it.expected_args_digest),
        outbox_id: String(it.outbox_id),
      }));
    return sha256Hex(JSON.stringify(sorted));
  }

  async function runMissionLifecycle(action) {
    const mid = resolveMissionId();
    if (!mid) {
      notify("请先输入或选择任务 ID");
      return;
    }
    try {
      let res;
      if (action === "cancel") res = await api.cancelMission(mid);
      else if (action === "recover") res = await api.recoverMission(mid);
      else res = await api.resumeMission(mid);
      notify(`任务 ${action} 已执行：${JSON.stringify(res).slice(0, 180)}`);
    } catch (err) {
      notify(`操作失败：${err.message}`);
    }
  }

  async function runBatch(action) {
    const items = Array.from(selectedOutbox.entries()).map(([outbox_id, expected_args_digest]) => ({
      outbox_id,
      expected_args_digest,
    }));
    if (!items.length) {
      notify("请先勾选至少一条待审批动作");
      return;
    }
    try {
      const manifest_digest = await buildManifestDigest(items);
      const res =
        action === "approve"
          ? await api.batchApprove({ items, manifest_digest, approved_by: "operator", confirm_restored: false })
          : await api.batchReject({ items, manifest_digest, rejected_by: "operator", reason: "batch_operator_reject" });
      selectedOutbox.clear();
      notify(`批量${action === "approve" ? "签批" : "拒绝"}完成：${JSON.stringify(res).slice(0, 180)}`);
      await refreshApprovals();
    } catch (err) {
      notify(`批量操作已回滚：${err.message}`);
    }
  }

  async function runReconcile(outboxId, outcome) {
    try {
      const res = await api.reconcileOutbox(outboxId, {
        outcome,
        actor: "operator",
        note: `UI reconciled as ${outcome}`,
      });
      notify(`对账完成（${outcome}）：${JSON.stringify(res).slice(0, 160)}`);
      await refreshApprovals();
    } catch (err) {
      notify(`对账失败：${err.message}`);
    }
  }

  async function refreshApprovals() {
    approvalsBox.replaceChildren();
    try {
      const data = await api.request("/api/dots/approvals?limit=40");
      const items = (data && data.approvals) || [];
      if (!items.length) {
        approvalsBox.appendChild(el("p", { text: "当前无待审批或需对账动作。" }));
        return;
      }
      for (const item of items) {
        const oid = String(item.outbox_id || "");
        const digest = String(item.args_digest || "");
        const status = String(item.status || "");
        const row = el("div", { className: "p2-row" });
        if (status === "AWAITING_APPROVAL") {
          const cb = el("input", {
            type: "checkbox",
            onChange: (ev) => {
              if (ev.target.checked) selectedOutbox.set(oid, digest);
              else selectedOutbox.delete(oid);
            },
          });
          row.appendChild(cb);
        }
        row.appendChild(el("span", { text: `${item.tool_name || "tool"} · ${status} · ${oid.slice(0, 12)}` }));
        if (status === "FAILED" || status === "PENDING") {
          row.appendChild(
            el("button", { type: "button", className: "wings-btn ghost small", text: "标记已执行", onClick: () => runReconcile(oid, "EXECUTED") })
          );
          row.appendChild(
            el("button", { type: "button", className: "wings-btn ghost small", text: "标记失败", onClick: () => runReconcile(oid, "FAILED") })
          );
          row.appendChild(
            el("button", { type: "button", className: "wings-btn ghost small", text: "退回重审", onClick: () => runReconcile(oid, "REAPPROVE") })
          );
        }
        approvalsBox.appendChild(row);
      }
    } catch (err) {
      approvalsBox.appendChild(el("p", { text: `加载审批队列失败：${err.message}` }));
    }
  }

  async function refresh() {
    digestBox.replaceChildren();
    briefBox.replaceChildren();
    triggerRunsBox.replaceChildren();
    grantsBox.replaceChildren();
    redactionBox.replaceChildren();

    const tasks = [
      api.getDigest().then((d) => {
        digestBox.appendChild(el("pre", { text: JSON.stringify(d, null, 2).slice(0, 800) }));
      }).catch((e) => digestBox.appendChild(el("p", { text: `摘要加载失败：${e.message}` }))),
      api.getWorkBrief().then((b) => {
        briefBox.appendChild(el("pre", { text: JSON.stringify(b, null, 2).slice(0, 800) }));
      }).catch((e) => briefBox.appendChild(el("p", { text: `简报加载失败：${e.message}` }))),
      api.getTriggerRuns().then((r) => {
        const runs = (r && r.runs) || [];
        triggerRunsBox.appendChild(el("p", { text: `触发记录数：${runs.length}` }));
        for (const item of runs.slice(0, 8)) {
          triggerRunsBox.appendChild(el("div", { className: "p2-row", text: `${item.trigger_id || ""} · ${item.status || ""}` }));
        }
      }).catch((e) => triggerRunsBox.appendChild(el("p", { text: `触发台账失败：${e.message}` }))),
      api.listStandingGrants().then((g) => {
        const list = (g && g.grants) || [];
        if (!list.length) grantsBox.appendChild(el("p", { text: "暂无常驻信任授权（StandingGrant）。" }));
        for (const item of list) {
          grantsBox.appendChild(
            el("div", { className: "p2-row" }, [
              el("span", { text: `${item.tool_name} · ${item.status} (${item.used_count}/${item.max_uses})` }),
              item.status === "ACTIVE"
                ? el("button", {
                    type: "button",
                    className: "wings-btn ghost small",
                    text: "吊销",
                    onClick: async () => {
                      await api.revokeStandingGrant(item.grant_id, { actor: "operator", reason: "ui_revoked" });
                      await refresh();
                    },
                  })
                : null,
            ])
          );
        }
      }).catch((e) => grantsBox.appendChild(el("p", { text: `授权列表失败：${e.message}` }))),
      api.listRedactionRules().then((r) => {
        const rules = (r && r.rules) || [];
        redactionBox.appendChild(el("p", { text: `内置不可变规则 ${r.builtin_count || 0} 条 · 自定义规则 ${r.custom_count || 0} 条` }));
        for (const item of rules.filter((x) => !x.builtin)) {
          redactionBox.appendChild(
            el("div", { className: "p2-row" }, [
              el("span", { text: `${item.rule_id}: ${item.pattern}` }),
              el("button", {
                type: "button",
                className: "wings-btn ghost small",
                text: "删除",
                onClick: async () => {
                  await api.deleteRedactionRule(item.rule_id, item.profile_id || "default");
                  await refresh();
                },
              }),
            ])
          );
        }
      }).catch((e) => redactionBox.appendChild(el("p", { text: `脱敏规则失败：${e.message}` }))),
      api.getQuietHours().then((res) => {
        const qh = (res && res.quiet_hours) || {};
        quietEnabledInput.checked = Boolean(qh.enabled);
        quietStartInput.value = String(qh.start_hhmm || "22:00");
        quietEndInput.value = String(qh.end_hhmm || "08:00");
        quietTzInput.value = String(qh.timezone || "UTC");
      }).catch(() => {}),
      refreshApprovals(),
    ];
    await Promise.all(tasks);
  }

  const layout = el("div", { className: "p2-panel-grid" }, [
    el("header", { className: "p2-panel-head" }, [
      el("h2", { text: "安全与主权态势台" }),
      el("button", { type: "button", className: "wings-btn primary small", text: "刷新态势", onClick: () => refresh() }),
    ]),
    statusOut,
    el("section", { className: "p2-card" }, [
      el("h3", { text: "任务生命周期控制" }),
      el("div", { className: "p2-row" }, [
        missionIdInput,
        el("button", { type: "button", className: "wings-btn ghost small", text: "取消任务", onClick: () => runMissionLifecycle("cancel") }),
        el("button", { type: "button", className: "wings-btn ghost small", text: "中断恢复", onClick: () => runMissionLifecycle("recover") }),
        el("button", { type: "button", className: "wings-btn ghost small", text: "恢复运行", onClick: () => runMissionLifecycle("resume") }),
      ]),
    ]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "原子批量签批与死信三态对账" }),
      el("div", { className: "p2-row" }, [
        el("button", { type: "button", className: "wings-btn primary small", text: "批量签批所选", onClick: () => runBatch("approve") }),
        el("button", { type: "button", className: "wings-btn ghost small", text: "批量拒绝所选", onClick: () => runBatch("reject") }),
      ]),
      approvalsBox,
    ]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "伴侣设备令牌轮转 & 混合记忆召回诊断" }),
      el("div", { className: "p2-row" }, [
        deviceIdInput,
        el("button", {
          type: "button",
          className: "wings-btn ghost small",
          text: "轮转设备令牌",
          onClick: async () => {
            const did = (deviceIdInput.value || "").trim();
            if (!did) return notify("请输入设备 ID");
            try {
              const res = await api.rotateMobileDevice(did);
              notify(`令牌已轮转：${JSON.stringify(res).slice(0, 140)}`);
            } catch (e) {
              notify(`轮转失败：${e.message}`);
            }
          },
        }),
      ]),
      el("div", { className: "p2-row" }, [
        recallInput,
        el("button", {
          type: "button",
          className: "wings-btn ghost small",
          text: "记忆召回实测",
          onClick: async () => {
            const q = (recallInput.value || "").trim();
            recallBox.replaceChildren();
            try {
              const res = await api.recallMemories(q);
              recallBox.appendChild(el("pre", { text: JSON.stringify(res, null, 2).slice(0, 600) }));
            } catch (e) {
              recallBox.appendChild(el("p", { text: `召回失败：${e.message}` }));
            }
          },
        }),
      ]),
      recallBox,
    ]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "只增不减自定义脱敏规则" }),
      el("div", { className: "p2-row" }, [
        ruleIdInput,
        rulePatInput,
        el("button", {
          type: "button",
          className: "wings-btn ghost small",
          text: "新增规则",
          onClick: async () => {
            try {
              await api.createRedactionRule({
                rule_id: (ruleIdInput.value || "").trim(),
                pattern: rulePatInput.value || "",
                label: (ruleIdInput.value || "").trim(),
              });
              ruleIdInput.value = "";
              rulePatInput.value = "";
              notify("自定义脱敏规则已追加生效");
              await refresh();
            } catch (e) {
              notify(`规则被拒绝：${e.message}`);
            }
          },
        }),
      ]),
      redactionBox,
    ]),
    el("section", { className: "p2-card" }, [
      el("h3", { text: "静音时段（Quiet Hours）" }),
      el("div", { className: "p2-row" }, [
        el("label", {}, [quietEnabledInput, " 启用静音时段"]),
        quietStartInput,
        quietEndInput,
        quietTzInput,
        el("button", {
          type: "button",
          className: "wings-btn ghost small",
          text: "保存静音策略",
          onClick: async () => {
            try {
              await api.updateQuietHours({
                enabled: Boolean(quietEnabledInput.checked),
                start_hhmm: (quietStartInput.value || "22:00").trim(),
                end_hhmm: (quietEndInput.value || "08:00").trim(),
                timezone: (quietTzInput.value || "UTC").trim() || "UTC",
                allow_critical_override: true,
                profile_id: "default",
              });
              notify("静音时段策略已保存");
            } catch (e) {
              notify(`静音策略保存失败：${e.message}`);
            }
          },
        }),
      ]),
    ]),
    el("section", { className: "p2-card" }, [el("h3", { text: "常驻信任授权（StandingGrant）" }), grantsBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "触发器执行台账" }), triggerRunsBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "每日安全与费用摘要" }), digestBox]),
    el("section", { className: "p2-card" }, [el("h3", { text: "今日工作简报结构化视图" }), briefBox]),
  ]);

  rootEl.replaceChildren(layout);
  return { refresh };
}
