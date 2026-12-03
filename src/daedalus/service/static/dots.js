/* Dots Personal Agent / Harness workbench client.
 * Zero external dependencies; pure renderers exported for Node live-check verification.
 */
(function (root) {
  "use strict";

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function statusTone(status) {
    var s = String(status || "").toUpperCase();
    if (s === "COMPLETED") return "ok";
    if (s === "AWAITING_APPROVAL" || s === "PAUSED" || s === "WAITING_EVENT") return "warn";
    if (s === "FAILED" || s === "CANCELLED") return "bad";
    if (s === "RUNNING") return "accent";
    return "neutral";
  }

  function riskBadge(riskLevel) {
    var r = String(riskLevel || "").toLowerCase();
    if (r === "privileged_irreversible") return { label: "L3 特权不可逆", tone: "bad" };
    if (r === "external_mutating") return { label: "L2 外部写操作", tone: "warn" };
    if (r === "reversible_local") return { label: "L1 本地可逆", tone: "accent" };
    return { label: "L0 只读", tone: "ok" };
  }

  function temperatureMeta(temp) {
    var val = Math.max(0, Math.min(1, Number(temp || 0)));
    var pct = Math.round(val * 100);
    if (val >= 0.7) return { band: "hot", label: "HOT 底色", pct: pct, text: val.toFixed(2) };
    if (val >= 0.3) return { band: "warm", label: "WARM 习得", pct: pct, text: val.toFixed(2) };
    return { band: "cold", label: "COLD 低温", pct: pct, text: val.toFixed(2) };
  }

  function renderMissionList(missions, activeId) {
    if (!Array.isArray(missions) || missions.length === 0) {
      return '<div class="dots-empty muted">还没有任务，点击右上角「+ 新任务」即可免 Git 启动。</div>';
    }
    return missions
      .map(function (m) {
        var active = m.mission_id === activeId ? " active" : "";
        var tone = statusTone(m.status);
        var taint = m.tainted ? '<span class="dots-pill bad">TAINTED</span>' : "";
        var appr =
          Number(m.pending_approvals || 0) > 0
            ? '<span class="dots-pill warn">待审批 ' + esc(m.pending_approvals) + "</span>"
            : "";
        return (
          '<button type="button" class="dots-mission-item' +
          active +
          '" data-mission-id="' +
          esc(m.mission_id) +
          '">' +
          '<div class="dots-mission-title"><span>' +
          esc(m.title || m.mission_id) +
          '</span><span class="dots-pill ' +
          tone +
          '">' +
          esc(m.status) +
          "</span></div>" +
          '<div class="dots-mission-sub">' +
          esc(m.objective) +
          "</div>" +
          '<div class="dots-badges">' +
          '<span class="dots-pill">v' +
          esc(m.constraints_version || 1) +
          "</span>" +
          '<span class="dots-pill">' +
          esc(m.session_count || 0) +
          " 会话</span>" +
          taint +
          appr +
          "</div></button>"
        );
      })
      .join("");
  }

  function renderTimelineEvent(evt) {
    var type = String(evt.type || "event");
    var payload = evt.payload || evt;
    var cls = "dots-event";
    var headline = type;
    var body = "";

    if (type === "user_message") {
      cls += " user";
      headline = "用户指令 · " + (payload.actor || "user");
      body = payload.message || "";
    } else if (type === "mission_steered" || type === "steering_applied") {
      cls += " steering";
      headline = "Live Steering 中途纠偏 · v" + (payload.version || "");
      body = payload.instruction || JSON.stringify(payload.directives || payload, null, 2);
    } else if (type === "approval_parked" || type === "approval_approved" || type === "approval_rejected") {
      cls += " approval";
      if (payload.tainted) cls += " tainted";
      headline =
        type === "approval_parked"
          ? "安全门禁冻结待签批 · " + (payload.tool_name || "")
          : type === "approval_approved"
            ? "人工已批准 · " + (payload.tool_name || "")
            : "人工已拒绝 · " + (payload.tool_name || "");
      body = JSON.stringify(payload, null, 2);
    } else if (type === "tool_called" || type === "tool_result" || type === "approved_tool_executed") {
      cls += payload.tainted ? " tool tainted" : " tool";
      headline = type + " · " + (payload.tool_name || "");
      body = JSON.stringify(payload, null, 2);
    } else {
      body = JSON.stringify(payload, null, 2);
    }

    var seq = evt.seq != null ? "#" + esc(evt.seq) : "";
    var taintedPill = payload.tainted ? '<span class="dots-pill bad">TAINTED</span>' : "";
    return (
      '<article class="' +
      cls +
      '" data-seq="' +
      esc(evt.seq || "") +
      '">' +
      '<div class="dots-event-head"><strong>' +
      esc(headline) +
      "</strong><div>" +
      taintedPill +
      ' <span class="mono">' +
      seq +
      "</span></div></div>" +
      '<div class="dots-event-body">' +
      esc(body) +
      "</div></article>"
    );
  }

  function renderApprovalCards(approvals, signatureEnforced) {
    if (!Array.isArray(approvals) || approvals.length === 0) {
      return '<div class="dots-empty muted">暂无审批记录。</div>';
    }
    return approvals
      .map(function (item) {
        var risk = riskBadge(item.risk_level);
        var isPending = item.status === "AWAITING_APPROVAL";
        var taintBanner = item.tainted_context
          ? '<span class="dots-pill bad">来自污染上下文 (TAINTED)</span>'
          : '<span class="dots-pill ok">干净上下文</span>';
        var sigInput =
          isPending && (signatureEnforced || item.signature_required)
            ? '<input type="text" class="dots-sig-input" placeholder="输入 HMAC 签名（sign_subject 见上）" />'
            : "";
        var actions = isPending
          ? '<div class="dots-card-actions">' +
            sigInput +
            '<button type="button" class="primary small" data-approve-id="' +
            esc(item.outbox_id) +
            '" data-args-digest="' +
            esc(item.args_digest) +
            '">批准并继续</button>' +
            '<button type="button" class="ghost small" data-reject-id="' +
            esc(item.outbox_id) +
            '">拒绝</button></div>'
          : '<div class="dots-kv"><span>状态：' + esc(item.status) + "</span></div>";

        return (
          '<article class="dots-card' +
          (item.tainted_context ? " tainted-card" : "") +
          '" data-outbox-id="' +
          esc(item.outbox_id) +
          '">' +
          '<div class="dots-card-head"><strong>' +
          esc(item.tool_name) +
          '</strong><span class="dots-pill ' +
          risk.tone +
          '">' +
          esc(risk.label) +
          "</span></div>" +
          '<div class="dots-badges">' +
          taintBanner +
          '<span class="dots-pill ' +
          statusTone(item.status) +
          '">' +
          esc(item.status) +
          "</span></div>" +
          '<div class="dots-kv mono">' +
          "<span>outbox: " +
          esc(item.outbox_id) +
          "</span>" +
          "<span>idem: " +
          esc(String(item.idempotency_key || "").slice(0, 24)) +
          "</span>" +
          "<span>digest: " +
          esc(String(item.args_digest || "").slice(0, 24)) +
          "</span>" +
          "</div>" +
          '<pre class="dots-pre">' +
          esc(JSON.stringify(item.arguments_preview || {}, null, 2)) +
          "</pre>" +
          actions +
          "</article>"
        );
      })
      .join("");
  }

  function renderMemoryCards(memories) {
    if (!Array.isArray(memories) || memories.length === 0) {
      return '<div class="dots-empty muted">当前筛选条件下无记忆条目。</div>';
    }
    return memories
      .map(function (mem) {
        var tm = temperatureMeta(mem.temperature);
        var pinTag = mem.pinned ? '<span class="dots-pill hot">钉选底色</span>' : "";
        var verTag = mem.verified
          ? '<span class="dots-pill ok">已确认</span>'
          : '<span class="dots-pill warn">待确认</span>';
        var taintTag = mem.tainted ? '<span class="dots-pill bad">TAINTED</span>' : "";
        var confirmBtn = !mem.verified
          ? '<button type="button" class="primary small" data-mem-confirm="' +
            esc(mem.memory_id) +
            '">确认激活</button>'
          : "";
        return (
          '<article class="dots-card" data-memory-id="' +
          esc(mem.memory_id) +
          '">' +
          '<div class="dots-card-head"><strong>' +
          esc(mem.memory_key || mem.layer) +
          '</strong><span class="dots-pill ' +
          tm.band +
          '">T=' +
          esc(tm.text) +
          " · " +
          esc(tm.label) +
          "</span></div>" +
          '<div class="dots-temp-bar"><div class="dots-temp-fill ' +
          tm.band +
          '" style="width:' +
          tm.pct +
          '%"></div></div>' +
          '<div class="dots-badges">' +
          '<span class="dots-pill">' +
          esc(mem.layer) +
          "</span>" +
          '<span class="dots-pill">命中 ' +
          esc(mem.access_count || 0) +
          "</span>" +
          verTag +
          pinTag +
          taintTag +
          "</div>" +
          '<div class="dots-event-body">' +
          esc(mem.content) +
          "</div>" +
          '<div class="dots-card-actions">' +
          confirmBtn +
          '<button type="button" class="ghost small" data-mem-reinforce="' +
          esc(mem.memory_id) +
          '">升温强化</button>' +
          '<button type="button" class="ghost small" data-mem-delete="' +
          esc(mem.memory_id) +
          '">遗忘删除</button>' +
          "</div></article>"
        );
      })
      .join("");
  }

  function renderProgressCard(detail) {
    if (!detail || !detail.mission) {
      return '<div class="dots-empty muted">尚未选中任务。</div>';
    }
    var m = detail.mission;
    var p = detail.latest_progress;
    var parts = [
      '<article class="dots-card"><div class="dots-card-head"><strong>冻结约束与会话链</strong>' +
        '<span class="dots-pill accent">v' +
        esc(m.constraints_version) +
        "</span></div>" +
        '<div class="dots-kv mono">' +
        "<span>digest: " +
        esc(String(m.constraints_digest || "").slice(0, 24)) +
        "</span>" +
        "<span>tokens_today: " +
        esc(m.tokens_used_today) +
        " / " +
        esc(m.daily_token_limit || "∞") +
        "</span>" +
        "<span>sessions: " +
        esc((detail.sessions || []).length) +
        "</span></div></article>",
    ];
    if (p) {
      parts.push(
        '<article class="dots-card"><div class="dots-card-head"><strong>最新 ProgressArtifact</strong></div>' +
          '<div class="dots-kv"><strong>已完成（禁止重做）：</strong>' +
          esc((p.completed_items || []).join("；") || "无") +
          "</div>" +
          '<div class="dots-kv"><strong>待办：</strong>' +
          esc((p.pending_items || []).join("；") || "无") +
          "</div>" +
          '<div class="dots-kv"><strong>已验证事实：</strong>' +
          esc((p.verified_facts || []).join("；") || "无") +
          "</div>" +
          '<div class="dots-kv"><strong>阻塞项：</strong>' +
          esc((p.open_blockers || []).join("；") || "无") +
          "</div></article>"
      );
    }
    return parts.join("");
  }

  function renderChannels(payload) {
    var list = (payload && payload.channels) || [];
    if (!list.length) return '<div class="dots-empty muted">未注册通知通道。</div>';
    return list
      .map(function (ch) {
        return (
          '<article class="dots-card"><div class="dots-card-head"><strong>' +
          esc(ch.name) +
          '</strong><span class="dots-pill ' +
          (ch.enabled ? "ok" : "neutral") +
          '">' +
          (ch.enabled ? "已启用" : "未启用") +
          "</span></div></article>"
        );
      })
      .join("");
  }

  var exportsObj = {
    esc: esc,
    statusTone: statusTone,
    riskBadge: riskBadge,
    temperatureMeta: temperatureMeta,
    renderMissionList: renderMissionList,
    renderTimelineEvent: renderTimelineEvent,
    renderApprovalCards: renderApprovalCards,
    renderMemoryCards: renderMemoryCards,
    renderProgressCard: renderProgressCard,
    renderChannels: renderChannels,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exportsObj;
    return;
  }

  root.DotsUI = exportsObj;

  document.addEventListener("DOMContentLoaded", function () {
    var shell = document.getElementById("dots-shell");
    if (!shell) return;

    var state = {
      activeMissionId: shell.dataset.initialMission || "",
      source: null,
      lastSeq: 0,
      missions: [],
    };

    var elMissions = document.getElementById("dots-missions");
    var elStream = document.getElementById("dots-stream");
    var elTitle = document.getElementById("dots-active-title");
    var elMeta = document.getElementById("dots-active-meta");
    var elCodingLinks = document.getElementById("dots-coding-links");
    var elSse = document.getElementById("dots-sse-indicator");
    var elApprovals = document.getElementById("dots-approvals");
    var elMemories = document.getElementById("dots-memories");
    var elProgress = document.getElementById("dots-progress");
    var elChannels = document.getElementById("dots-channels");
    var elComposerStatus = document.getElementById("dots-composer-status");
    var elPruneBanner = document.getElementById("dots-mem-prune-banner");
    var btnPause = document.getElementById("dots-btn-pause");
    var btnRecover = document.getElementById("dots-btn-recover");
    var btnClearTaint = document.getElementById("dots-btn-clear-taint");

    function api(path, options) {
      var opts = Object.assign({ headers: { "Content-Type": "application/json" } }, options || {});
      return fetch(path, opts).then(function (resp) {
        return resp.json().then(function (data) {
          if (!resp.ok) throw new Error(data.detail || "HTTP " + resp.status);
          return data;
        });
      });
    }

    function connectStream(missionId) {
      if (state.source) {
        state.source.close();
        state.source = null;
      }
      if (!missionId || typeof EventSource === "undefined") return;
      elSse.textContent = "SSE 连接中";
      elSse.className = "dots-pill accent";
      var url = "/api/dots/missions/" + encodeURIComponent(missionId) + "/stream?after_seq=" + state.lastSeq;
      var es = new EventSource(url);
      state.source = es;
      es.onopen = function () {
        elSse.textContent = "SSE 实时已连";
        elSse.className = "dots-pill ok";
      };
      es.onerror = function () {
        elSse.textContent = "SSE 重连中";
        elSse.className = "dots-pill warn";
      };
      [
        "mission_created",
        "user_message",
        "session_started",
        "turn_started",
        "tool_called",
        "tool_result",
        "steering_applied",
        "mission_steered",
        "approval_parked",
        "approval_approved",
        "approval_rejected",
        "approved_tool_executed",
        "session_finished",
        "mission_paused",
        "mission_recovered",
        "taint_cleared",
      ].forEach(function (evName) {
        es.addEventListener(evName, function (ev) {
          try {
            var data = JSON.parse(ev.data);
            var seq = Number(data.seq || ev.lastEventId || 0);
            if (seq <= state.lastSeq) return;
            state.lastSeq = seq;
            var wrapper = document.createElement("div");
            wrapper.innerHTML = renderTimelineEvent({ seq: seq, type: evName, payload: data });
            if (elStream.querySelector(".dots-empty")) elStream.innerHTML = "";
            elStream.appendChild(wrapper.firstElementChild);
            elStream.scrollTop = elStream.scrollHeight;
            if (evName === "approval_parked" || evName === "session_finished" || evName === "approval_approved") {
              refreshMissions();
              refreshApprovals();
              loadMissionDetail(missionId, true);
            }
          } catch (_err) {
            /* ignore malformed heartbeat */
          }
        });
      });
    }

    function loadMissionDetail(missionId, keepStream) {
      if (!missionId) return Promise.resolve();
      state.activeMissionId = missionId;
      return api("/api/dots/missions/" + encodeURIComponent(missionId)).then(function (detail) {
        var m = detail.mission;
        elTitle.textContent = m.title || m.mission_id;
        elMeta.innerHTML =
          '<span class="dots-pill ' +
          statusTone(m.status) +
          '">' +
          esc(m.status) +
          "</span>" +
          '<span class="dots-pill">约束 v' +
          esc(m.constraints_version) +
          "</span>" +
          (detail.tainted ? '<span class="dots-pill bad">TAINTED CONTEXT</span>' : "");
        btnPause.disabled = m.status !== "RUNNING" && m.status !== "WAITING_EVENT";
        btnRecover.disabled = m.status !== "RUNNING";
        btnClearTaint.hidden = !detail.tainted;

        var runs = detail.linked_coding_runs || [];
        if (runs.length) {
          elCodingLinks.hidden = false;
          elCodingLinks.innerHTML =
            "<span>关联 Daedalus 编码审计：</span>" +
            runs
              .map(function (rid) {
                return '<a class="dots-pill accent" href="/audit/' + esc(rid) + '">审计 ' + esc(rid.slice(0, 18)) + " →</a>";
              })
              .join(" ");
        } else {
          elCodingLinks.hidden = true;
        }

        elProgress.innerHTML = renderProgressCard(detail);
        if (!keepStream) {
          var evs = detail.events || [];
          state.lastSeq = evs.length ? Number(evs[evs.length - 1].seq || 0) : 0;
          elStream.innerHTML = evs.length
            ? evs.map(renderTimelineEvent).join("")
            : '<div class="dots-empty muted">任务已就绪，输入指令即可启动有界会话。</div>';
          connectStream(missionId);
        }
        elMissions.innerHTML = renderMissionList(state.missions, state.activeMissionId);
      });
    }

    function refreshMissions() {
      return api("/api/dots/missions").then(function (data) {
        state.missions = data.missions || [];
        elMissions.innerHTML = renderMissionList(state.missions, state.activeMissionId);
        if (!state.activeMissionId && state.missions.length) {
          return loadMissionDetail(state.missions[0].mission_id, false);
        }
      });
    }

    function refreshApprovals() {
      return api("/api/dots/approvals").then(function (data) {
        var list = data.approvals || [];
        var pending = list.filter(function (a) {
          return a.status === "AWAITING_APPROVAL";
        }).length;
        document.getElementById("dots-tab-approvals-count").textContent = String(pending);
        var navBadge = document.getElementById("dots-approval-badge");
        if (navBadge) {
          navBadge.textContent = String(pending);
          navBadge.hidden = pending === 0;
        }
        elApprovals.innerHTML = renderApprovalCards(list, Boolean(data.signature_enforced));
      });
    }

    function refreshMemories() {
      var layer = document.getElementById("dots-mem-layer-filter").value || "";
      var qs = layer ? "?layer=" + encodeURIComponent(layer) : "";
      return api("/api/dots/memories" + qs).then(function (data) {
        var list = data.memories || [];
        document.getElementById("dots-tab-memories-count").textContent = String(list.length);
        elMemories.innerHTML = renderMemoryCards(list);
      });
    }

    function refreshChannels() {
      return api("/api/dots/channels").then(function (data) {
        elChannels.innerHTML = renderChannels(data);
      });
    }

    // Tabs
    document.querySelectorAll(".dots-tab").forEach(function (tab) {
      tab.addEventListener("click", function () {
        var key = tab.dataset.tab;
        document.querySelectorAll(".dots-tab").forEach(function (t) {
          t.classList.toggle("active", t === tab);
        });
        document.querySelectorAll(".dots-tab-panel").forEach(function (p) {
          p.classList.toggle("active", p.dataset.panel === key);
        });
      });
    });

    // New mission form toggle & submit
    var newForm = document.getElementById("dots-new-mission-form");
    document.getElementById("dots-toggle-new").addEventListener("click", function () {
      newForm.hidden = !newForm.hidden;
    });
    document.getElementById("dots-cancel-new").addEventListener("click", function () {
      newForm.hidden = true;
    });
    newForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var domains = (document.getElementById("dots-new-domains").value || "")
        .split(",")
        .map(function (s) {
          return s.trim();
        })
        .filter(Boolean);
      var payload = {
        title: document.getElementById("dots-new-title").value.trim(),
        objective: document.getElementById("dots-new-objective").value.trim(),
        workspace_root: document.getElementById("dots-new-workspace").value.trim(),
      };
      if (domains.length) {
        payload.constraints = {
          allowed_egress_domains: domains,
          allowed_egress_methods: ["GET"],
        };
      }
      api("/api/dots/missions", { method: "POST", body: JSON.stringify(payload) })
        .then(function (res) {
          newForm.reset();
          newForm.hidden = true;
          return refreshMissions().then(function () {
            return loadMissionDetail(res.mission.mission_id, false);
          });
        })
        .catch(function (err) {
          elComposerStatus.textContent = "创建失败：" + err.message;
        });
    });

    // Select mission
    elMissions.addEventListener("click", function (ev) {
      var btn = ev.target.closest("[data-mission-id]");
      if (btn) loadMissionDetail(btn.dataset.missionId, false);
    });

    // Send chat or live steering
    document.getElementById("dots-composer").addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (!state.activeMissionId) {
        elComposerStatus.textContent = "请先选择或创建任务";
        return;
      }
      var input = document.getElementById("dots-input");
      var text = input.value.trim();
      if (!text) return;
      var mode = document.querySelector('input[name="dots-mode"]:checked').value;
      var path =
        mode === "steer"
          ? "/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/steer"
          : "/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/chat";
      var body =
        mode === "steer"
          ? { actor: "owner", instruction: text }
          : { actor: "user", message: text, wait: false };
      elComposerStatus.textContent = mode === "steer" ? "正在写入新约束版本..." : "已提交后台会话...";
      api(path, { method: "POST", body: JSON.stringify(body) })
        .then(function () {
          input.value = "";
          elComposerStatus.textContent = mode === "steer" ? "Live Steering 已生效" : "会话运行中";
          refreshMissions();
          loadMissionDetail(state.activeMissionId, true);
        })
        .catch(function (err) {
          elComposerStatus.textContent = "操作失败：" + err.message;
        });
    });

    // Lifecycle buttons
    btnPause.addEventListener("click", function () {
      if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/pause", {
        method: "POST",
        body: JSON.stringify({ actor: "owner", reason: "paused_from_workbench" }),
      }).then(function () {
        refreshMissions();
        loadMissionDetail(state.activeMissionId, true);
      });
    });
    btnRecover.addEventListener("click", function () {
      if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/recover", {
        method: "POST",
        body: JSON.stringify({ actor: "owner", reason: "manual_recovery" }),
      }).then(function () {
        refreshMissions();
        loadMissionDetail(state.activeMissionId, true);
      });
    });
    btnClearTaint.addEventListener("click", function () {
      if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/clear-taint", {
        method: "POST",
        body: JSON.stringify({ actor: "owner", reason: "reviewed_in_workbench" }),
      }).then(function () {
        refreshMissions();
        loadMissionDetail(state.activeMissionId, true);
      });
    });

    // Approvals actions
    document.getElementById("dots-refresh-approvals").addEventListener("click", refreshApprovals);
    elApprovals.addEventListener("click", function (ev) {
      var apprBtn = ev.target.closest("[data-approve-id]");
      if (apprBtn) {
        var card = apprBtn.closest(".dots-card");
        var sigEl = card ? card.querySelector(".dots-sig-input") : null;
        api("/api/dots/approvals/" + encodeURIComponent(apprBtn.dataset.approveId) + "/approve", {
          method: "POST",
          body: JSON.stringify({
            approved_by: "owner",
            signature: sigEl ? sigEl.value.trim() : "",
            expected_args_digest: apprBtn.dataset.argsDigest || "",
            auto_resume: true,
            wait: false,
          }),
        })
          .then(function () {
            refreshApprovals();
            refreshMissions();
          })
          .catch(function (err) {
            elComposerStatus.textContent = "审批失败：" + err.message;
          });
        return;
      }
      var rejBtn = ev.target.closest("[data-reject-id]");
      if (rejBtn) {
        api("/api/dots/approvals/" + encodeURIComponent(rejBtn.dataset.rejectId) + "/reject", {
          method: "POST",
          body: JSON.stringify({ rejected_by: "owner", reason: "rejected_in_workbench" }),
        }).then(function () {
          refreshApprovals();
          refreshMissions();
        });
      }
    });

    // Memories actions
    document.getElementById("dots-mem-layer-filter").addEventListener("change", refreshMemories);
    document.getElementById("dots-mem-add-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var pinned = document.getElementById("dots-mem-pin").checked;
      var layer = document.getElementById("dots-mem-layer").value;
      api("/api/dots/memories", {
        method: "POST",
        body: JSON.stringify({
          layer: layer,
          memory_key: document.getElementById("dots-mem-key").value.trim(),
          content: document.getElementById("dots-mem-content").value.trim(),
          pinned: pinned,
          confirmed_by: pinned || layer === "procedural" ? "owner" : "",
        }),
      })
        .then(function () {
          document.getElementById("dots-mem-add-form").reset();
          refreshMemories();
        })
        .catch(function (err) {
          elPruneBanner.hidden = false;
          elPruneBanner.textContent = "写入失败：" + err.message;
        });
    });
    elMemories.addEventListener("click", function (ev) {
      var confirmBtn = ev.target.closest("[data-mem-confirm]");
      if (confirmBtn) {
        api("/api/dots/memories/" + encodeURIComponent(confirmBtn.dataset.memConfirm) + "/confirm", {
          method: "POST",
          body: JSON.stringify({ confirmed_by: "owner" }),
        }).then(refreshMemories);
        return;
      }
      var reinBtn = ev.target.closest("[data-mem-reinforce]");
      if (reinBtn) {
        api("/api/dots/memories/" + encodeURIComponent(reinBtn.dataset.memReinforce) + "/reinforce", {
          method: "POST",
          body: JSON.stringify({ actor: "owner" }),
        }).then(refreshMemories);
        return;
      }
      var delBtn = ev.target.closest("[data-mem-delete]");
      if (delBtn) {
        api("/api/dots/memories/" + encodeURIComponent(delBtn.dataset.memDelete), {
          method: "DELETE",
        }).then(refreshMemories);
      }
    });
    function runPrune(dryRun) {
      api("/api/dots/memories/prune", {
        method: "POST",
        body: JSON.stringify({ threshold: 0.15, dry_run: dryRun, actor: "owner" }),
      }).then(function (rep) {
        elPruneBanner.hidden = false;
        elPruneBanner.textContent = dryRun
          ? "预览结果：共评估 " + rep.evaluated + " 条，可遗忘低温记忆 " + rep.forgotten_count + " 条（保护核心底色 " + rep.protected_count + " 条）。"
          : "已清理 " + rep.forgotten_count + " 条低温记忆（保护核心底色 " + rep.protected_count + " 条）。";
        if (!dryRun) refreshMemories();
      });
    }
    document.getElementById("dots-mem-prune-dry").addEventListener("click", function () {
      runPrune(true);
    });
    document.getElementById("dots-mem-prune-run").addEventListener("click", function () {
      runPrune(false);
    });

    // Initial load
    refreshMissions();
    refreshApprovals();
    refreshMemories();
    refreshChannels();
    if (state.activeMissionId) loadMissionDetail(state.activeMissionId, false);
  });
})(typeof window !== "undefined" ? window : globalThis);
