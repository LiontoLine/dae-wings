/* Dae-Wings Standalone Personal Agent Workbench Client (P5.1.1).
 * Zero external dependencies; pure renderers exported for Node verification.
 */
(function (root) { "use strict";
  var MD = null;
  if (root && root.WingsMD) { MD = root.WingsMD; } else if (typeof require === "function") { try { MD = require("./wings-md.js"); } catch (_err) { MD = null; } }
  function esc(value) { if (MD && typeof MD.esc === "function") return MD.esc(value);
    return String(value == null ? "" : value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }
  function renderMd(source) { if (MD && typeof MD.renderMarkdown === "function") { return MD.renderMarkdown(source); }
    return '<div class="dots-event-body">' + esc(source) + "</div>"; }
  function statusTone(status) { var s = String(status || "").toUpperCase();
    if (s === "COMPLETED" || s === "VERIFIED") return "ok";
    if (s === "AWAITING_APPROVAL" || s === "PAUSED" || s === "WAITING_EVENT" || s === "INCONCLUSIVE") { return "warn"; }
    if (s === "FAILED" || s === "CANCELLED" || s === "DRIFT_DETECTED") return "bad";
    if (s === "RUNNING") return "accent";
    return "neutral"; }
  function statusLabel(status) { var s = String(status || "").toUpperCase();
    var map = { PENDING: "待开始", CREATED: "就绪", RUNNING: "推进中", AWAITING_APPROVAL: "待签批", PAUSED: "已暂停", WAITING_EVENT: "等待事件", COMPLETED: "已完成", FAILED: "已中止", CANCELLED: "已取消", VERIFIED: "核验通过", DRIFT_DETECTED: "发现漂移", INCONCLUSIVE: "待人工复核", };
    return map[s] || s || "未知"; }
  function extractPreferenceSummary(rawText) { var raw = String(rawText || "").replace(/\s+/g, " ").trim();
    if (!raw) return "";
    var parts = raw.split(/[。！？；;\n]+/).map(function (s) { return s.trim(); }).filter(Boolean);
    var fileCmdRe = /(?:drafts\/|sources\/|\.[a-z0-9]{1,6}\b|更新为|落盘到|改成新文件|重新生成一份|请按这个风格把|请帮我把)/i;
    var prefCueRe = /(?:以后|每次|默认|都希望|习惯|风格|格式|开头|不要|务必|统一|优先|尽量|简洁|结论先行|表格)/;
    var kept = [];
    parts.forEach(function (sent) { var clauses = sent.split(/[，,]+/).map(function (c) { return c.trim(); }).filter(Boolean);
      var cleanClauses = clauses.filter(function (c) { return !fileCmdRe.test(c) && !/^(?:这份|这篇|上面|当前).{0,8}(?:很好|不错|可以|行)$/.test(c); });
      var joined = cleanClauses.join("，").trim();
      if (joined && (prefCueRe.test(joined) || parts.length === 1)) { kept.push(joined); } });
    var result = (kept.length ? kept.join("；") : raw.replace(fileCmdRe, "").trim()).trim();
    return (result || raw).slice(0, 240); }
  function renderCommitmentsPanel(commitments) { var list = Array.isArray(commitments) ? commitments : [];
    var active = list.filter(function (c) { return c && c.status !== "dismissed"; });
    if (!active.length) { return '<div class="dots-empty">暂无已保存的待办或提醒；在对话里提到截止时间并接受微卡片后会集中显示在这里。</div>'; }
    return active.slice(0, 30).map(function (c) { var isPending = c.status === "pending";
      var tone = isPending ? (c.reminder_status === "scheduled" ? "accent" : "warn") : "ok";
      var badge = isPending ? (c.reminder_status === "scheduled" ? "提醒已排程" : "待办中") : "已完成";
      var dueText = c.due_at ? String(c.due_at).replace("T", " ").replace("Z", " UTC") : "";
      var cl = Array.isArray(c.checklist) && c.checklist.length
        ? '<div class="dots-kv">清单：' + esc(c.checklist.join(" · ")) + "</div>"
        : "";
      var icsUrl = "/api/dots/commitments/" + encodeURIComponent(c.commitment_id) + "/ics";
      var actions = isPending
        ? '<div class="dots-card-actions">' +
            (c.due_at ? '<a class="wings-btn ghost small" href="' + esc(icsUrl) + '" download>导出日历 .ics</a>' : "") +
            '<button type="button" class="wings-btn primary small" data-commitment-status="completed" data-commitment-id="' + esc(c.commitment_id) + '">✓ 标记完成</button>' +
            '<button type="button" class="wings-btn ghost small" data-commitment-status="dismissed" data-commitment-id="' + esc(c.commitment_id) + '">↩ 取消</button></div>'
        : "";
      return ('<article class="dots-card" data-commitment-card="' + esc(c.commitment_id) + '"><div class="dots-card-head"><strong>' +
        esc(c.title || "待办事项") + '</strong><span class="dots-pill ' + tone + '">' + esc(badge) + "</span></div>" +
        (dueText ? '<div class="dots-kv"><span>截止：' + esc(dueText) + "</span></div>" : "") + cl + actions + "</article>"); }).join(""); }
  function effortLabel(effort) { var e = String(effort || "medium").toLowerCase();
    if (e === "low") return "⚡ 快速";
    if (e === "high") return "🧠 深度";
    return "⚖️ 均衡"; }
  function capabilityLabel(cap) { var map = { files: "📁 文件读写", files_read: "📖 读文件", files_write: "✍️ 写草稿", files_delete: "🗑️ 删文件", memory: "🧠 记习惯", web: "🌐 联网", shell: "⌨️ 终端", code: "🛠️ 代码", };
    return map[String(cap || "").toLowerCase()] || String(cap || ""); }
  function formatModelTestResult(res, fallbackModel) { if (!res || res.ok === false) { var errMsg = (res && res.error) ? String(res.error) : "模型接口返回未通过";
      var hint = (res && res.hint) ? "（" + String(res.hint) + "）" : "";
      return { ok: false, text: "❌ 探测失败：" + errMsg + hint, }; }
    var modelName = (res && res.model) || fallbackModel || "目标模型";
    var latency = (res && res.latency_ms != null) ? res.latency_ms : 0;
    return { ok: true, text: "✅ 连通成功：" + modelName + "（延迟 " + latency + "ms）", }; }
  function formatModelDiscoverResult(res) { if (!res || res.ok === false) { var errMsg = (res && res.error) ? String(res.error) : "接口未返回可用模型列表";
      var hint = (res && res.hint) ? "（" + String(res.hint) + "）" : "";
      return { ok: false, models: [], text: "❌ 自动识别失败：" + errMsg + hint, }; }
    var list = Array.isArray(res.models) ? res.models : [];
    if (!list.length) { return { ok: true, models: [], text: "⚠️ 接口已连通，但未返回可用模型；请手动输入模型 ID 或先在本地拉取模型。", }; }
    return { ok: true, models: list, text: "✅ 自动识别到 " + list.length + " 个可用模型，可直接在下方切换选择。", }; }
  function inferProviderFromInput(baseUrl, apiKey, catalog) { var list = Array.isArray(catalog) ? catalog : [];
    var rawUrl = String(baseUrl || "").trim();
    if (rawUrl) { var urlHost = "";
      try { urlHost = new URL(rawUrl).host.toLowerCase(); } catch (_err) { urlHost = rawUrl.toLowerCase(); }
      for (var i = 0; i < list.length; i += 1) { var p = list[i];
        if (!p || !p.base_url) continue;
        try { var pHost = new URL(p.base_url).host.toLowerCase();
          if (pHost && urlHost === pHost) return p; } catch (_err2) { /* ignore */ } }
      if (urlHost.indexOf("openai.azure.com") !== -1) { return list.find(function (x) { return x && x.id === "azure"; }) || null; }
      if (urlHost.indexOf(":11434") !== -1) { return list.find(function (x) { return x && x.id === "ollama"; }) || null; }
      if (urlHost.indexOf(":1234") !== -1) { return list.find(function (x) { return x && x.id === "lmstudio"; }) || null; } }
    var key = String(apiKey || "").trim();
    if (!rawUrl && key) { if (key.indexOf("sk-ant-") === 0) { return list.find(function (x) { return x && x.id === "anthropic"; }) || null; }
      if (key.indexOf("AIza") === 0) { return list.find(function (x) { return x && x.id === "gemini"; }) || null; }
      if (key.indexOf("sk-or-") === 0) { return list.find(function (x) { return x && x.id === "openrouter"; }) || null; }
      if (key.indexOf("gsk_") === 0) { return list.find(function (x) { return x && x.id === "groq"; }) || null; }
      if (key.indexOf("xai-") === 0) { return list.find(function (x) { return x && x.id === "xai"; }) || null; } }
    return null; }
  function formatEgressBadge(picked) { if (!picked || !picked.model) { return { local: false, text: "⚠️ 尚未配置可用模型连接（点击右下角模型按钮配置本地或云端模型）", }; }
    if (picked.loopback) { return { local: true, text: "🔒 本机模型（" + picked.model + "）· 对话正文与文件全程不出本机", }; }
    var host = String(picked.base_url || "远程端点");
    try { host = new URL(host).host || host; } catch (_err) { /* keep raw url */ }
    return { local: false, text: "☁️ 远程模型（" + picked.model + "）· 仅本轮发送的对话与工具结果会发往 " + host + "；涉密资料请切本地模型或脱敏副本", }; }
  function layerLabel(layer) { var map = { procedural: "长期原则", semantic: "工作偏好", episodic: "历史经历", working: "临时备忘", };
    return map[String(layer || "").toLowerCase()] || String(layer || ""); }
  function riskBadge(riskLevel) { var r = String(riskLevel || "").toLowerCase();
    if (r === "privileged_irreversible") return { label: "L3 特权不可逆", tone: "bad" };
    if (r === "external_mutating") return { label: "L2 外部写操作", tone: "warn" };
    if (r === "reversible_local") return { label: "L1 本地可逆", tone: "accent" };
    return { label: "L0 只读", tone: "ok" }; }
  function temperatureMeta(temp) { var val = Math.max(0, Math.min(1, Number(temp || 0)));
    var pct = Math.round(val * 100);
    if (val >= 0.7) return { band: "hot", label: "HOT 底色", pct: pct, text: val.toFixed(2) };
    if (val >= 0.3) return { band: "warm", label: "WARM 习得", pct: pct, text: val.toFixed(2) };
    return { band: "cold", label: "COLD 低温", pct: pct, text: val.toFixed(2) }; }
  function formatBytes(n) { var size = Number(n || 0);
    if (size < 1024) return size + " B";
    if (size < 1024 * 1024) return (size / 1024).toFixed(1) + " KB";
    return (size / (1024 * 1024)).toFixed(1) + " MB"; }
  function renderMissionList(missions, activeId) { if (!Array.isArray(missions) || missions.length === 0) { return '<div class="dots-empty">还没有会话，直接点右侧快捷卡或下方输入即可开聊。</div>'; }
    return missions.map(function (m) { var active = m.mission_id === activeId ? " active" : "";
        var tone = statusTone(m.status);
        var taint = m.tainted
          ? '<span class="dots-pill warn" title="TAINTED：已接触外部内容，外写需签批">🛡️ 外部隔离</span>'
          : "";
        var appr = Number(m.pending_approvals || 0) > 0
            ? '<span class="dots-pill bad">待签批 ' + esc(m.pending_approvals) + "</span>"
            : "";
        return ('<button type="button" class="dots-mission-item' + active + '" data-mission-id="' + esc(m.mission_id) + '">' +
          '<div class="dots-mission-title"><span>' + esc(m.title || m.mission_id) + '</span><span class="dots-pill ' + tone +
          '">' + esc(statusLabel(m.status)) + "</span></div>" + '<div class="dots-mission-sub">' + esc(m.objective) + "</div>" +
          '<div class="dots-badges">' + '<span class="dots-pill">v' + esc(m.constraints_version || 1) + "</span>" +
          '<span class="dots-pill">' + esc(m.session_count || 0) + " 轮</span>" + taint + appr + "</div></button>"); }).join(""); }
  function formatDatetimeLocalValue(iso) { if (!iso) return "";
    var parsed = new Date(iso);
    if (isNaN(parsed.getTime())) return "";
    var pad2 = function (n) { return n < 10 ? "0" + n : String(n); };
    return (parsed.getFullYear() + "-" + pad2(parsed.getMonth() + 1) + "-" + pad2(parsed.getDate()) + "T" + pad2(parsed.getHours()) + ":" + pad2(parsed.getMinutes())); }
  function groupProactiveOpportunities(ops) { var list = Array.isArray(ops) ? ops : [];
    var groups = [];
    var byKey = {};
    list.forEach(function (op, idx) { if (!op || typeof op !== "object") return;
      var p = op.payload || {};
      var atype = String(op.action_type || "");
      var rawTitle = String(op.title || p.title || "");
      var rawDue = String(p.due_at || "");
      var gKey = atype === "create_reminder" || atype === "create_checklist"
          ? "cmt:" + rawTitle + "::" + rawDue
          : "single:" + String(op.action_key || atype || idx);
      if (!byKey[gKey]) { byKey[gKey] = { groupKey: gKey, title: rawTitle || "顺手帮你记下并安排", summary: String(op.summary || ""), checklist: Array.isArray(p.checklist) ? p.checklist.slice() : [], dueAt: rawDue,
          reminderAt: String(p.reminder_at || ""), missionId: String(p.mission_id || ""), ops: [], };
        groups.push(byKey[gKey]); }
      var g = byKey[gKey];
      g.ops.push(op);
      if (!g.dueAt && p.due_at) g.dueAt = String(p.due_at);
      if (!g.reminderAt && p.reminder_at) g.reminderAt = String(p.reminder_at);
      if (!g.checklist.length && Array.isArray(p.checklist)) g.checklist = p.checklist.slice();
      if (atype === "create_reminder" && op.summary) g.summary = String(op.summary); });
    return groups; }
  function resolveProactiveGroupState(group, proactiveState) { var pState = proactiveState || {};
    var fbMap = pState.feedbackByKey || {};
    var cmts = Array.isArray(pState.commitments) ? pState.commitments : [];
    var enabledCh = Array.isArray(pState.enabledChannels) ? pState.enabledChannels : null;
    var ops = Array.isArray(group && group.ops) ? group.ops : [];
    var isCmtGroup = ops.some(function (op) { return op && (op.action_type === "create_reminder" || op.action_type === "create_checklist"); });
    if (isCmtGroup && cmts.length) { var cmtsById = {};
      for (var ci = 0; ci < cmts.length; ci++) { if (cmts[ci] && cmts[ci].commitment_id) { cmtsById[cmts[ci].commitment_id] = cmts[ci]; } }
      var matched = null;
      for (var oi = 0; oi < ops.length; oi++) { var opFb = ops[oi] && ops[oi].action_key ? fbMap[ops[oi].action_key] : null;
        if (opFb && opFb.target_id && cmtsById[opFb.target_id]) { matched = cmtsById[opFb.target_id];
          break; } }
      if (!matched) { for (var i = 0; i < cmts.length; i++) { var c = cmts[i];
          if (!c || c.title !== group.title) continue;
          if (group.dueAt && c.due_at !== group.dueAt) continue;
          if (group.missionId && c.mission_id && c.mission_id !== group.missionId) continue;
          matched = c;
          break; } }
      if (matched) { if (matched.status === "completed") { return { settled: true, pillCls: "ok", pillText: "✓ 已完成", resultHtml: '<span class="dots-pill ok">✓ 已完成，停止提醒</span>', }; }
        if (matched.status === "dismissed") { return { settled: true, pillCls: "neutral", pillText: "已取消", resultHtml: '<span class="dots-pill neutral">已取消该待办</span>', }; }
        if (matched.status === "pending") { var remActive = matched.reminder_status === "scheduled" || matched.reminder_status === "retryable" || matched.reminder_status === "delivered" ||
            matched.reminder_status === "unavailable";
          var hasReminderOp = ops.some(function (op) { return op && op.action_type === "create_reminder"; });
          if (remActive || !hasReminderOp) { var icsUrl = "/api/dots/commitments/" + encodeURIComponent(matched.commitment_id) + "/ics";
            var stTxt = remActive
              ? enabledCh !== null && enabledCh.length === 0
                ? "已设待办（未开启外部通知渠道，可导出 .ics）"
                : "已设提醒，到点通知你"
              : "已保存为待办清单";
            return { settled: true, pillCls: "ok", pillText: remActive ? "已安排" : "已保存", resultHtml: '<span class="dots-pill ok">' + esc(stTxt) + '</span> <a class="wings-btn ghost small" href="' + esc(icsUrl) +
                '" download>导出日历 .ics</a> ' + '<button type="button" class="wings-btn ghost small" data-commitment-status="completed" data-commitment-id="' + esc(matched.commitment_id) + '">✓ 标记完成</button> ' +
                '<button type="button" class="wings-btn ghost small" data-commitment-status="dismissed" data-commitment-id="' + esc(matched.commitment_id) + '">↩ 撤销</button>', }; } } } }
    var allDismissed = ops.length > 0 && ops.every(function (op) { var fb = op && op.action_key ? fbMap[op.action_key] : null;
        return fb && fb.status === "dismissed"; });
    if (allDismissed) { return { settled: true, pillCls: "neutral", pillText: "已跳过", resultHtml: '<span class="dots-pill neutral">已跳过，近期不再重复打扰</span>', }; }
    var nonCmtAccepted = !isCmtGroup && ops.length > 0 && ops.some(function (op) { var fb = op && op.action_key ? fbMap[op.action_key] : null;
        return fb && fb.status === "accepted"; });
    if (nonCmtAccepted) { return { settled: true, pillCls: "ok", pillText: "已处理", resultHtml: '<span class="dots-pill ok">✓ 已执行采纳</span>', }; }
    return { settled: false, pillCls: "neutral", pillText: "待你确认", resultHtml: "", }; }
  function renderProactiveCard(group, seqVal, proactiveState) { var firstOp = group.ops[0] || {};
    var checklistItems = Array.isArray(group.checklist) ? group.checklist : [];
    var remAction = group.ops.find(function (op) { return op && op.action_type === "create_reminder"; });
    var hasCmtOp = group.ops.some(function (op) { return op && (op.action_type === "create_reminder" || op.action_type === "create_checklist"); });
    var dueLocalVal = formatDatetimeLocalValue(group.dueAt);
    var remLocalVal = formatDatetimeLocalValue(group.reminderAt || (remAction && remAction.payload ? remAction.payload.reminder_at : ""));
    var resolved = resolveProactiveGroupState(group, proactiveState);
    var listHtml = checklistItems.length
      ? '<ul class="wings-proactive-list">' + checklistItems.slice(0, 6).map(function (item) { return "<li>" + esc(item) + "</li>"; }).join("") + "</ul>"
      : "";
    var dueEditHtml = hasCmtOp && (dueLocalVal || remAction)
        ? '<label class="wings-proactive-time-row"><span>截止时间：</span><input type="datetime-local" class="wings-proactive-time" data-proactive-due value="' + esc(dueLocalVal) + '" /></label>'
        : "";
    var timeEditHtml = remAction
      ? '<label class="wings-proactive-time-row"><span>提醒时间：</span><input type="datetime-local" class="wings-proactive-time" data-proactive-time value="' + esc(remLocalVal) + '" /></label>'
      : "";
    var actionsHtml = group.ops.map(function (op, idx) { var btnCls = idx === 0 ? "wings-btn primary small" : "wings-btn ghost small";
        return ('<button type="button" class="' + btnCls + '" data-proactive-accept="' + esc(op.action_key || "") + '" data-proactive-type="' + esc(op.action_type || "") + '" data-proactive-json="' +
          esc(JSON.stringify(op.payload || {})) + '">' + esc(op.label || "确认执行") + "</button>"); }).join("");
    var dismissTargets = group.ops.map(function (op) { return { action_key: String(op.action_key || ""), action_type: String(op.action_type || ""), }; });
    var dismissHtml = '<button type="button" class="wings-btn ghost small wings-proactive-dismiss" data-proactive-dismiss="' +
      esc(firstOp.action_key || "") + '" data-proactive-type="' + esc(firstOp.action_type || "") + '" data-proactive-dismiss-all="' + esc(JSON.stringify(dismissTargets)) + '">不用了</button>';
    var groupMeta = { groupKey: group.groupKey, title: group.title, dueAt: group.dueAt, missionId: group.missionId, ops: dismissTargets, };
    return ('<article class="wings-proactive-card" data-proactive-card data-proactive-group-json="' + esc(JSON.stringify(groupMeta)) + '" data-seq="' + esc(seqVal || "") + '">' +
      '<div class="wings-proactive-head"><strong>💡 ' + esc(group.title || "顺手帮你记下并安排") + '</strong><span class="dots-pill ' +
      esc(resolved.pillCls) + '" data-proactive-status-pill>' + esc(resolved.pillText) + "</span></div>" +
      '<div class="wings-proactive-summary">' + esc(group.summary || "") + "</div>" + listHtml + dueEditHtml + timeEditHtml +
      '<div class="wings-proactive-source">来自刚才的对话 · 截止与提醒时间可修改</div>' + '<div class="wings-proactive-actions"' + (resolved.settled ? " hidden" : "") + ">" + actionsHtml + dismissHtml +
      '</div><div class="wings-proactive-result" data-proactive-result' + (resolved.settled ? "" : " hidden") + ">" + resolved.resultHtml + "</div></article>"); }
  function renderTimelineEvent(evt, proactiveState) { var type = String(evt.type || "event");
    var payload = evt.payload || evt;
    var seq = evt.seq != null ? "#" + esc(evt.seq) : "";
    var taintedPill = payload.tainted
      ? '<span class="dots-pill warn">🛡️ 已隔离外部内容 (TAINTED)</span>'
      : "";
    if (type === "user_message") { var metaTags = [];
      if (payload.thinking_effort) { metaTags.push('<span class="dots-pill">' + esc(effortLabel(payload.thinking_effort)) + "</span>"); }
      if (Array.isArray(payload.enabled_capabilities) && payload.enabled_capabilities.length) { payload.enabled_capabilities.forEach(function (c) {
          metaTags.push('<span class="dots-pill">' + esc(capabilityLabel(c)) + "</span>"); }); }
      var tagRow = metaTags.length ? '<div class="dots-badges">' + metaTags.join("") + "</div>" : "";
      return ('<article class="dots-event user" data-seq="' + esc(evt.seq || "") + '">' + '<div class="dots-event-head"><strong>你</strong><span class="mono">' + seq + "</span></div>" +
        '<div class="dots-event-body">' + esc(payload.message || "") + "</div>" + tagRow + "</article>"); }
    if (type === "session_finished") { var answer = String(payload.answer || "").trim();
      var rawStatus = String(payload.status || "COMPLETED");
      var isFailed = rawStatus === "FAILED" || rawStatus === "PARTIAL_FAILURE";
      var statusText = statusLabel(rawStatus);
      var written = Array.isArray(payload.artifacts_written) ? payload.artifacts_written : [];
      var truncBanner = payload.answer_truncated && payload.answer_blob_sha256
          ? '<div class="dots-event-hint">⚠️ 完整回答共 ' + esc(payload.answer_total_chars || 0) + " 字，界面仅展示前 32,000 字；完整正文已归档，可点击下方按钮下载。</div>"
          : "";
      var bodyHtml = answer
        ? renderMd(answer)
        : '<div class="dots-event-body">' + esc("本轮会话已结束（状态：" + statusText + (payload.stop_reason ? " · " + payload.stop_reason : "") + "）。") + "</div>";
      var artifactChips = written.length
        ? '<div class="wings-artifact-bar">' + written.map(function (p) { return ('<button type="button" class="wings-btn ghost small" data-open-artifact="' + esc(p) + '">📄 打开产物：' + esc(p) +
                "</button>"); }).join("") + "</div>"
        : "";
      var actions = answer
        ? '<div class="wings-bubble-actions">' + '<button type="button" class="wings-btn ghost small" data-copy-text="' +
          esc(answer) + '">复制 Markdown</button>' + '<button type="button" class="wings-btn ghost small" data-export-md="' + esc(answer) + '" data-export-name="dae-wings-report.md">导出 .md</button>' +
          (payload.answer_truncated && payload.answer_blob_sha256
            ? '<button type="button" class="wings-btn primary small" data-download-blob="' + esc(payload.answer_blob_sha256) + '">下载完整归档 .md</button>'
            : "") + "</div>"
        : "";
      return ('<article class="dots-event ' + (isFailed ? "error" : "assistant") + (payload.tainted ? " tainted" : "") +
        '" data-seq="' + esc(evt.seq || "") + '">' + '<div class="dots-event-head"><strong>' + (isFailed ? "❌ " : "") +
        "Dae-Wings · " + esc(statusText) + (isFailed && payload.stop_reason ? "（" + esc(payload.stop_reason) + "）" : "") +
        "</strong><div>" + taintedPill + ' <span class="mono">' + seq + "</span></div></div>" + bodyHtml + truncBanner + artifactChips + actions + "</article>"); }
    if (type === "session_failed") { var errText = String(payload.error || "未知错误");
      var hintText = String(payload.hint || "");
      return ('<article class="dots-event error" data-seq="' + esc(evt.seq || "") + '">' + '<div class="dots-event-head"><strong>❌ 本轮执行未完成</strong><span class="mono">' + seq + "</span></div>" +
        '<div class="dots-event-body">' + esc(errText) + "</div>" + (hintText ? '<div class="dots-event-hint">💡 ' + esc(hintText) + "</div>" : "") + "</article>"); }
    if (type === "output_budget_expanded") { return ('<div class="wings-reopen-divider" data-seq="' + esc(evt.seq || "") +
        '"><span>⚡ 内容较长，已自动扩容输出预算（' + esc(payload.previous_max_tokens || "") + " → " + esc(payload.next_max_tokens || "") + ' tokens）</span><span class="mono">' + seq + "</span></div>"); }
    if (type === "mission_reopened") { return ('<div class="wings-reopen-divider" data-seq="' + esc(evt.seq || "") + '"><span>↩️ 继续对话 · 已承接前文上下文</span><span class="mono">' + seq + "</span></div>"); }
    if (type === "sources_ingested") { var list = Array.isArray(payload.sources) ? payload.sources : [];
      var pills = list.map(function (s) { return ('<button type="button" class="wmd-cite" data-cite-path="' + esc(s.path || "") + '" data-cite-heading="" data-cite-hash="' + esc(s.short_hash || "") + '">🔒 ' +
            esc(s.path || "") + (s.short_hash ? " @" + esc(s.short_hash) : "") + "</button>"); }).join(" ");
      return ('<article class="dots-event system" data-seq="' + esc(evt.seq || "") + '"><div class="dots-event-head"><strong>📚 已挂载只读素材（sources/，禁止改写）</strong><span class="mono">' + seq +
        '</span></div><div class="dots-badges">' + (pills || esc("已入库 " + (payload.count || 0) + " 份素材")) + "</div></article>"); }
    if (type === "preference_saved") { return ('<article class="dots-event steering" data-seq="' + esc(evt.seq || "") +
        '"><div class="dots-event-head"><strong>💡 已记为长期汇报口径（可在「关于你」随时修改或删除）</strong><span class="mono">' + seq +
        '</span></div><div class="dots-event-body">' + esc(payload.content || "") + "</div></article>"); }
    if (type === "preference_save_skipped" || type === "memory_write_skipped" || type === "memory_recall_skipped" ||
      type === "memory_maintenance_skipped") { var memSkipTitles = { preference_save_skipped: "⚠️ 长期偏好未能保存（已降级，不影响本次回答）",
        memory_write_skipped: "⚠️ 本轮情景记忆未能写入（已降级，回复已保留）", memory_recall_skipped: "⚠️ 本轮未加载长期记忆（已降级直答）", memory_maintenance_skipped: "⚠️ 自动记忆整理暂时跳过（不影响当前对话）", };
      return ('<article class="dots-event approval" data-degraded="' + esc(type) + '" data-seq="' + esc(evt.seq || "") + '"><div class="dots-event-head"><strong>' + esc(memSkipTitles[type] || "⚠️ 记忆模块已降级") +
        '</strong><span class="dots-pill warn">降级提示</span></div><div class="dots-event-body">' + esc(payload.reason || "记忆空间已满或暂时不可用，请前往「关于你」清理或稍后重试。") + "</div></article>"); }
    if (type === "mission_steered" || type === "steering_applied") { var steerText = payload.instruction || (Array.isArray(payload.directives) ? payload.directives.join("；") : "");
      return ('<article class="dots-event steering" data-seq="' + esc(evt.seq || "") + '">' +
        '<div class="dots-event-head"><strong>🧭 中途纠偏 · v' + esc(payload.version || "") + '</strong><span class="mono">' + seq +
        "</span></div>" + '<div class="dots-event-body">' + esc(steerText || JSON.stringify(payload, null, 2)) + "</div></article>"); }
    if (type === "approval_parked" || type === "approval_approved" || type === "approval_rejected") { var apTitle = type === "approval_parked"
          ? "🛡️ 等待你签批 · " + (payload.tool_name || "")
          : type === "approval_approved"
            ? "✅ 已批准放行 · " + (payload.tool_name || "")
            : "⛔ 已拒绝执行 · " + (payload.tool_name || "");
      return ('<article class="dots-event approval' + (payload.tainted ? " tainted" : "") + '" data-seq="' +
        esc(evt.seq || "") + '">' + '<div class="dots-event-head"><strong>' + esc(apTitle) + "</strong><div>" + taintedPill + ' <span class="mono">' + seq + "</span></div></div>" +
        '<details class="wings-step-details"><summary><span>点击查看操作摘要与护栏参数</span><span class="dots-pill warn">' + esc(payload.risk_level || "L2/L3") + '</span></summary><pre class="wings-step-pre">' +
        esc(JSON.stringify(payload, null, 2)) + "</pre></details></article>"); }
    if (type === "proactive_opportunities") { var ops = Array.isArray(payload.opportunities) ? payload.opportunities : [];
      if (!ops.length) return "";
      var groups = groupProactiveOpportunities(ops);
      return groups.map(function (group) { return renderProactiveCard(group, evt.seq || "", proactiveState); }).join(""); }
    if (type === "commitment_reminder_delivered" || type === "commitment_reminder_unavailable" || type === "commitment_reminder_failed") { var cmtId = String(payload.commitment_id || "");
      var cmtTitle = String(payload.title || "事项提醒");
      var remBadge = type === "commitment_reminder_delivered"
          ? { cls: "ok", text: "已送达提醒" }
          : type === "commitment_reminder_unavailable"
            ? { cls: "warn", text: "无可用外部通知渠道" }
            : { cls: "bad", text: "通知重试中" };
      var icsHref = String(payload.ics_url || (cmtId ? "/api/dots/commitments/" + encodeURIComponent(cmtId) + "/ics" : ""));
      var cmtList = Array.isArray(payload.checklist) ? payload.checklist : [];
      var cmtListTxt = cmtList.length ? " ｜ 清单：" + cmtList.join("、") : "";
      return ('<article class="wings-proactive-card" data-commitment-card="' + esc(cmtId) + '" data-seq="' + esc(evt.seq || "") + '"><div class="wings-proactive-head"><strong>🔔 ' + esc(cmtTitle) +
        '</strong><span class="dots-pill ' + remBadge.cls + '">' + esc(remBadge.text) + '</span></div><div class="wings-proactive-summary">截止：' + esc(payload.due_at || payload.reminder_at || "待定") +
        esc(cmtListTxt) + '</div><div class="wings-proactive-actions">' + (icsHref
          ? '<a class="wings-btn ghost small" href="' + esc(icsHref) + '" download>导出日历 .ics</a>'
          : "") + (cmtId
          ? '<button type="button" class="wings-btn primary small" data-commitment-status="completed" data-commitment-id="' + esc(cmtId) +
            '">✓ 标记完成（停止打扰）</button><button type="button" class="wings-btn ghost small" data-commitment-status="dismissed" data-commitment-id="' + esc(cmtId) + '">取消提醒</button>'
          : "") + "</div></article>"); }
    if (type === "delivery_verified") { var grade = String(payload.grade || "REPLIED");
      var gradeLabel = String(payload.grade_label || grade);
      var tone = grade === "VERIFIED" || grade === "GENERATED" || grade === "EXECUTED" || grade === "REPLIED"
          ? "ok"
          : grade === "NEEDS_CONFIRMATION"
            ? "warn"
            : "bad";
      var files = Array.isArray(payload.verified_files) ? payload.verified_files : [];
      var missing = Array.isArray(payload.missing_files) ? payload.missing_files : [];
      var reasons = Array.isArray(payload.reasons) ? payload.reasons : [];
      var detailParts = [];
      if (files.length) detailParts.push("已落盘产物：" + files.join("、"));
      if (missing.length) detailParts.push("⚠️ 缺失声明文件：" + missing.join("、"));
      if (reasons.length) detailParts.push(reasons.join("；"));
      return ('<article class="dots-event steering" data-delivery-grade="' + esc(grade) + '" data-seq="' + esc(evt.seq || "") +
        '"><div class="dots-event-head"><strong>🎯 交付真实性核验</strong><span class="dots-pill ' + tone + '">' + esc(gradeLabel) +
        '</span></div><div class="dots-event-body">' + esc(detailParts.join(" ｜ ") || "本轮交付状态已核验。") + "</div></article>"); }
    if (type === "memory_auto_updated") { var learnedList = Array.isArray(payload.learned) ? payload.learned : [];
      var evolvedList = Array.isArray(payload.evolved) ? payload.evolved : [];
      var proposedList = Array.isArray(payload.proposed) ? payload.proposed : [];
      var prunedCount = Number(payload.auto_pruned_count || 0);
      var rows = [];
      learnedList.forEach(function (item) { rows.push('<div class="wings-auto-mem-row">' + '<span><span class="dots-pill warm">自动记下</span> <strong>' + esc(item.memory_key || "工作背景") + "</strong>：" +
            esc(item.content || "") + "</span>" + '<div class="wings-auto-mem-actions">' + '<button type="button" class="wings-btn ghost small" data-stream-mem-delete="' + esc(item.memory_id || "") +
            '">撤销</button>' + "</div></div>"); });
      evolvedList.forEach(function (item) { rows.push('<div class="wings-auto-mem-row">' + '<span><span class="dots-pill accent">认知演化</span> <strong>' + esc(item.memory_key || "工作背景") + "</strong> 已更新为：" +
            esc(item.content || "") + "</span>" + '<div class="wings-auto-mem-actions">' + '<button type="button" class="wings-btn ghost small" data-stream-mem-delete="' + esc(item.memory_id || "") +
            '" data-stream-mem-evolved="true">撤销</button>' + "</div></div>"); });
      proposedList.forEach(function (item) { rows.push('<div class="wings-auto-mem-row">' + '<span><span class="dots-pill hot">建议记住</span> ' + esc(item.content || "") + "</span>" +
            '<div class="wings-auto-mem-actions">' + '<button type="button" class="wings-btn primary small" data-stream-mem-confirm="' + esc(item.memory_id || "") +
            '">确认</button>' + '<button type="button" class="wings-btn ghost small" data-stream-mem-delete="' + esc(item.memory_id || "") + '" data-stream-mem-ignore="true">忽略</button>' + "</div></div>"); });
      if (prunedCount > 0) { rows.push('<div class="wings-auto-mem-row"><span><span class="dots-pill cold">自动淡忘</span> 已静默清理 ' + esc(prunedCount) + " 条长期未用的低温记忆（核心底色不受影响）</span></div>"); }
      return ('<article class="dots-event auto-memory wings-mem-quiet" data-seq="' + esc(evt.seq || "") + '">' +
        '<div class="dots-event-head"><strong>🧠 记忆自动整理</strong>' + '<span class="mono">' + seq + "</span></div>" + '<div class="wings-auto-mem-list">' + rows.join("") + "</div></article>"); }
    if (type === "tool_called" || type === "tool_result" || type === "approved_tool_executed" || type === "turn_started" ||
      type === "context_compacted" || type === "session_started" || type === "mission_created" || type === "trigger_fired") { var isResumed = Boolean(payload.resumed_context);
      var histCount = Number(payload.history_messages || 0);
      var estTok = Number(payload.estimated_input_tokens || 0);
      var budTok = Number(payload.input_token_budget || 0);
      var icon = type === "tool_result"
          ? payload.ok === false
            ? "⚠️"
            : "✓"
          : type === "trigger_fired"
            ? "⚡"
            : type === "context_compacted"
              ? "🗜️"
              : type === "session_started"
                ? isResumed
                  ? "↩️"
                  : "🪶"
                : "🔧";
      var labelMap = { tool_called: "调用工具 · " + (payload.tool_name || ""), tool_result: "工具返回 · " + (payload.tool_name || ""),
        approved_tool_executed: "已执行签批动作 · " + (payload.tool_name || ""), turn_started: "第 " + (payload.turn || "") + " 轮推理" +
          (estTok > 0 ? "（预估输入 ~" + estTok + (budTok > 0 ? " / " + budTok : "") + " tokens）" : ""), context_compacted:
          "上下文自动整理（Stage " + (payload.compaction_stage || 1) + " · 预估 " + estTok + (budTok > 0 ? " / " + budTok : "") + " tokens · 钉住 " + (payload.evidence_count || 0) + " 条关键证据）", session_started: isResumed
          ? "承接前文继续推进" + (histCount > 0 ? "（已载入 " + histCount + " 条上下文）" : "")
          : "开始处理本轮任务", mission_created: "会话已创建", trigger_fired: "常驻触发器已唤醒 · " + (payload.kind || ""), };
      return ('<article class="dots-event tool-step' + (payload.tainted ? " tainted" : "") + '" data-seq="' + esc(evt.seq || "") + '">' + '<details class="wings-step-details"><summary><span>' + icon + " " +
        esc(labelMap[type] || type) + "</span><div>" + taintedPill + ' <span class="mono">' + seq + '</span></div></summary><pre class="wings-step-pre">' + esc(JSON.stringify(payload, null, 2)) +
        "</pre></details></article>"); }
    return ('<article class="dots-event tool-step" data-seq="' + esc(evt.seq || "") + '">' + '<details class="wings-step-details"><summary><span>' + esc(type) + '</span><span class="mono">' + seq +
      '</span></summary><pre class="wings-step-pre">' + esc(JSON.stringify(payload, null, 2)) + "</pre></details></article>"); }
  function renderApprovalCards(approvals, signatureEnforced) { if (!Array.isArray(approvals) || approvals.length === 0) { return '<div class="dots-empty">暂无待签批动作，安心协作中。</div>'; }
    var phaseLabels = { AWAITING_APPROVAL: "待签批", APPROVED_DISPATCHING: "已批准 · 派发中", EXECUTING: "工具执行中", OUTCOME_UNKNOWN: "结果未知 · 需人工核实", EXECUTED: "已执行", FAILED: "执行失败", REJECTED: "已拒绝", PREPARING: "准备中", };
    return approvals.map(function (item) { var risk = riskBadge(item.risk_level);
        var phase = String(item.execution_phase || item.status || "");
        var isPending = item.status === "AWAITING_APPROVAL";
        var isUnknown = phase === "OUTCOME_UNKNOWN";
        var phaseTone = isUnknown
          ? "warn"
          : phase === "EXECUTING" || phase === "APPROVED_DISPATCHING"
            ? "neutral"
            : statusTone(item.status);
        var taintBanner = item.tainted_context
          ? '<span class="dots-pill warn">🛡️ 外部隔离上下文 (TAINTED)</span>'
          : '<span class="dots-pill ok">干净上下文</span>';
        var sigInput = isPending && (signatureEnforced || item.signature_required)
            ? '<input type="text" class="dots-sig-input" placeholder="输入 HMAC 签名（sign_subject 见上）" />'
            : "";
        var sigSubjectRow = isPending && (signatureEnforced || item.signature_required) && item.sign_subject
            ? '<div class="dots-kv mono"><span>sign_subject: ' + esc(item.sign_subject) + "</span></div>"
            : "";
        var unknownBanner = isUnknown
          ? '<div class="dots-banner warn">⚠️ 该外部动作在执行中遭遇中断或来自旧版在途记录，结果未知。系统已阻止自动重发，请先人工核实目标系统状态。' + (item.error ? "（" + esc(item.error) + "）" : "") + "</div>"
          : "";
        var actions = isPending
          ? '<div class="dots-card-actions">' + sigInput + '<button type="button" class="wings-btn primary small" data-approve-id="' + esc(item.outbox_id) +
            '" data-args-digest="' + esc(item.args_digest) + '">批准并继续</button>' + '<button type="button" class="wings-btn ghost small" data-reject-id="' + esc(item.outbox_id) + '">拒绝</button></div>'
          : '<div class="dots-kv"><span>阶段：' + esc(phaseLabels[phase] || phase) + " (" + esc(item.status) + ")</span></div>";
        return ('<article class="dots-card' + (item.tainted_context ? " tainted-card" : "") + '" data-outbox-id="' +
          esc(item.outbox_id) + '" data-execution-phase="' + esc(phase) + '">' + '<div class="dots-card-head"><strong>' +
          esc(item.tool_name) + '</strong><span class="dots-pill ' + risk.tone + '">' + esc(risk.label) + "</span></div>" +
          '<div class="dots-badges">' + taintBanner + '<span class="dots-pill ' + phaseTone + '">' +
          esc(phaseLabels[phase] || phase) + "</span></div>" + unknownBanner + '<div class="dots-kv mono">' + "<span>outbox: " +
          esc(item.outbox_id) + "</span>" + "<span>digest: " + esc(String(item.args_digest || "").slice(0, 24)) + "</span>" +
          "</div>" + sigSubjectRow + '<pre class="dots-pre">' + esc(JSON.stringify(item.arguments_preview || {}, null, 2)) + "</pre>" + actions + "</article>"); }).join(""); }
  function renderMemorySuggestions(memories, promotionCandidates) { var pending = (Array.isArray(memories) ? memories : []).filter(function (m) {
      return !m.verified && !m.tainted && m.layer === "procedural"; });
    var promos = (Array.isArray(promotionCandidates) ? promotionCandidates : []).filter(function (p) { return !p.pinned && !p.tainted; });
    if (!pending.length && !promos.length) return "";
    var rows = [];
    pending.forEach(function (item) { rows.push('<div class="wings-auto-mem-row">' + '<span><span class="dots-pill warn">待你确认</span> <strong>' + esc(layerLabel(item.layer)) + "</strong> · " +
          esc(item.content || "") + "</span>" + '<div class="wings-auto-mem-actions">' + '<button type="button" class="wings-btn primary small" data-mem-confirm="' + esc(item.memory_id) +
          '" data-mem-pin-on-confirm="true">✓ 确认并固定</button>' + '<button type="button" class="wings-btn ghost small" data-mem-delete="' + esc(item.memory_id) + '">忽略</button>' + "</div></div>"); });
    promos.forEach(function (item) { var tm = temperatureMeta(item.temperature);
      rows.push('<div class="wings-auto-mem-row">' + '<span><span class="dots-pill hot">高频升温 · T=' + esc(tm.text) + " · 命中 " + esc(item.access_count || 0) + " 次</span> " + esc(item.content || "") + "</span>" +
          '<div class="wings-auto-mem-actions">' + '<button type="button" class="wings-btn primary small" data-mem-promote-pin="' + esc(item.memory_id) + '">🔥 升格为核心底色</button>' + "</div></div>"); });
    return ('<div class="wings-panel-head">' + "<strong>✨ 自动整理建议（" + esc(rows.length) + " 项）</strong>" +
      '<span class="wings-sub">对话中自动识别的习惯提案，或反复命中的高频偏好</span>' + "</div>" + '<div class="wings-auto-mem-list">' + rows.join("") + "</div>"); }
  function renderMemoryCards(memories) { if (!Array.isArray(memories) || memories.length === 0) { return '<div class="dots-empty">当前筛选条件下暂无记忆条目。</div>'; }
    return memories.map(function (mem) { var tm = temperatureMeta(mem.temperature);
        var pinTag = mem.pinned ? '<span class="dots-pill hot">钉选底色</span>' : "";
        var verTag = mem.verified
          ? '<span class="dots-pill ok">已确认</span>'
          : '<span class="dots-pill warn">待确认</span>';
        var taintTag = mem.tainted ? '<span class="dots-pill bad">TAINTED</span>' : "";
        var confirmBtn = !mem.verified
          ? '<button type="button" class="wings-btn primary small" data-mem-confirm="' + esc(mem.memory_id) + '">确认激活</button>'
          : "";
        return ('<article class="dots-card" data-memory-id="' + esc(mem.memory_id) + '">' + '<div class="dots-card-head"><strong>' + esc(mem.memory_key || mem.layer) + '</strong><span class="dots-pill ' +
          tm.band + '">T=' + esc(tm.text) + " · " + esc(tm.label) + "</span></div>" + '<div class="dots-temp-bar"><div class="dots-temp-fill ' + tm.band + '" style="width:' + tm.pct + '%"></div></div>' +
          '<div class="dots-badges">' + '<span class="dots-pill">' + esc(layerLabel(mem.layer)) + "</span>" +
          '<span class="dots-pill">命中 ' + esc(mem.access_count || 0) + "</span>" + verTag + pinTag + taintTag + "</div>" +
          '<div class="dots-event-body">' + esc(mem.content) + "</div>" + '<div class="dots-card-actions">' + confirmBtn + (mem.tainted
            ? ""
            : '<button type="button" class="wings-btn ghost small" data-mem-reinforce="' + esc(mem.memory_id) + '">升温</button>') + '<button type="button" class="wings-btn ghost small" data-mem-evolve-open="' +
          esc(mem.memory_id) + '">演化更新</button>' + '<button type="button" class="wings-btn ghost small" data-mem-delete="' +
          esc(mem.memory_id) + '">遗忘</button>' + "</div>" + '<div class="wings-evolve-box" hidden>' + '<textarea rows="2" class="wings-evolve-input" placeholder="输入更新后的记忆内容（旧版本自动降温归档）...">' + esc(mem.content) +
          "</textarea>" + '<div class="dots-card-actions">' + '<button type="button" class="wings-btn primary small" data-mem-evolve-save="' + esc(mem.memory_id) +
          '">保存演化</button>' + '<button type="button" class="wings-btn ghost small" data-mem-evolve-cancel="' + esc(mem.memory_id) + '">取消</button>' + "</div></div></article>"); }).join(""); }
  function renderProgressCard(detail) { if (!detail || !detail.mission) { return '<div class="dots-empty">尚未选中会话。</div>'; }
    var m = detail.mission;
    var p = detail.latest_progress;
    var parts = ['<article class="dots-card"><div class="dots-card-head"><strong>冻结约束与会话链</strong>' +
        '<span class="dots-pill accent">v' + esc(m.constraints_version) + "</span></div>" + '<div class="dots-kv mono">' +
        "<span>digest: " + esc(String(m.constraints_digest || "").slice(0, 24)) + "</span>" + "<span>tokens_today: " +
        esc(m.tokens_used_today) + " / " + esc(m.daily_token_limit || "∞") + "</span>" + "<span>sessions: " + esc((detail.sessions || []).length) + "</span></div></article>",];
    if (p) { parts.push('<article class="dots-card"><div class="dots-card-head"><strong>最新 ProgressArtifact</strong></div>' +
          '<div class="dots-kv"><strong>已完成（禁止重做）：</strong>' + esc((p.completed_items || []).join("；") || "无") + "</div>" +
          '<div class="dots-kv"><strong>待办：</strong>' + esc((p.pending_items || []).join("；") || "无") + "</div>" +
          '<div class="dots-kv"><strong>已验证事实：</strong>' + esc((p.verified_facts || []).join("；") || "无") + "</div>" +
          '<div class="dots-kv"><strong>阻塞项：</strong>' + esc((p.open_blockers || []).join("；") || "无") + "</div></article>"); }
    return parts.join(""); }
  function renderChannels(payload) { var list = (payload && payload.channels) || [];
    if (!list.length) return '<div class="dots-empty">未注册通知通道。</div>';
    return list.map(function (ch) { return ('<article class="dots-card"><div class="dots-card-head"><strong>' + esc(ch.name) +
          '</strong><span class="dots-pill ' + (ch.enabled ? "ok" : "neutral") + '">' + (ch.enabled ? "已启用" : "未启用") + "</span></div></article>"); }).join(""); }
  function renderConnectors(payload) { var list = (payload && payload.connectors) || [];
    if (!list.length) { return '<div class="dots-empty">尚未登记外部连接器，当前处于本地隔离模式。</div>'; }
    var storageLabels = { keychain: "🔑 系统钥匙串", session_memory: "🧠 内存会话", env: "🌿 环境变量", unconfigured: "⚠️ 待配置凭据" };
    return list.map(function (c) { var domains = (c.allowed_domains || []).join(", ") || "仅本地";
        var tools = (c.allowed_tools || []).join(", ") || "无";
        var ready = Boolean(c.available || c.credential_present);
        var stLbl = storageLabels[c.storage] || (ready ? "凭据就绪" : "未配置凭据");
        return ('<article class="dots-card"><div class="dots-card-head"><strong>' + esc(c.name || c.connector_id) + ' <span class="mono wings-sub">(' + esc(c.connector_id) + ')</span></strong><span class="dots-pill ' + (ready ? "ok" : "warn") + '">' +
          esc(stLbl) + '</span></div><div class="dots-kv">' + "<span>工具作用域：" + esc(tools) + "</span><span>域名白名单：" + esc(domains) + "</span>" +
          (c.secret_env ? "<span>环境变量：" + esc(c.secret_env) + "</span>" : "") + '</div>' +
          (c.managed ? '<div class="dots-card-actions"><button type="button" class="wings-btn danger-soft small" data-conn-delete="' + esc(c.connector_id) + '">移除</button></div>' : "") + "</article>"); }).join(""); }
  function renderMcpServers(payload) { var list = (payload && payload.servers) || [];
    if (!list.length) { return '<div class="dots-empty">尚未接入 MCP 服务器；点击右上角「+ 接入 MCP」即可零 SDK 接入。</div>'; }
    var riskLabels = { read_only: "L0 只读", reversible_local: "L1 可逆本地", external_mutating: "L2 外部变更", privileged_irreversible: "L3 高危审批" };
    return list.map(function (s) {
      var target = s.transport === "http" ? (s.url || "") : ((s.command || []).join(" "));
      var toolsHtml = (s.tools || []).length
        ? '<div class="dots-badges">' + s.tools.slice(0, 12).map(function (t) { return '<span class="dots-pill neutral mono" title="' + esc(t.description || "") + '">' + esc(t.registered_name) + " · " + esc(riskLabels[t.risk_level] || t.risk_level) + "</span>"; }).join("") + "</div>"
        : '<div class="wings-sub">尚未探测工具，点击下方「🔎 探测工具」发现并缓存能力。</div>';
      return ('<article class="dots-card"><div class="dots-card-head"><strong>🔌 ' + esc(s.name || s.server_id) + ' <span class="mono wings-sub">(' + esc(s.server_id) + ')</span></strong><div class="dots-badges"><span class="dots-pill ' +
        (s.enabled ? "ok" : "neutral") + '">' + (s.enabled ? "已启用" : "已停用") + '</span><span class="dots-pill accent">' + esc(riskLabels[s.default_risk] || s.default_risk) + "</span>" +
        (s.tainted_output ? '<span class="dots-pill warn">☣️ 强制污点</span>' : "") + '</div></div><div class="dots-kv"><span>协议：' + esc(String(s.transport || "").toUpperCase()) + '</span><span class="mono">' + esc(target) + "</span>" +
        (s.connector_id ? "<span>金库绑定：" + esc(s.connector_id) + "</span>" : "") + "</div>" +
        (s.last_error ? '<div class="dots-pill bad">最近探测异常：' + esc(s.last_error) + "</div>" : "") + toolsHtml +
        '<div class="dots-card-actions"><button type="button" class="wings-btn primary small" data-mcp-probe="' + esc(s.server_id) + '">🔎 探测工具</button><button type="button" class="wings-btn ghost small" data-mcp-toggle="' +
        esc(s.server_id) + '" data-next-enabled="' + (s.enabled ? "false" : "true") + '">' + (s.enabled ? "停用" : "启用") +
        '</button><button type="button" class="wings-btn danger-soft small" data-mcp-delete="' + esc(s.server_id) + '">删除</button></div></article>');
    }).join(""); }
  function renderRecipesList(recipes) { var list = Array.isArray(recipes) ? recipes : [];
    if (!list.length) { return '<div class="dots-empty">暂无可用配方。</div>'; }
    return list.map(function (r) {
      var stepLine = (r.steps || []).map(function (s, idx) { return (idx + 1) + ". " + s.title; }).join(" → ");
      var capsText = (r.enabled_capabilities || []).join(", ");
      return ('<article class="dots-card" data-recipe-id="' + esc(r.recipe_id) + '"><div class="dots-card-head"><strong>🧩 ' + esc(r.name) + '</strong><span class="dots-pill ' +
        (r.builtin ? "accent" : "neutral") + '">' + (r.builtin ? "内置配方" : "自定义") + '</span></div><div class="wings-sub">' + esc(r.description || "") + '</div><div class="dots-kv"><span>步骤：' +
        esc(stepLine) + '</span></div><div class="dots-kv"><span>权限：' + esc(capsText) + "</span>" +
        (r.output_path ? '<span class="mono">产物：' + esc(r.output_path) + "</span>" : "") + '</div><div class="dots-card-actions"><button type="button" class="wings-btn primary small" data-recipe-run="' +
        esc(r.recipe_id) + '">▶ 立即运行</button><button type="button" class="wings-btn ghost small" data-recipe-schedule="' + esc(r.recipe_id) + '">⏰ 绑定为跟进规则</button>' +
        (!r.builtin ? '<button type="button" class="wings-btn danger-soft small" data-recipe-delete="' + esc(r.recipe_id) + '">删除</button>' : "") + "</div></article>");
    }).join(""); }
  function humanizeSchedule(kind, spec) { var k = String(kind || "");
    var raw = String(spec || "").trim();
    if (k === "cron") { if (raw === "0 9 * * 1-5") return "每个工作日 09:00";
      if (raw === "0 17 * * 5") return "每周五 17:00";
      if (raw === "0 9 * * *") return "每天早上 09:00";
      return "按日历定时（" + raw + "）"; }
    if (k === "interval") { if (raw === "1h") return "每小时巡检";
      if (raw === "30m") return "每 30 分钟巡检";
      return "每 " + raw + " 自动巡检"; }
    if (k === "file_watch") return "文件夹更新时自动提醒";
    if (k === "webhook") return "收到外部通知时触发";
    return raw || k || "定时助手"; }
  function renderTriggersList(triggers) { if (!Array.isArray(triggers) || !triggers.length) { return '<div class="dots-empty">还没有开启定时跟进，上方点一张卡片即可快速启用。</div>'; }
    return triggers.map(function (t) { var plan = t.plan || {};
        var lastRun = t.last_run || null;
        var kindBadge = { cron: "☀️ 定时计划", interval: "🫧 周期巡检", file_watch: "📂 目录守望", webhook: "🔔 外部联动", }[t.kind] || "📌 跟进助手";
        var titleText = plan.name
          ? plan.name + " · " + humanizeSchedule(t.kind, t.schedule_or_pattern)
          : humanizeSchedule(t.kind, t.schedule_or_pattern);
        var tzText = t.timezone || plan.timezone || "local";
        var receiptHtml = "";
        if (lastRun) { var gradeCode = String(lastRun.delivery_grade || "").toUpperCase();
          var execStatus = String(lastRun.execution_status || "").toUpperCase();
          var gradeZhMap = { VERIFIED: "文件与来源已核验", GENERATED: "已生成", EXECUTED: "已执行", REPLIED: "已回复", NEEDS_CONFIRMATION: "待确认", PARTIAL: "部分完成", };
          var gradeZh = gradeZhMap[gradeCode] || "";
          var runTone = "neutral";
          var runLabel = "执行中";
          if (lastRun.status === "FAILED" || execStatus === "FAILED") { runTone = "bad";
            runLabel = "执行失败" + (lastRun.error ? "（" + lastRun.error + "）" : ""); } else if (lastRun.status === "RECONCILE_REQUIRED" || execStatus === "INTERRUPTED") { runTone = "warn";
            runLabel = "中断待核对" + (gradeCode ? " · " + gradeCode : ""); } else if (lastRun.status === "DISPATCHED") { runTone = "neutral";
            runLabel = "执行中"; } else if (gradeCode === "PARTIAL" || lastRun.status === "PARTIAL") { runTone = "warn";
            runLabel = "部分完成 · PARTIAL"; } else if (gradeCode === "NEEDS_CONFIRMATION" || lastRun.status === "NEEDS_CONFIRMATION") { runTone = "warn";
            runLabel = "待确认 · NEEDS_CONFIRMATION"; } else if (lastRun.status === "SUCCEEDED") { runTone = "ok";
            runLabel = gradeZh ? gradeZh + " · " + gradeCode : "已完成"; }
          receiptHtml = '<div class="dots-kv"><span class="dots-pill ' + runTone + '">' + esc(runLabel) + "</span>" + (execStatus ? "<span>执行：" + esc(execStatus) + "</span>" : "") +
            (Array.isArray(lastRun.output_paths) && lastRun.output_paths.length
              ? "<span>产物：" + esc(lastRun.output_paths.join("、")) + "</span>"
              : "") + "</div>"; }
        var webhookHtml = "";
        var webhookActions = "";
        if (t.kind === "webhook") {
          var whPath = t.webhook_path || ("/api/dots/triggers/" + encodeURIComponent(t.trigger_id) + "/webhook");
          var hasSec = Boolean(t.webhook_secret_configured);
          webhookHtml = '<div class="dots-kv"><span class="mono">POST ' + esc(whPath) + "</span>" + (hasSec ? '<span class="dots-pill ok">🔐 已启用签名校验</span>' : '<span class="dots-pill warn">无独立签名密钥</span>') + "</div>";
          webhookActions = '<button type="button" class="wings-btn ghost small" data-webhook-copy="' + esc(whPath) + '">📋 复制地址</button>' + (!hasSec ? '<button type="button" class="wings-btn ghost small" data-webhook-test="' + esc(t.trigger_id) + '">⚡ 测试点火</button>' : "");
        }
        return ('<article class="dots-card" data-trigger-id="' + esc(t.trigger_id) + '" data-template-id="' + esc(plan.template_id || "custom") + '">' + '<div class="dots-card-head"><strong>' + esc(titleText) +
          '</strong><span class="dots-pill ' + (t.enabled ? "ok" : "neutral") + '">' + (t.enabled ? "运行中" : "已暂停") +
          "</span></div>" + '<div class="dots-kv"><span>' + esc(kindBadge) + "</span><span>时区：" + esc(tzText) +
          "</span><span>今日已执行 " + esc(t.fires_today || 0) + " / " + esc(t.max_fires_per_day || 24) + " 次</span></div>" + webhookHtml + (plan.task_goal || plan.output_path
            ? '<div class="dots-kv">' + (plan.task_goal ? "<span>目标：" + esc(plan.task_goal) + "</span>" : "") + (plan.output_path ? "<span>输出：" + esc(plan.output_path) + "</span>" : "") + "</div>"
            : "") + receiptHtml + '<div class="dots-card-actions">' + webhookActions + '<button type="button" class="wings-btn ghost small" data-trigger-toggle="' + esc(t.trigger_id) +
          '" data-next-enabled="' + (t.enabled ? "false" : "true") + '">' + (t.enabled ? "暂停一下" : "重新开启") + "</button></div></article>"); }).join(""); }
  function renderBriefKpis(digest) { if (!digest) return '<div class="dots-empty">暂无简报数据。</div>';
    var bands = digest.memory_bands || {};
    var memStr = "🔥" + (bands.hot || 0) + " / 🌤️" + (bands.warm || 0) + " / ❄️" + (bands.cold || 0);
    var cards = [{ label: "受管会话总数", value: String(digest.missions_total || 0), sub: "今日推进 " + (digest.sessions_today || 0) + " 轮" },
      { label: "待人工签批", value: String(digest.approvals_pending || 0), sub: "已拒绝 " + (digest.approvals_rejected || 0) + " 项" }, { label: "热力学记忆分布", value: memStr, sub: "HOT / WARM / COLD" }, { label: "全局急停与消耗",
        value: digest.kill_switch_active ? "已冻结" : "正常", sub: "今日 Token " + (digest.tokens_used_today || 0), },];
    return cards.map(function (c) { return ('<article class="wings-kpi-card"><div class="wings-kpi-label">' + esc(c.label) +
          '</div><div class="wings-kpi-val">' + esc(c.value) + '</div><div class="wings-sub">' + esc(c.sub) + "</div></article>"); }).join(""); }
  function renderWorkBriefKpis(brief) { if (!brief || !brief.summary) return '<div class="dots-empty">暂无今日工作数据。</div>';
    var s = brief.summary;
    var cards = [{ label: "最新生成草稿", value: String(s.recent_drafts_count || 0), sub: "点开直接对照原文出处" }, { label: "待你决定事项", value: String(s.pending_decisions_count || 0), sub: "敏感签批、冲突与阻塞" },
      { label: "缺证据 / 待核验", value: String(s.evidence_gaps_count || 0), sub: "缺来源、过期引用或未明确" }, { label: "授权只读素材", value: String(s.changed_sources_count || 0), sub: "sources/ 与授权笔记目录" },];
    return cards.map(function (c) { return ('<article class="wings-kpi-card"><div class="wings-kpi-label">' + esc(c.label) +
          '</div><div class="wings-kpi-val">' + esc(c.value) + '</div><div class="wings-sub">' + esc(c.sub) + "</div></article>"); }).join(""); }
  function renderWorkBriefDrafts(drafts) { if (!Array.isArray(drafts) || !drafts.length) { return '<div class="dots-empty">还没有草稿产物；在「💬 对话」上传资料并生成草稿后会显示在这里。</div>'; }
    return drafts.map(function (d) { var evaluated = d.evaluated !== false && d.coverage_ratio !== null && d.coverage_ratio !== undefined;
        var pct = evaluated ? Math.round(Number(d.coverage_ratio) * 100) : null;
        var hasCiteIssues = Boolean(d.broken_citations_count || d.stale_citations_count || d.missing_heading_citations_count);
        var tone = !evaluated ? "neutral" : pct >= 80 && !hasCiteIssues ? "ok" : "warn";
        var covText = !evaluated
          ? "出处覆盖：未评估"
          : "出处覆盖 " + pct + "%（有效 " + (d.cited_claims || 0) + " 项" + (d.stale_citations_count ? " · 过期 " + d.stale_citations_count : "") +
            (d.missing_heading_citations_count ? " · 小节失配 " + d.missing_heading_citations_count : "") + "）";
        return ('<article class="dots-card wings-brief-item">' + '<div class="dots-card-head"><strong>📝 ' + esc(d.path) +
          '</strong><div class="dots-badges"><span class="dots-pill ' + tone + '">' + esc(covText) + '</span><span class="dots-pill neutral" title="机器仅核验源文件版本与小节命中，事实正确性仍需人工确认">待人核对</span></div></div>' +
          '<div class="dots-kv"><span>所属会话：' + esc(d.mission_title || d.mission_id) + "</span><span>更新：" + esc(String(d.modified_at || "").replace("T", " ").replace("Z", "")) + "</span></div>" +
          '<div class="dots-card-actions">' + '<button type="button" class="wings-btn ghost small" data-brief-open-mission="' +
          esc(d.mission_id) + '" data-brief-open-file="' + esc(d.path) + '">打开草稿预览</button>' + (safeObsidianUri(d.obsidian_uri)
            ? '<a class="wings-btn ghost small" href="' + esc(safeObsidianUri(d.obsidian_uri)) + '">Obsidian ↗</a>'
            : "") + "</div></article>"); }).join(""); }
  function renderWorkBriefDecisions(decisions) { if (!Array.isArray(decisions) || !decisions.length) { return '<div class="dots-empty">当前没有待你拍板的签批、冲突或阻塞。</div>'; }
    return decisions.map(function (item) { var tone = item.kind === "approval" ? "bad" : "warn";
        var badge = item.kind === "approval" ? "待签批" : item.kind === "conflict" ? "信息冲突" : "任务阻塞";
        return ('<article class="dots-card wings-brief-item">' + '<div class="dots-card-head"><strong>' +
          esc(item.title || "") + '</strong><span class="dots-pill ' + tone + '">' + esc(badge) + "</span></div>" +
          '<div class="dots-kv">' + esc(item.detail || "") + "</div>" + '<div class="dots-card-actions">' +
          '<button type="button" class="wings-btn ghost small" data-brief-open-mission="' + esc(item.mission_id) + '" data-brief-open-file="' + esc(item.draft_path || "") + '" data-brief-open-tab="' +
          (item.kind === "approval" ? "approvals" : "artifacts") + '">去处理 →</button></div></article>'); }).join(""); }
  function renderWorkBriefGaps(gaps) { if (!Array.isArray(gaps) || !gaps.length) { return '<div class="dots-empty">已检查草稿中暂未发现缺出处、失效引用或未明确项。</div>'; }
    return gaps.map(function (g) { var tone = g.kind === "broken_citation" || g.kind === "stale_citation" ? "bad" : "warn";
        var syncBtn = g.kind === "stale_citation" && g.source_path
          ? '<button type="button" class="wings-btn primary small" data-brief-sync-mission="' + esc(g.mission_id) + '" data-brief-sync-draft="' + esc(g.draft_path || "") +
            '" data-brief-sync-source="' + esc(g.source_path) + '" data-brief-sync-heading="' + esc(g.heading || "") + '" data-brief-sync-hash="' + esc(g.expected_hash || "") +
            '">✨ 按最新原文一键同步</button>'
          : "";
        return ('<article class="dots-card wings-brief-item">' + '<div class="dots-card-head"><strong>' +
          esc(g.draft_path || "") + (g.line ? " · L" + esc(g.line) : "") + '</strong><span class="dots-pill ' + tone + '">' +
          esc(g.reason || "待核验") + "</span></div>" + '<div class="dots-kv">' + esc(g.text || "") + "</div>" +
          '<div class="dots-card-actions">' + syncBtn + '<button type="button" class="wings-btn ghost small" data-brief-open-mission="' +
          esc(g.mission_id) + '" data-brief-open-file="' + esc(g.draft_path || "") + '">定位草稿核对</button></div></article>'); }).join(""); }
  function renderWorkBriefSources(sources) { if (!Array.isArray(sources) || !sources.length) { return '<div class="dots-empty">暂无已挂载的只读素材；在对话框点「📎 添素材」或直接拖拽文件即可入库。</div>'; }
    return sources.map(function (s) { return ('<article class="dots-card wings-brief-item">' + '<div class="dots-card-head"><strong>🔒 ' + esc(s.path || "") + '</strong><span class="dots-pill ' +
          (s.changed_today ? "accent" : "neutral") + '">@' + esc(s.short_hash || "") + (s.changed_today ? " · 今日变动" : "") +
          "</span></div>" + '<div class="dots-kv"><span>会话：' + esc(s.mission_title || s.mission_id) + "</span><span>未完待办：" +
          esc(s.open_tasks_count || 0) + " 条</span></div>" + '<div class="dots-card-actions">' + '<button type="button" class="wings-btn ghost small" data-brief-open-mission="' + esc(s.mission_id) +
          '" data-brief-open-file="' + esc(s.path) + '">查看原文</button>' + (safeObsidianUri(s.obsidian_uri)
            ? '<a class="wings-btn ghost small" href="' + esc(safeObsidianUri(s.obsidian_uri)) + '">Obsidian ↗</a>'
            : "") + "</div></article>"); }).join(""); }
  function safeObsidianUri(raw) { var s = String(raw || "").trim();
    return /^obsidian:\/\/open\?/i.test(s) ? s : ""; }
  var TASK_CARD_PROGRESS_TYPES = { session_started: true, turn_started: true, context_compacted: true,
    output_budget_expanded: true, tool_called: true, tool_result: true, approved_tool_executed: true, approval_parked: true, approval_approved: true, approval_rejected: true, trigger_fired: true, };
  function isNearBottom(metrics, threshold) { var lim = typeof threshold === "number" ? threshold : 64;
    if (!metrics) return true;
    var top = Number(metrics.scrollTop || 0);
    var ch = Number(metrics.clientHeight || 0);
    var sh = Number(metrics.scrollHeight || 0);
    return sh - (top + ch) <= lim; }
  function shortFileBase(path) { var s = String(path || "").trim();
    if (!s) return "";
    var parts = s.split("/");
    return parts[parts.length - 1] || s; }
  function extractPathHintFromPayload(p) { if (!p || typeof p !== "object") return "";
    if (p.path) return String(p.path);
    if (p.arguments && p.arguments.path) return String(p.arguments.path);
    if (p.arguments_preview && p.arguments_preview.path) return String(p.arguments_preview.path);
    var prev = String(p.output_preview || "");
    var m = prev.match(/"path"\s*:\s*"([^"]+)"/);
    return m ? m[1] : ""; }
  function startingHeadlineForRole(role) { if (role === "notes") return "正在整理会议纪要…";
    if (role === "report") return "正在汇总汇报材料…";
    if (role === "coder") return "正在分析任务与代码…";
    return "正在处理本轮请求…"; }
  function summarizeTaskRun(events, opts) { var role = (opts && opts.role) || "general";
    var list = Array.isArray(events) ? events : [];
    var phase = "starting";
    var headline = startingHeadlineForRole(role);
    var readFiles = [];
    var writtenFiles = [];
    var callPaths = {};
    var steps = [];
    var tainted = false;
    var lastSeq = 0;
    var errorDetail = "";
    var awaitingTool = "";
    function pushUnique(arr, val) { var clean = String(val || "").trim();
      if (clean && arr.indexOf(clean) === -1) arr.push(clean); }
    list.forEach(function (evt) { if (!evt) return;
      var type = evt.type || "";
      var p = evt.payload || evt;
      var seq = Number(evt.seq || p.seq || 0);
      if (seq > lastSeq) lastSeq = seq;
      if (p.tainted) tainted = true;
      if (type === "session_started") { if (phase === "starting") phase = "working";
        steps.push({ seq: seq, label: p.resumed_context
            ? "承接前文继续推进（" + (p.history_messages || 0) + " 条上下文）"
            : "开始本轮会话", }); } else if (type === "turn_started") { if (phase === "starting") phase = "working";
        var est = Number(p.estimated_input_tokens || 0);
        steps.push({ seq: seq, label: "第 " + (p.turn || 1) + " 轮推理" + (est > 0 ? " · ~" + est + " tokens" : ""), }); } else if (type === "context_compacted") { steps.push({ seq: seq,
          label: "上下文整理 Stage " + (p.compaction_stage || 1) + "（钉住 " + (p.evidence_count || 0) + " 条证据）", }); } else if (type === "output_budget_expanded") { headline = "内容较长，已自动扩容输出继续生成…";
        steps.push({ seq: seq, label: "输出预算扩容 " + (p.previous_max_tokens || "") + " → " + (p.next_max_tokens || ""), }); } else if (type === "tool_called") { phase = "working";
        var tname = String(p.tool_name || "");
        var pathHint = extractPathHintFromPayload(p);
        if (p.call_id && pathHint) callPaths[p.call_id] = pathHint;
        if (tname === "fs_read" || tname === "source_search") { headline = pathHint ? "正在读取 " + shortFileBase(pathHint) + "…" : "正在检索只读素材…"; } else if (tname === "fs_write") {
          headline = pathHint ? "正在写入 " + shortFileBase(pathHint) + "…" : "正在保存草稿…"; } else if (tname === "web_fetch" || tname === "browser_browse") { headline = "正在查阅外部资料…";
        } else if (tname === "memory_recall") { headline = "正在查阅你的工作习惯…"; } else if (tname) { headline = "正在执行 " + tname + "…"; }
        steps.push({ seq: seq, label: "调用 " + (tname || "工具") + (pathHint ? " · " + pathHint : "") });
      } else if (type === "tool_result" || type === "approved_tool_executed") { var rname = String(p.tool_name || "");
        var ok = p.ok !== false;
        var rpath = extractPathHintFromPayload(p) || (p.call_id && callPaths[p.call_id]) || "";
        if (ok) { if (rname === "fs_read" || rname === "source_search" || rname === "fs_list") { if (rpath) pushUnique(readFiles, rpath);
            if (readFiles.length === 1) { headline = "已读取 " + shortFileBase(readFiles[0]); } else if (readFiles.length > 1) {
              headline = "已读取 " + shortFileBase(readFiles[0]) + " 等 " + readFiles.length + " 份资料"; } else { headline = "已查阅素材资料"; } } else if (rname === "fs_write") { if (rpath) pushUnique(writtenFiles, rpath);
            headline = writtenFiles.length
              ? "草稿已保存 · " + shortFileBase(writtenFiles[writtenFiles.length - 1])
              : "草稿已保存"; } else if (type === "approved_tool_executed") { headline = "已执行签批动作 · " + rname; } }
        steps.push({ seq: seq, label: (ok ? "✓ " : "⚠️ ") + (rname || "工具") + (rpath ? " · " + rpath : "") +
            (!ok && p.error ? "（" + String(p.error).slice(0, 60) + "）" : ""), }); } else if (type === "approval_parked") { phase = "awaiting_approval";
        awaitingTool = String(p.tool_name || "敏感动作");
        headline = "等你确认 · 查看动作（" + awaitingTool + "）";
        steps.push({ seq: seq, label: "🛡️ 审批停靠 · " + awaitingTool }); } else if (type === "approval_approved") { phase = "working";
        headline = "已批准放行，继续执行…";
        steps.push({ seq: seq, label: "✅ 已批准 · " + (p.tool_name || "") }); } else if (type === "approval_rejected") { phase = "paused";
        headline = "已拒绝动作 · " + (p.tool_name || "");
        steps.push({ seq: seq, label: "⛔ 已拒绝 · " + (p.tool_name || "") }); } else if (type === "session_finished") { var finStatus = String(p.status || "COMPLETED");
        if (Array.isArray(p.artifacts_written)) { p.artifacts_written.forEach(function (fp) { pushUnique(writtenFiles, fp); }); }
        if (finStatus === "FAILED" || finStatus === "PARTIAL_FAILURE") { phase = "failed";
          errorDetail = String(p.stop_reason || "执行失败");
          headline = writtenFiles.length
            ? "未完成 · 已保留草稿 " + shortFileBase(writtenFiles[writtenFiles.length - 1])
            : "未完成 · " + errorDetail; } else if (finStatus === "AWAITING_APPROVAL") { phase = "awaiting_approval";
          headline = awaitingTool ? "等你确认 · 查看动作（" + awaitingTool + "）" : "等你确认 · 查看动作"; } else if (finStatus === "PAUSED") { phase = "paused";
          headline = "已暂停 · " + String(p.stop_reason || "可继续推进"); } else { phase = "completed";
          if (writtenFiles.length) { headline = "草稿已保存 · " + shortFileBase(writtenFiles[writtenFiles.length - 1]); } else if (readFiles.length === 1) { headline = "已完成 · 已读取 " + shortFileBase(readFiles[0]);
          } else if (readFiles.length > 1) { headline = "已完成 · 已读取 " + readFiles.length + " 份资料"; } else { headline = "已完成处理"; } } } else if (type === "session_failed") { phase = "failed";
        errorDetail = String(p.error || "执行中断");
        headline = writtenFiles.length
          ? "未完成 · 已保留草稿 " + shortFileBase(writtenFiles[writtenFiles.length - 1])
          : "未完成 · " + errorDetail.slice(0, 60);
        steps.push({ seq: seq, label: "❌ 失败：" + errorDetail.slice(0, 80) }); } else if (type === "mission_reopened") { steps.push({ seq: seq, label: "↩️ 承接前文继续对话" }); } else if (type === "mission_created") {
        steps.push({ seq: seq, label: "会话已创建" }); } else if (type === "trigger_fired") { steps.push({ seq: seq, label: "⚡ 触发器唤醒 · " + (p.kind || "") }); } });
    var isDeliverable = Boolean(phase === "completed" && writtenFiles.length > 0);
    var primaryArtifact = writtenFiles.length ? writtenFiles[writtenFiles.length - 1] : "";
    return { phase: phase, headline: headline, readFiles: readFiles, writtenFiles: writtenFiles, primaryArtifact: primaryArtifact, isDeliverable: isDeliverable, steps: steps, tainted: tainted, lastSeq: lastSeq,
      errorDetail: errorDetail, awaitingTool: awaitingTool, }; }
  function computeNavIndicatorRect(activeRect, containerRect) { if (!activeRect || !containerRect) return null;
    var top = Math.max(0, Number(activeRect.top || 0) - Number(containerRect.top || 0));
    var left = Math.max(0, Number(activeRect.left || 0) - Number(containerRect.left || 0));
    var width = Math.max(0, Number(activeRect.width || 0));
    var height = Math.max(0, Number(activeRect.height || 0));
    return { top: top, left: left, width: width, height: height }; }
  function renderTaskCardInner(summary, opts) { var animateStatus = Boolean(opts && opts.animateStatus);
    var keepLogOpen = Boolean(opts && opts.keepLogOpen);
    var sourcesBlock = "";
    if (summary.readFiles && summary.readFiles.length > 1) { sourcesBlock = '<details class="wings-task-sources"><summary>已读取 ' + esc(summary.readFiles.length) + " 份资料（点击展开）</summary><ul>" +
        summary.readFiles.map(function (fp) { return "<li class='mono'>" + esc(fp) + "</li>"; }).join("") + "</ul></details>"; }
    var errBlock = summary.phase === "failed" && summary.errorDetail
        ? '<div class="dots-event-hint">原因：' + esc(summary.errorDetail.slice(0, 220)) + "</div>"
        : "";
    var detailsBlock = summary.steps && summary.steps.length
        ? '<details class="wings-task-details"' + (keepLogOpen ? " open" : "") + "><summary><span>详细执行记录（" +
          esc(summary.steps.length) + " 步）</span>" + (summary.tainted ? '<span class="dots-pill warn">🛡️ 含外部隔离</span>' : "") +
          '</summary><ul class="wings-task-log-list">' + summary.steps.map(function (st) { return ('<li class="wings-task-log-row"><span>' + esc(st.label) + '</span><span class="mono">' +
                (st.seq ? "#" + esc(st.seq) : "") + "</span></li>"); }).join("") + "</ul></details>"
        : "";
    if (summary.isDeliverable && summary.primaryArtifact) { var primary = summary.primaryArtifact;
      var extras = (summary.writtenFiles || []).filter(function (fp) { return fp !== primary; });
      var subText = summary.readFiles && summary.readFiles.length
          ? "基于 " + summary.readFiles.length + " 份只读素材生成"
          : primary;
      var extraRow = extras.length
        ? '<div class="wings-deliverable-extras">' + extras.map(function (fp) { return ('<button type="button" class="wings-btn ghost small" data-open-artifact="' + esc(fp) + '">📄 ' +
                esc(shortFileBase(fp)) + "</button>"); }).join("") + "</div>"
        : "";
      return ('<div class="wings-deliverable-bar">' + '<div class="wings-deliverable-id">' + '<span class="wings-deliverable-badge">✓ 已交付</span>' + '<span class="wings-deliverable-name">📄 ' +
        esc(shortFileBase(primary)) + "</span>" + '<span class="wings-deliverable-sub">' + esc(subText) + "</span>" + "</div>" +
        '<div class="wings-task-actions">' + '<button type="button" class="wings-btn primary small" data-open-artifact="' +
        esc(primary) + '">预览</button>' + '<button type="button" class="wings-btn ghost small" data-revise-artifact="' +
        esc(primary) + '">改稿</button>' + '<button type="button" class="wings-btn ghost small" data-export-artifact="' +
        esc(primary) + '">导出</button>' + "</div></div>" + extraRow + sourcesBlock + detailsBlock); }
    var actions = [];
    if (summary.writtenFiles && summary.writtenFiles.length) { summary.writtenFiles.forEach(function (fp) { actions.push(
          '<button type="button" class="wings-btn ghost small" data-open-artifact="' + esc(fp) + '">📄 打开 ' + esc(shortFileBase(fp)) + "</button>"); }); }
    if (summary.phase === "awaiting_approval") { actions.push('<button type="button" class="wings-btn primary small" data-open-approvals="true">查看动作</button>'); }
    return ('<div class="wings-task-head">' + '<div class="wings-task-status-wrap">' + '<span class="wings-task-dot" aria-hidden="true"></span>' + '<span class="wings-task-headline' +
      (animateStatus ? " is-updating" : "") + '">' + esc(summary.headline) + "</span></div>" +
      (actions.length ? '<div class="wings-task-actions">' + actions.join("") + "</div>" : "") + "</div>" + sourcesBlock + errBlock + detailsBlock); }
  function renderTaskCard(summary, opts) { var liveAttr = opts && opts.live ? ' data-live-task="true"' : "";
    var classes = "wings-task-card phase-" + esc(summary.phase || "working");
    if (summary.isDeliverable) classes += " is-deliverable";
    if (opts && opts.morphFinish && summary.isDeliverable) classes += " is-morph-finish";
    return ('<article class="' + classes + '" data-seq="' + esc(summary.lastSeq || "") + '"' + liveAttr + ">" + renderTaskCardInner(summary, opts) + "</article>"); }
  function groupTimelineItems(events, opts) { var items = [];
    var currentTask = null;
    (Array.isArray(events) ? events : []).forEach(function (evt) { if (!evt) return;
      var t = evt.type || "";
      if (TASK_CARD_PROGRESS_TYPES[t]) { if (!currentTask) { currentTask = { kind: "task", events: [], settled: false };
          items.push(currentTask); }
        currentTask.events.push(evt);
        return; }
      if (t === "session_finished" || t === "session_failed") { if (currentTask) { currentTask.events.push(evt);
          currentTask.settled = true;
          currentTask = null; }
        var p = evt.payload || {};
        var hasVisibleBody = t === "session_failed" || Boolean(String(p.answer || "").trim()) || String(p.status || "") === "FAILED" || String(p.status || "") === "PARTIAL_FAILURE";
        if (hasVisibleBody) { items.push({ kind: "event", event: evt }); }
        return; }
      if (t === "user_message" && currentTask) { currentTask.settled = true;
        currentTask = null; }
      items.push({ kind: "event", event: evt }); });
    return items.map(function (it) { if (it.kind === "task") { return { kind: "task", events: it.events, settled: it.settled, summary: summarizeTaskRun(it.events, opts), }; }
      return it; }); }
  function renderSourceSnippetMeta(snip) { if (!snip) return "";
    var missingHeading = Boolean(snip.heading && snip.heading_found === false);
    var fuzzyHeading = Boolean(snip.heading && snip.heading_found === true && snip.heading_exact === false);
    var verBadge = "";
    if (snip.version_changed) { verBadge = '<span class="dots-pill bad">⚠️ 源文件在引用后已更新（引用 @' + esc(snip.expected_hash || "") +
        " → 当前 @" + esc(snip.short_hash || "") + "）</span>"; } else if (missingHeading) { verBadge = '<span class="dots-pill warn">⚠️ 文件版本一致，未定位到该小节「#' + esc(snip.heading) + "」</span>"; } else {
      verBadge = '<span class="dots-pill ok">✅ 版本一致 @' + esc(snip.short_hash || "") + "</span>"; }
    var headingWarn = "";
    if (missingHeading && snip.version_changed) { headingWarn = '<span class="dots-pill warn">⚠️ 未定位到小节「#' + esc(snip.heading) + "」，已展示文件开头</span>"; } else if (fuzzyHeading) {
      headingWarn = '<span class="dots-pill warn">⚠️ 未精确匹配小节，近似定位到「#' + esc(snip.heading) + "」</span>"; }
    var histBadge = snip.version_changed && snip.historical_version_available
        ? '<span class="dots-pill accent">🕘 已附引用当时归档原文</span>'
        : "";
    return ('<span class="dots-pill">' + esc(snip.path || "") + (snip.heading ? " · #" + esc(snip.heading) : "") + "</span>" +
      '<span class="dots-pill">L' + esc(snip.line_start || 1) + "–L" + esc(snip.line_end || 1) + "</span>" + verBadge + headingWarn + histBadge); }
  function renderSourceSnippetLines(rawText, startLine, highlightTarget) { var lines = String(rawText || "").split("\n");
    var highlightedCount = 0;
    return lines.map(function (line, idx) { var ln = Number(startLine || 1) + idx;
        var shouldPulse = false;
        if (highlightTarget && highlightedCount < 5) { if (idx === 0 || line.trim().length > 0) { shouldPulse = true;
            highlightedCount += 1; } }
        return ('<div class="wings-cite-line' + (shouldPulse ? " is-target-pulse" : "") + '"><span class="wings-cite-ln">' + esc(ln) + "</span><span>" + esc(line || " ") + "</span></div>"); }).join(""); }
  function renderSourceSnippetBody(snip) { if (!snip) return "";
    var canHighlightCurrent = Boolean(!snip.version_changed && snip.heading && snip.heading_found === true && snip.heading_exact === true);
    if (snip.version_changed && snip.historical_version_available && snip.historical_snippet) { return ('<div class="wings-cite-section-label">🕘 引用当时归档原文（@' + esc(snip.expected_hash || "") + "）</div>" +
        renderSourceSnippetLines(snip.historical_snippet, 1, false) + '<div class="wings-cite-section-label">📄 当前最新版本（@' +
        esc(snip.short_hash || "") + "）</div>" + renderSourceSnippetLines(snip.snippet || "", snip.line_start || 1, false)); }
    return renderSourceSnippetLines(snip.snippet || "", snip.line_start || 1, canHighlightCurrent); }
  function renderWorkspaceFiles(files, activePath) { if (!Array.isArray(files) || !files.length) { return '<div class="dots-empty">当前工作区暂无产出文件。</div>'; }
    return files.map(function (f) { var icon = f.is_markdown ? "📝" : "📄";
        var act = f.path === activePath ? " active" : "";
        return ('<button type="button" class="wings-file-item' + act + '" data-ws-file="' + esc(f.path) + '"><span>' + icon +
          " " + esc(f.path) + '</span><span class="wings-sub">' + esc(formatBytes(f.size_bytes)) + "</span></button>"); }).join(""); }
  function renderVerificationReport(rep) { if (!rep) return '<div class="dots-empty">尚未执行独立核验。</div>';
    var checksHtml = (rep.checks || []).map(function (c) { return ('<div class="dots-kv"><span>' + (c.ok ? "✅ " : "❌ ") + esc(c.name) + "：" + esc(c.detail) + "</span></div>"); }).join("");
    return ('<article class="dots-card"><div class="dots-card-head"><strong>核验结论</strong>' + '<span class="dots-pill ' +
      statusTone(rep.status) + '">' + esc(statusLabel(rep.status)) + "</span></div>" + checksHtml + (rep.auto_paused ? '<div class="dots-pill warn">已因漂移自动暂停该会话</div>' : "") + "</article>"); }
  function clampFloatingOrbPos(x, y, vw, vh, orbW, orbH) { var margin = 14;
    var w = Math.max(44, Number(orbW || 118));
    var h = Math.max(32, Number(orbH || 38));
    var maxX = Math.max(margin, Number(vw || 1280) - w - margin);
    var maxY = Math.max(margin, Number(vh || 800) - h - margin);
    var nx = Number(x);
    var ny = Number(y);
    if (!Number.isFinite(nx)) nx = maxX;
    if (!Number.isFinite(ny)) ny = maxY - 82;
    return { x: Math.round(Math.min(maxX, Math.max(margin, nx))), y: Math.round(Math.min(maxY, Math.max(margin, ny))), }; }
  function computeRadarPanelAnchor(orbRect, vw, vh, panelW, panelH) { var gap = 10;
    var margin = 12;
    var pw = Math.min(Number(panelW || 410), Math.max(240, Number(vw || 1280) - margin * 2));
    var ph = Math.min(Number(panelH || 500), Math.max(220, Number(vh || 800) - margin * 2));
    var orb = orbRect || { left: (vw || 1280) - 140, top: (vh || 800) - 140, right: (vw || 1280) - 20, bottom: (vh || 800) - 102 };
    var left = orb.right - pw;
    if (left < margin) left = orb.left;
    left = Math.min(Math.max(margin, left), Math.max(margin, (vw || 1280) - pw - margin));
    var top = orb.top - ph - gap;
    if (top < margin) { top = orb.bottom + gap; }
    top = Math.min(Math.max(margin, top), Math.max(margin, (vh || 800) - ph - margin));
    return { left: Math.round(left), top: Math.round(top) }; }
  function radarSourceLabel(kind) { var map = { local_git: "本地 Git", remote_git: "线上 Git", local_agent: "本机 Agent", dots_mission: "Dae-Wings", };
    return map[kind] || kind || "本地"; }
  function radarStatusMeta(status) { var map = { running: { label: "进行中", tone: "ok" }, attention: { label: "需关注", tone: "warn" }, pending_sync: { label: "待推送", tone: "neutral" },
      completed: { label: "已完成", tone: "ok" }, };
    return map[status] || { label: status || "动态", tone: "neutral" }; }
  function renderRadarItems(items) { if (!items || !items.length) { return '<div class="dots-empty">暂无任务摘要；点上方「⚙️ → 一键发现」授权仓库或 Agent 目录，或点「↻ 扫描」。</div>'; }
    return items.map(function (it) { var meta = radarStatusMeta(it.status);
        var delivs = (it.deliverables || []).slice(0, 6).map(function (d) { return '<span class="wings-radar-deliv-chip">' + esc(d) + "</span>"; }).join("");
        var isMission = it.source_kind === "dots_mission";
        var actionHtml = isMission
          ? '<button type="button" class="wings-btn ghost small" data-radar-open-mission="' + esc(it.ref_id || it.promoted_mission_id) + '">查看对话 →</button>'
          : (it.promoted_mission_id
              ? '<button type="button" class="wings-btn ghost small" data-radar-open-mission="' + esc(it.promoted_mission_id) + '">已转任务 ↗</button>'
              : '<button type="button" class="wings-btn ghost small" data-radar-promote="' + esc(it.item_id) + '">转为任务</button>') + '<button type="button" class="wings-btn ghost small" data-radar-dismiss="' +
            esc(it.item_id) + '">忽略</button>';
        return ('<article class="wings-radar-item status-' + esc(it.status) + '">' + '<div class="wings-radar-item-head">' +
          '<span class="dots-pill ' + esc(meta.tone) + '">' + esc(meta.label) + "</span>" + '<span class="dots-pill neutral">' +
          esc(radarSourceLabel(it.source_kind)) + " · " + esc(it.source_label || "") + "</span></div>" + '<div class="wings-radar-item-title">' + esc(it.title) + "</div>" +
          (it.summary ? '<div class="wings-sub">' + esc(it.summary) + "</div>" : "") + (it.outcome ? '<div class="wings-radar-item-outcome">' + esc(it.outcome) + "</div>" : "") +
          (delivs ? '<div class="wings-radar-delivs">' + delivs + "</div>" : "") + '<div class="wings-radar-item-actions">' + actionHtml + "</div></article>"); }).join(""); }
  function renderRadarSources(sources) { if (!sources || !sources.length) { return '<div class="dots-empty">还没有授权任何仓库或 Agent 目录。</div>'; }
    return sources.map(function (s) { var kindTxt = s.kind === "git_repo" ? "Git" : s.kind === "agent_dir" ? "Agent" : "上报";
        return ('<div class="wings-radar-src-row">' + '<div class="wings-radar-src-meta"><strong>' + esc(kindTxt) + " · " +
          esc(s.label) + (s.fetch_remote ? " (含线上)" : "") + "</strong><span>" + esc(s.path || "") + (s.last_error ? " · ⚠ " + esc(s.last_error) : "") + "</span></div>" + '<div class="dots-toolbar-btns">' +
          '<button type="button" class="wings-btn ghost small" data-radar-toggle-src="' + esc(s.source_id) +
          '" data-next-enabled="' + (s.enabled ? "false" : "true") + '">' + (s.enabled ? "暂停" : "启用") + "</button>" +
          '<button type="button" class="wings-btn ghost small" data-radar-del-src="' + esc(s.source_id) + '">删除</button></div></div>'); }).join(""); }
  function renderDailyRadarReport(report) { if (!report || !report.summary) { return '<div class="dots-empty">暂无复盘报告数据。</div>'; }
    var s = report.summary;
    var hlHtml = (report.highlights || []).map(function (h) { return '<span class="dots-pill neutral">' + esc(h) + "</span>"; }).join("");
    function renderGroup(title, list, emptyMsg) { if (!list || !list.length) { return ('<div class="wings-radar-report-col"><h4><span>' + esc(title) +
          '</span><span class="dots-pill neutral">0</span></h4><div class="wings-sub">' + esc(emptyMsg) + "</div></div>"); }
      var rows = list.slice(0, 6).map(function (it) { var meta = radarStatusMeta(it.status);
          var act = it.source_kind === "dots_mission" || it.promoted_mission_id
              ? ""
              : ' <button type="button" class="wings-btn ghost small" data-radar-promote="' + esc(it.item_id) + '">转为任务</button>';
          return ('<article class="wings-radar-item status-' + esc(it.status) + '"><div class="wings-radar-item-head"><span class="dots-pill ' + esc(meta.tone) + '">' + esc(meta.label) +
            '</span><span class="wings-sub">' + esc(it.source_label || "") + '</span></div><div class="wings-radar-item-title">' + esc(it.title) + "</div>" + (it.outcome
              ? '<div class="wings-radar-item-outcome">' + esc(it.outcome) + "</div>"
              : "") + (act ? '<div class="wings-radar-item-actions">' + act + "</div>" : "") + "</article>"); }).join("");
      return ('<div class="wings-radar-report-col"><h4><span>' + esc(title) + '</span><span class="dots-pill neutral">' + esc(list.length) + "</span></h4>" + rows + "</div>"); }
    var followupsList = (report.open_followups || []).map(function (f) { return { item_id: f.item_id || "", source_kind: f.source_kind || "dots_mission", source_label: f.kind === "approval" ? "敏感签批" : "待跟进",
        status: f.status || "attention", title: f.title, outcome: f.detail || "", promoted_mission_id: f.mission_id || "", }; });
    return ((hlHtml ? '<div class="wings-radar-report-highlights">' + hlHtml + "</div>" : "") + '<div class="wings-radar-report-grid">' + renderGroup("💻 本地 Git 改动与提交", report.local_git, "该日无本地 Git 改动记录") +
      renderGroup("☁️ 线上 Git 动态", report.remote_git, "该日无线上仓库未拉取或新分支更新") + renderGroup("🤖 本机 Agent 任务成果", report.local_agents, "该日无已授权的本机 Agent 任务") + renderGroup("📌 待跟进事项（含未推送/待审批）",
        followupsList, s.total_activities ? "该日全部已闭环，无遗留待办" : "暂无待跟进事项") + "</div>"); }
  function snapBubbleToEdge(x, y, vw, vh, size) { var sz = Math.max(40, Number(size || 50));
    var width = Math.max(320, Number(vw || 1280));
    var height = Math.max(320, Number(vh || 800));
    var nx = Number(x);
    var edge = Number.isFinite(nx) && nx + sz * 0.5 < width * 0.5 ? "left" : "right";
    var clampedX = edge === "left" ? 0 : Math.round(width - sz);
    var minY = 64;
    var maxY = Math.max(minY, Math.round(height - sz - 24));
    var ny = Number.isFinite(Number(y))
      ? Math.round(Math.min(maxY, Math.max(minY, Number(y))))
      : Math.round(height * 0.56);
    return { edge: edge, x: clampedX, y: ny }; }
  function renderBriefVisualHero(report, brief) { var s = (report && report.summary) || {};
    var bs = (brief && brief.summary) || {};
    var lg = Number(s.local_git_count || 0);
    var rg = Number(s.remote_git_count || 0);
    var la = Number(s.local_agent_count || 0);
    var draftsForDay = typeof s.day_drafts_count === "number" ? Number(s.day_drafts_count) : Number(bs.recent_drafts_count || 0);
    var dw = Number(s.dots_mission_count || 0) + draftsForDay;
    var total = lg + rg + la + dw;
    var dayOpenCount = typeof s.day_open_followups_count === "number"
      ? Number(s.day_open_followups_count)
      : Number(s.open_followups_count || bs.pending_decisions_count || 0);
    var globalOpenCount = Number(s.open_followups_count || bs.pending_decisions_count || 0);
    var closedRatio = total > 0 ? Math.max(0, Math.min(1, (total - Math.min(total, dayOpenCount)) / total)) : 1;
    var pct = total > 0 ? Math.round(closedRatio * 100) : 100;
    var circ = 238.76;
    var dashOffset = (circ * (1 - closedRatio)).toFixed(2);
    var denom = Math.max(1, total);
    var wLg = total ? ((lg / denom) * 100).toFixed(1) : "0";
    var wRg = total ? ((rg / denom) * 100).toFixed(1) : "0";
    var wLa = total ? ((la / denom) * 100).toFixed(1) : "0";
    var wDw = total ? ((dw / denom) * 100).toFixed(1) : "0";
    var dayTxt = (report && report.day) || (brief && brief.day) || "";
    var headTitle = report && report.is_yesterday
        ? "昨日共推进 " + total + " 项成果"
        : dayTxt + " 共推进 " + total + " 项成果";
    var subText = dayOpenCount > 0
        ? "当日还有 " + dayOpenCount + " 项待你跟进或拍板"
        : total > 0
          ? (globalOpenCount > 0 ? "当日已整理清晰（另有 " + globalOpenCount + " 项跨日在途事项）" : "已整理清晰，当前无阻塞事项")
          : (globalOpenCount > 0 ? "这一天无新增记录（当前共有 " + globalOpenCount + " 项在途待拍板）" : "这一天暂时清净；开启泡泡监听即可自动汇总本机成果");
    return ('<div class="wings-hero-ring-wrap" aria-hidden="true">' + '<svg class="wings-hero-ring" viewBox="0 0 96 96">' + '<circle class="wings-hero-ring-track" cx="48" cy="48" r="38" />' +
      '<circle class="wings-hero-ring-seg" cx="48" cy="48" r="38" stroke="#4c66ff" ' + 'stroke-dasharray="' + circ +
      '" stroke-dashoffset="' + dashOffset + '" />' + "</svg>" + '<div class="wings-hero-ring-center"><strong>' + esc(pct) +
      '%</strong><span>闭环度</span></div></div>' + '<div class="wings-hero-main">' + '<div class="wings-hero-head"><strong>' +
      esc(headTitle) + '</strong><span class="wings-sub">' + esc(subText) + "</span></div>" +
      '<div class="wings-stack-bar" role="img" aria-label="成果分布比例">' + '<span class="wings-stack-seg git" style="width:' + wLg +
      '%"></span>' + '<span class="wings-stack-seg remote" style="width:' + wRg + '%"></span>' + '<span class="wings-stack-seg agent" style="width:' + wLa + '%"></span>' +
      '<span class="wings-stack-seg wings" style="width:' + wDw + '%"></span></div>' + '<div class="wings-hero-legend">' +
      '<span><i class="wings-legend-dot" style="background:#4c66ff"></i>本地代码 ' + esc(lg) + "</span>" + '<span><i class="wings-legend-dot" style="background:#17b897"></i>线上动态 ' + esc(rg) + "</span>" +
      '<span><i class="wings-legend-dot" style="background:#f59e0b"></i>本机助手 ' + esc(la) + "</span>" +
      '<span><i class="wings-legend-dot" style="background:#8b5cf6"></i>对话与草稿 ' + esc(dw) + "</span></div></div>"); }
  function renderMemoryPortrait(memories) { var list = Array.isArray(memories) ? memories : [];
    var hot = 0, warm = 0, cold = 0;
    list.forEach(function (m) { if (m.temperature_band === "hot" || m.pinned) hot++;
      else if (m.temperature_band === "warm") warm++;
      else cold++; });
    var total = list.length;
    var denom = Math.max(1, total);
    var pHot = ((hot / denom) * 100).toFixed(1);
    var pWarm = ((warm / denom) * 100).toFixed(1);
    var pCold = ((cold / denom) * 100).toFixed(1);
    var caption = total
      ? "共记住 " + total + " 条 · " + hot + " 条核心习惯长期保底，" + warm + " 条随常用升温"
      : "还没有记下偏好；平时正常聊天，我会自动认识你的工作习惯";
    return ('<div class="wings-portrait-counts"><strong>🧠 个人记忆温度分布</strong><span class="wings-sub">' + esc(caption) + "</span></div>" + '<div class="wings-portrait-bar" role="img" aria-label="记忆温度占比">' +
      '<span class="wings-portrait-seg hot" style="width:' + pHot + '%"></span>' + '<span class="wings-portrait-seg warm" style="width:' + pWarm + '%"></span>' +
      '<span class="wings-portrait-seg cold" style="width:' + pCold + '%"></span></div>' + '<div class="wings-hero-legend">' +
      '<span><i class="wings-legend-dot" style="background:#f25f4c"></i>🔥 核心底色 ' + esc(hot) + "</span>" + '<span><i class="wings-legend-dot" style="background:#f59e0b"></i>🌤️ 习得偏好 ' + esc(warm) + "</span>" +
      '<span><i class="wings-legend-dot" style="background:#68a8ff"></i>❄️ 可淡忘 ' + esc(cold) + "</span></div>"); }
  function renderMobileDevices(devices) { if (!Array.isArray(devices) || !devices.length) { return '<div class="dots-empty">还没有已配对的安卓设备；输入名字后点「生成配对令牌」。</div>'; }
    return devices.map(function (d) { return ('<article class="dots-card"><div class="dots-card-head"><strong>📱 ' +
          esc(d.name || d.device_id) + '</strong><span class="dots-pill ok">' + esc(d.token_prefix || "已绑定") +
          '</span></div><div class="dots-kv"><span>平台：' + esc(d.platform || "android") + "</span><span>最近同步：" + esc(d.last_seen_at ? String(d.last_seen_at).replace("T", " ").replace("Z", "") : "尚未连接") +
          '</span></div><div class="dots-card-actions">' + '<button type="button" class="wings-btn ghost small" data-mobile-revoke="' + esc(d.device_id) + '">吊销令牌</button></div></article>'); }).join(""); }
  function renderMobileActions(actions) { if (!Array.isArray(actions) || !actions.length) { return '<div class="dots-empty">暂无跨 App 无障碍操作队列。</div>'; }
    var statusLabels = { AWAITING_APPROVAL: "待批准", APPROVED: "已批准·待领取", CLAIMED: "手机执行中", RECONCILE_REQUIRED: "结果未知·需核对", EXECUTED: "已执行", FAILED: "执行失败", REJECTED: "已拒绝", };
    return actions.map(function (a) { var tone = a.status === "EXECUTED"
            ? "ok"
            : a.status === "AWAITING_APPROVAL" || a.status === "RECONCILE_REQUIRED"
              ? "warn"
              : a.status === "FAILED" || a.status === "REJECTED"
                ? "bad"
                : "neutral";
        var btns = "";
        if (a.status === "AWAITING_APPROVAL") { btns = '<button type="button" class="wings-btn primary small" data-ma-approve="' + esc(a.action_id) +
            '">批准在手机执行</button>' + '<button type="button" class="wings-btn ghost small" data-ma-reject="' + esc(a.action_id) + '">拒绝</button>'; } else if (a.status === "APPROVED") { btns =
            '<button type="button" class="wings-btn ghost small" data-ma-reject="' + esc(a.action_id) + '">撤回未领取动作</button>'; } else if (a.status === "RECONCILE_REQUIRED") {
          var tokAttr = a.claim_token ? ' data-ma-claim-token="' + esc(a.claim_token) + '"' : "";
          btns = '<button type="button" class="wings-btn primary small" data-ma-reconcile="' + esc(a.action_id) + '" data-ma-outcome="EXECUTED"' + tokAttr + ">确认已执行</button>" +
            '<button type="button" class="wings-btn ghost small" data-ma-reconcile="' + esc(a.action_id) + '" data-ma-outcome="FAILED"' + tokAttr + ">标记失败</button>" +
            '<button type="button" class="wings-btn ghost small" data-ma-reconcile="' + esc(a.action_id) + '" data-ma-outcome="REAPPROVE"' + tokAttr + ">重新批准</button>"; }
        var metaParts = [esc(a.reason || (a.payload && (a.payload.text || a.payload.url)) || "跨 App 协助请求"),];
        if (a.claimed_by_device_id) { metaParts.push("执行设备：" + esc(a.claimed_by_device_id)); } else if (a.device_id && a.device_id !== "android-default") { metaParts.push("目标设备：" + esc(a.device_id)); }
        if (Number(a.attempt_no || 1) > 1) { metaParts.push("第 " + esc(a.attempt_no) + " 次尝试"); }
        if (a.result_summary) { metaParts.push("结果：" + esc(a.result_summary)); }
        if (a.error) { metaParts.push("说明：" + esc(a.error)); }
        return ('<article class="dots-card" data-ma-status="' + esc(a.status) + '"><div class="dots-card-head"><strong>' +
          esc(a.target_app) + " · " + esc(a.action_kind) + '</strong><span class="dots-pill ' + tone + '">' +
          esc(statusLabels[a.status] || a.status) + '</span></div><div class="dots-kv">' + metaParts.join(" · ") + "</div>" +
          (btns ? '<div class="dots-card-actions">' + btns + "</div>" : "") + "</article>"); }).join(""); }
  var MASCOT_ACTIONS = [{ id: "flutter-hop", className: "act-flutter-hop", durationMs: 920, moodLabel: "🪶 扑棱起飞",
      particles: ["🪶", "✨", "☁️", "💙"], particleCount: 7, }, { id: "owl-headtilt", className: "act-owl-headtilt",
      durationMs: 980, moodLabel: "🦉 歪头好奇", particles: ["✨", "❓", "💡", "⭐"], particleCount: 6, }, { id: "3d-twirl",
      className: "act-3d-twirl", durationMs: 980, moodLabel: "🌀 立体转圈", particles: ["✨", "💫", "🌟", "🔹"], particleCount: 8, }, {
      id: "wing-shimmy", className: "act-wing-shimmy", durationMs: 860, moodLabel: "🪽 抖抖羽毛", particles: ["🪶", "🎵", "✨", "🫧"],
      particleCount: 7, }, { id: "peek-swoop", className: "act-peek-swoop", durationMs: 960, moodLabel: "👀 凑近看你",
      particles: ["💗", "✨", "⭐", "🤍"], particleCount: 7, }, { id: "shy-squish", className: "act-shy-squish", durationMs: 840, moodLabel: "🍡 软糯回弹", particles: ["🌸", "💗", "✨", "🍡"], particleCount: 6, },];
  var MASCOT_SUPER_ACTION = { id: "super-star", className: "act-super-star", durationMs: 1120, moodLabel: "🌟 精力爆棚", particles: ["🌟", "✨", "💫", "🪶", "💙", "⭐"], particleCount: 12, };
  var MASCOT_DIALOGUES = [{ id: "weekly-report", category: "task", badge: "✨ 灵感推荐", speech: "本周做了好多事吧？把零散产出丢给我，几分钟帮你攒成结论先行的周报！",
      ctaLabel: "📊 写一份本周周报", quickRole: "report", quickEffort: "high", quickCaps: "files_read,files_write,memory",
      quickTitle: "本周工作周报", quickPrompt: "请帮我整理一份本周工作周报：结论先行，列出本周核心产出（表格）、关键风险和下周计划，并顺手保存成 weekly-report.md。", }, {
      id: "meeting-notes", category: "task", badge: "✨ 灵感推荐", speech: "刚开完会脑子嗡嗡的？聊天记录糊上来，我立刻给你抓出决议和负责人清单～",
      ctaLabel: "📝 提炼会议纪要", quickRole: "notes", quickEffort: "medium", quickCaps: "files_read,files_write,memory",
      quickTitle: "会议纪要整理", quickPrompt: "下面我会发给你一段会议记录，请帮我提炼核心结论、已定决策、带负责人的待办勾选清单，以及待确认事项。", }, { id: "today-plan",
      category: "task", badge: "✨ 灵感推荐", speech: "事情多的时候先别慌，跟我一起把今天最关键的三件事排出来，逐个击破！", ctaLabel: "📌 梳理今日待办",
      quickRole: "general", quickEffort: "medium", quickCaps: "files_read,files_write,memory", quickTitle: "今日工作规划",
      quickPrompt: "帮我把今天要做的事情排一下优先级，拆成清晰的步骤和检查清单，方便我逐项推进。", }, { id: "research-digest", category: "task", badge: "✨ 灵感推荐",
      speech: "想吃透一个新主题？让我戴上小眼镜做对比调研，结论表格直接给你端上来。", ctaLabel: "🔍 整理调研综述", quickRole: "report", quickEffort: "high", quickCaps: "files_read,files_write,memory,web", quickTitle: "资料对比与调研汇总",
      quickPrompt: "请帮我做一份专题资料汇总：先明确对比维度，再整理成直观的结论表格和行动建议。", }, { id: "coder-pair", category: "task", badge: "✨ 灵感推荐",
      speech: "代码卡壳还是报错刷屏了？喊工程官上场，带你一起把 Bug 揪出来修漂亮！", ctaLabel: "💻 喊工程官搭把手", quickRole: "coder", quickEffort: "high",
      quickCaps: "files_read,files_write,memory", quickTitle: "代码排查与实现", quickPrompt: "请帮我排查下面这段问题/代码，先给出根因定位，再提供最小可验证的修改方案。",
    }, { id: "copywriting-spark", category: "task", badge: "✨ 灵感推荐", speech: "写汇报或发消息找不到好措辞？把草稿念给我，帮你润色得既干脆又有温度！",
      ctaLabel: "🪄 帮我润色表达", quickRole: "general", quickEffort: "medium", quickCaps: "files_read,memory",
      quickTitle: "文案润色与结构优化", quickPrompt: "下面是我写的一段草稿，请帮我分别润色成「简洁直给版」和「温和有说服力版」，并指出可以补强的细节。", }, { id: "just-chat",
      category: "chat", badge: "🪶 轻声陪聊", speech: "不一定非得派活儿，今天状态怎么样？有零碎想法也可以直接丢进下面的输入框～", ctaLabel: "💬 随口聊两句", action: "focus-input", }, { id: "combo-super", category: "super", badge: "🌟 精力爆棚", superOnly: true,
      speech: "哇呀连戳三下触发星光模式啦！今天能量满格，交给我哪个大工程我都接得住！", ctaLabel: "🚀 马上开一个高效任务", quickRole: "general", quickEffort: "high",
      quickCaps: "files_read,files_write,memory", quickTitle: "高效攻坚任务", quickPrompt: "我们来推一个重点任务：先帮我拆解目标和交付标准，再一起按步骤落地并核验结果。", },];
  var MASCOT_TIPS = [{ id: "tip-drag-sources", category: "tip", badge: "💡 操作小技巧", speech: "小技巧：把 `.md`、笔记或表格直接拖进聊天区，会自动存进只读 `sources/`，我只参考不改原件哦～", ctaLabel: "📎 试试挂载本地素材", action: "attach", }, {
      id: "tip-role-pills", category: "tip", badge: "💡 操作小技巧", speech: "小技巧：顶部可随时切换主助理、汇报官、纪要官或工程官，不同岗位会用更对味的口径接话！",
      ctaLabel: "💻 切到工程官试试", action: "role-coder", }, { id: "tip-effort-depth", category: "tip", badge: "💡 操作小技巧",
      speech: "小技巧：赶时间点「⚡ 快速」，遇到复杂架构或严谨汇总切到「🧠 深度」，思考步数和仔细程度都会拉满。", ctaLabel: "🧠 开启深度思考模式", action: "effort-high", }, {
      id: "tip-steer-midrun", category: "tip", badge: "💡 操作小技巧", speech: "小技巧：任务跑一半突然想改需求？不用等结束，点「⚙️ 高级」勾选插话纠偏就能随时改航向。",
      ctaLabel: "💬 回到底部输入框", action: "focus-input", }, { id: "tip-save-pref", category: "tip", badge: "💡 操作小技巧",
      speech: "小技巧：在「关于你」里留下一两条写作偏好或常用背景，以后每次新对话我都会悄悄顺着你的习惯来！", ctaLabel: "🪪 看看关于你的记忆", action: "about", }, { id: "tip-nebula",
      category: "tip", badge: "💡 操作小技巧", speech: "小技巧：你积累的偏好和线索都会在「3D 星云」里亮成星团，有空可以去旋转放大转一圈～", ctaLabel: "🌌 逛逛 3D 记忆星云", action: "nebula", }, { id: "tip-export-md", category: "tip", badge: "💡 操作小技巧",
      speech: "小技巧：长按 `Enter` 直接发送，`Shift + Enter` 换行；长篇汇报生成后点卡片右上角就能一键导出 `.md`。", ctaLabel: "💬 我去试试", action: "focus-input", },];
  function shortenMascotSnippet(text, maxLen) { var clean = String(text || "").replace(/\s+/g, " ").trim();
    if (!clean) return "";
    var limit = Math.max(8, Number(maxLen || 28));
    if (clean.length <= limit) return clean;
    return clean.slice(0, limit - 1) + "…"; }
  function buildPersonalizedMascotDeck(ctx) { var data = ctx || {};
    var memories = Array.isArray(data.memories) ? data.memories : [];
    var candidates = Array.isArray(data.promotionCandidates) ? data.promotionCandidates : [];
    var missions = Array.isArray(data.missions) ? data.missions : [];
    var approvals = Array.isArray(data.approvals) ? data.approvals : [];
    var triggers = Array.isArray(data.triggers) ? data.triggers : [];
    var radarItems = Array.isArray(data.radarItems) ? data.radarItems : [];
    var commitments = Array.isArray(data.commitments) ? data.commitments : [];
    var hour = typeof data.hour === "number" ? data.hour : new Date().getHours();
    var personal = [];
    var openCommitments = commitments.filter(function (c) { return c && c.status === "pending"; });
    if (openCommitments.length > 0) { var topCmt = openCommitments[0];
      personal.push({ id: "rem-commitment-" + (topCmt.commitment_id || openCommitments.length), category: "reminder", priority: 96, badge: "📝 待办事项", speech: "小提醒：你还有 " + openCommitments.length + " 件已记下的待办（如「" +
          shortenMascotSnippet(topCmt.title || "待办事项", 20) + "」），办完后标记完成我就不再打扰～", ctaLabel: "💬 接着聊聊这项待办",
        action: "prefill-input", prefill: "关于我的待办「" + shortenMascotSnippet(topCmt.title || "", 24) + "」，我想：", }); }
    var pendingApprovals = approvals.filter(function (a) { return a && a.status === "AWAITING_APPROVAL"; });
    if (pendingApprovals.length > 0) { var firstApp = pendingApprovals[0];
      var appDesc = shortenMascotSnippet(firstApp.summary || firstApp.tool_name || firstApp.action || "待拍板操作", 20);
      personal.push({ id: "rem-approvals-" + pendingApprovals.length, category: "reminder", priority: 100, badge: "🔔 贴心提醒",
        speech: "提醒一下～你有 " + pendingApprovals.length + " 项待签批操作正等着拍板（如「" + appDesc + "」），别让它晾在抽屉里啦！", ctaLabel: "📂 立即去签批确认", action: "drawer-approvals", }); }
    var sortedMemories = memories.filter(function (m) { return m && (m.content || m.memory_key); }).slice().sort(function (a, b) { return Number(b.temperature || 0) - Number(a.temperature || 0); });
    sortedMemories.slice(0, 3).forEach(function (mem, idx) { var snippet = shortenMascotSnippet(mem.content || mem.memory_key, 26);
      var keyLabel = shortenMascotSnippet(mem.memory_key || "", 12);
      var memId = "mem-" + (mem.memory_id || mem.memory_key || idx);
      if (idx === 0) { personal.push({ id: memId, category: "memory", priority: 85, badge: "🧠 懂你的记忆", speech: "我还记着你提到的「" +
            snippet + "」呢！今天要继续按这个习惯推进，还是顺手微调一下？", ctaLabel: "💬 接着这条记忆开聊", action: "prefill-input", prefill: "关于我之前记住的「" + snippet + "」，我想接着推进：", }); } else if (idx === 1) { personal.push({ id: memId,
          category: "memory", priority: 75, badge: "🧠 懂你的记忆", speech: "翻了翻你的记忆小本本" + (keyLabel ? "（" + keyLabel + "）" : "") +
            "：「" + snippet + "」。放心，我这次协作也会继续按这个来～", ctaLabel: "🪪 查看关于你的记忆", action: "about", }); } else { personal.push({
          id: memId, category: "memory", priority: 65, badge: "🧠 记忆星标", speech: "你的专属知识库里一共亮着 " + sortedMemories.length +
            " 条记忆，像「" + snippet + "」还在持续帮我更懂你呢。", ctaLabel: "🌌 去 3D 星云看看", action: "nebula", }); } });
    if (candidates.length > 0) { personal.push({ id: "mem-promote-" + candidates.length, category: "memory", priority: 72,
        badge: "🧠 记忆整理", speech: "我发现有 " + candidates.length + " 条近期习惯很值得升级成长期记忆，有空去「关于你」点一下确认？", ctaLabel: "🪪 去确认记忆推荐",
        action: "about", }); } else if (sortedMemories.length === 0) { personal.push({ id: "mem-cold-start", category: "memory",
        priority: 40, badge: "🧠 认识彼此", speech: "你还没告诉我太多习惯呢～去「关于你」写下称呼、写作风格或关注方向，我就会越来越懂你！", ctaLabel: "🪪 写第一条个人偏好", action: "about", }); }
    var activeMissions = missions.filter(function (m) { return (m && (m.status === "RUNNING" || m.status === "PAUSED" || m.status === "AWAITING_APPROVAL")); });
    var chosenMissions = (activeMissions.length ? activeMissions : missions).slice(0, 2);
    chosenMissions.forEach(function (ms, idx) { if (!ms || !ms.mission_id) return;
      var mTitle = shortenMascotSnippet(ms.title || ms.objective || "未命名事项", 18);
      var statusNote = ms.status === "RUNNING"
          ? "还在后台推进中"
          : ms.status === "AWAITING_APPROVAL"
            ? "等你确认关键步骤"
            : ms.status === "PAUSED"
              ? "之前先暂停在这儿"
              : "你最近刚刚聊过";
      personal.push({ id: "mission-" + ms.mission_id, category: "reminder", priority: ms.status === "RUNNING" || ms.status === "AWAITING_APPROVAL" ? 88 : 68 - idx * 5, badge: "📌 你的事项", speech:
          "挂念着你的「" + mTitle + "」（" + statusNote + "），要不要直接切回去接着收个尾？", ctaLabel: "💬 接着做「" + shortenMascotSnippet(mTitle, 11) + "」", action: "open-mission", missionId: ms.mission_id, }); });
    var enabledTriggers = triggers.filter(function (t) { return t && t.enabled !== false; });
    if (enabledTriggers.length > 0) { var tr = enabledTriggers[0];
      var sched = humanizeSchedule(tr.kind || "cron", tr.schedule_or_pattern || "");
      personal.push({ id: "rem-trigger-" + (tr.trigger_id || enabledTriggers.length), category: "reminder", priority: 74,
        badge: "🔔 定时跟进", speech: "小闹钟提醒：你有 " + enabledTriggers.length + " 条定时跟进计划正在守着（例如「" + shortenMascotSnippet(sched, 18) + "」），随时可以查看或暂停。", ctaLabel: "📌 打开定时跟进", action: "followups", }); }
    var radarAttn = radarItems.filter(function (it) { return it && (it.status === "attention" || it.status === "running" || it.status === "pending_sync"); });
    if (radarAttn.length > 0) { var rTitle = shortenMascotSnippet(radarAttn[0].title || radarAttn[0].source_label || "本地动态", 18);
      personal.push({ id: "rem-radar-" + radarAttn.length, category: "reminder", priority: 78, badge: "🔔 动态雷达", speech:
          "跨端雷达捕获到 " + radarAttn.length + " 项新动向（如「" + rTitle + "」），顺手去工作复盘汇总一下？", ctaLabel: "✨ 打开工作复盘", action: "brief", });
    } else if (radarItems.length > 0 && hour < 11) { personal.push({ id: "rem-morning-brief", category: "reminder",
        priority: 52, badge: "☀️ 晨间动向", speech: "早安！昨晚雷达里记录了 " + radarItems.length + " 条本地/通知线索，想看一眼「昨日复盘」时告诉我～",
        ctaLabel: "✨ 打开昨日复盘", action: "brief", }); } else if (radarItems.length > 0 && hour >= 19) { personal.push({ id: "rem-evening-wrap", category: "reminder", priority: 52, badge: "🌙 晚间动态",
        speech: "今天雷达里共有 " + radarItems.length + " 条任务与产出动态，想收尾时可以看看「今日工作复盘」～", ctaLabel: "✨ 看看今日工作复盘", action: "brief", }); }
    return { personal: personal, tips: MASCOT_TIPS.slice(), tasks: MASCOT_DIALOGUES.filter(function (d) { return !d.superOnly; }), }; }
  function pickMascotReaction(prevState, opts) { var prev = prevState || {};
    var cfg = opts || {};
    var randFn = typeof cfg.randFn === "function" ? cfg.randFn : Math.random;
    var comboCount = Number(cfg.comboCount || 0);
    var isSuper = comboCount >= 3 && !cfg.isReroll;
    var action;
    if (isSuper) { action = MASCOT_SUPER_ACTION; } else { var actionPool = MASCOT_ACTIONS.filter(function (item) { return item.id !== prev.lastActionId; });
      if (!actionPool.length) actionPool = MASCOT_ACTIONS;
      var aIdx = Math.floor(Math.max(0, Math.min(0.999999, randFn())) * actionPool.length);
      action = actionPool[aIdx]; }
    var dialogue;
    if (isSuper) { dialogue = MASCOT_DIALOGUES.find(function (d) { return Boolean(d.superOnly); }) || MASCOT_DIALOGUES[0]; } else { var deck = buildPersonalizedMascotDeck(cfg.context);
      var allChoices = deck.personal.concat(deck.tips, deck.tasks);
      var noRepeat = allChoices.filter(function (item) { return item.id !== prev.lastDialogueId; });
      if (!noRepeat.length) noRepeat = allChoices;
      var highPersonal = deck.personal.filter(function (item) { return item.priority >= 60 && item.id !== prev.lastDialogueId; });
      if (!prev.lastDialogueId && highPersonal.length) { highPersonal.sort(function (a, b) { return Number(b.priority || 0) - Number(a.priority || 0); });
        dialogue = highPersonal[0]; } else { var candidatePool = noRepeat.filter(function (item) { return item.category !== prev.lastCategory; });
        if (!candidatePool.length) candidatePool = noRepeat;
        var pPool = candidatePool.filter(function (item) { return item.category === "memory" || item.category === "reminder"; });
        var tipPool = candidatePool.filter(function (item) { return item.category === "tip"; });
        var taskPool = candidatePool.filter(function (item) { return item.category === "task" || item.category === "chat"; });
        var roll = Math.max(0, Math.min(0.999999, randFn()));
        var chosenBucket = candidatePool;
        if (pPool.length && roll < 0.48) { chosenBucket = pPool; } else if (tipPool.length && roll < (pPool.length ? 0.76 : 0.45)) { chosenBucket = tipPool;
        } else if (taskPool.length) { chosenBucket = taskPool; }
        var dIdx = Math.floor(Math.max(0, Math.min(0.999999, randFn())) * chosenBucket.length);
        dialogue = chosenBucket[dIdx] || candidatePool[0]; } }
    return { action: action, dialogue: dialogue, nextState: { lastActionId: action.id, lastDialogueId: dialogue.id, lastCategory: dialogue.category || "task", }, }; }
  var exportsObj = { esc: esc, renderMd: renderMd, statusTone: statusTone, statusLabel: statusLabel, extractPreferenceSummary: extractPreferenceSummary, renderCommitmentsPanel: renderCommitmentsPanel, effortLabel: effortLabel, capabilityLabel: capabilityLabel, formatModelTestResult: formatModelTestResult,
    formatModelDiscoverResult: formatModelDiscoverResult, inferProviderFromInput: inferProviderFromInput, formatEgressBadge: formatEgressBadge, riskBadge: riskBadge, temperatureMeta: temperatureMeta,
    renderMissionList: renderMissionList, groupProactiveOpportunities: groupProactiveOpportunities, resolveProactiveGroupState: resolveProactiveGroupState, renderTimelineEvent: renderTimelineEvent,
    renderApprovalCards: renderApprovalCards, renderMemorySuggestions: renderMemorySuggestions, renderMemoryCards: renderMemoryCards, renderProgressCard: renderProgressCard, renderChannels: renderChannels,
    renderConnectors: renderConnectors, renderMcpServers: renderMcpServers, renderRecipesList: renderRecipesList, renderTriggersList: renderTriggersList, renderBriefKpis: renderBriefKpis, renderWorkBriefKpis: renderWorkBriefKpis, renderWorkBriefDrafts: renderWorkBriefDrafts,
    renderWorkBriefDecisions: renderWorkBriefDecisions, renderWorkBriefGaps: renderWorkBriefGaps, renderWorkBriefSources: renderWorkBriefSources, renderSourceSnippetMeta: renderSourceSnippetMeta,
    renderSourceSnippetBody: renderSourceSnippetBody, isNearBottom: isNearBottom, summarizeTaskRun: summarizeTaskRun,
    renderTaskCard: renderTaskCard, computeNavIndicatorRect: computeNavIndicatorRect, groupTimelineItems: groupTimelineItems,
    renderWorkspaceFiles: renderWorkspaceFiles, renderVerificationReport: renderVerificationReport, clampFloatingOrbPos: clampFloatingOrbPos, computeRadarPanelAnchor: computeRadarPanelAnchor,
    radarSourceLabel: radarSourceLabel, radarStatusMeta: radarStatusMeta, renderRadarItems: renderRadarItems,
    renderRadarSources: renderRadarSources, renderDailyRadarReport: renderDailyRadarReport, snapBubbleToEdge: snapBubbleToEdge, humanizeSchedule: humanizeSchedule, renderBriefVisualHero: renderBriefVisualHero,
    renderMemoryPortrait: renderMemoryPortrait, renderMobileDevices: renderMobileDevices, renderMobileActions: renderMobileActions, MASCOT_ACTIONS: MASCOT_ACTIONS, MASCOT_SUPER_ACTION: MASCOT_SUPER_ACTION,
    MASCOT_DIALOGUES: MASCOT_DIALOGUES, MASCOT_TIPS: MASCOT_TIPS, buildPersonalizedMascotDeck: buildPersonalizedMascotDeck, pickMascotReaction: pickMascotReaction, };
  if (typeof module !== "undefined" && module.exports) { module.exports = exportsObj;
    return; }
  root.DotsUI = exportsObj;
  function clearNode(node) {
    if (!node) return;
    if (typeof node.replaceChildren === "function") { node.replaceChildren(); return; }
    while (node.firstChild) node.removeChild(node.firstChild);
    if (Array.isArray(node.children)) node.children.length = 0;
    if ("textContent" in node) node.textContent = "";
  }
  function sanitizeMarkupElement(srcNode, targetDoc) {
    if (!srcNode) return null;
    if (srcNode.nodeType === 3) return targetDoc.createTextNode(srcNode.nodeValue || "");
    if (srcNode.nodeType !== 1) return null;
    var tag = String(srcNode.tagName || "").toLowerCase();
    if (tag === "script" || tag === "iframe" || tag === "object" || tag === "embed" || tag === "base" || tag === "meta" || tag === "applet" || tag === "link") return null;
    var clone = targetDoc.createElement(tag);
    var attrs = srcNode.attributes ? Array.prototype.slice.call(srcNode.attributes) : [];
    for (var i = 0; i < attrs.length; i++) {
      var an = attrs[i].name;
      var al = String(an || "").toLowerCase();
      var av = String(attrs[i].value || "");
      if (al.indexOf("on") === 0 || /^(srcdoc|srcset|imagesrcset|ping|innerhtml|outerhtml|dangerouslysetinnerhtml)$/.test(al)) continue;
      if (al === "style" && /(?:javascript:|vbscript:|expression\s*\(|data\s*:\s*text\/html)/i.test(av)) continue;
      if (/^(href|src|action|formaction|xlink:href|poster)$/.test(al)) {
        av = av.trim();
        if (/[\u0000-\u001f\u007f\\]/.test(av) || !/^(https?:|obsidian:|mailto:|#|\/(?!\/))/i.test(av)) continue;
      }
      clone.setAttribute(an, av);
    }
    var kids = srcNode.childNodes ? Array.prototype.slice.call(srcNode.childNodes) : [];
    for (var j = 0; j < kids.length; j++) {
      var ck = sanitizeMarkupElement(kids[j], targetDoc);
      if (ck) clone.appendChild(ck);
    }
    return clone;
  }
  function mountSafeMarkup(node, html) {
    if (!node) return;
    var markup = String(html || "");
    if (!markup) { clearNode(node); return; }
    if (typeof DOMParser === "function" && typeof document !== "undefined") {
      var parsed = new DOMParser().parseFromString(markup, "text/html");
      var frag = document.createDocumentFragment();
      if (parsed && parsed.body) {
        var nodes = Array.prototype.slice.call(parsed.body.childNodes);
        for (var i = 0; i < nodes.length; i++) {
          var clean = sanitizeMarkupElement(nodes[i], document);
          if (clean) frag.appendChild(clean);
        }
      }
      clearNode(node);
      node.appendChild(frag);
      return;
    }
    node.textContent = markup;
  }
  function triggerDownload(filename, content) { var blob = new Blob([String(content || "")], { type: "text/markdown;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename || "dae-wings-export.md";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 500); }
  function copyToClipboard(text, buttonEl) { if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(String(text || "")).then(function () { if (buttonEl) { var prev = buttonEl.textContent;
          buttonEl.textContent = "已复制 ✓";
          setTimeout(function () { buttonEl.textContent = prev; }, 1200); } }); } }
  document.addEventListener("DOMContentLoaded", function () { var shell = document.getElementById("dots-shell");
    if (!shell) return;
    var ROLE_HINTS = { general: "问点什么（Enter 发送，Shift + Enter 换行），或直接拖入笔记 / Markdown 文件...", report: "告诉汇报官时间范围与工作要点，输出结论先行的周报 / 日报 / 复盘（Enter 发送）...", notes: "粘贴或拖入会议记录，提炼结论、决策与勾选待办清单（Enter 发送）...",
      coder: "描述本地仓库路径、修改范围与验收命令，受控安全交付（Enter 发送）...", };
    var state = { activeMissionId: shell.dataset.initialMission || "", activeView: "chat", activeRole: "general",
      thinkingEffort: "medium", capabilities: { files_read: true, files_write: true, files_delete: false, memory: true,
        web: false, shell: false, code: false, mcp: false, }, attachments: [], activeFilePath: "", activeFileContent: "", workspaceFiles: [], lastCiteSnippet: null, lastDigest: null,
      lastWorkBrief: null, allMemories: [], promotionCandidates: [], memBand: "", memQuery: "", killSwitchActive: false,
      daemonRunning: false, providerCatalog: [], discoveredModels: [], activeModelConfig: null, activeModelRole: "",
      activeModelApiKeyEnv: "", activeModelBaseUrl: "", activeModelFormat: "", source: null, lastSeq: 0, missions: [],
      approvals: [], triggers: [], commitments: [], allCommitments: [], actionFeedbackByKey: {}, enabledChannels: [],
      radarItems: [], radarSummary: null, autoFollow: true, unreadBelowCount: 0, scrollRafId: 0, liveTaskEvents: [],
      liveTaskHeadline: "", isSubmitting: false, justSentAt: 0, savedChatScrollTop: null, savedChatAutoFollow: true,
      citeRequestSeq: 0, lastCiteTrigger: null, drawerOpenedByCite: false, radarSnapshot: null, radarFilter: "", radarPanelOpen: false, briefDayMode: "yesterday", briefCustomDay: "", briefUserSelectedDay: false, lastDailyReport: null, };
    var elMissions = document.getElementById("dots-missions");
    var elStream = document.getElementById("dots-stream");
    var elJumpBottom = document.getElementById("wings-scroll-bottom-btn");
    var btnSend = document.getElementById("dots-send");
    var initialWelcomeNode = document.getElementById("wings-welcome");
    var initialWelcomeClone = initialWelcomeNode && typeof initialWelcomeNode.cloneNode === "function" ? initialWelcomeNode.cloneNode(true) : null;
    var elTitle = document.getElementById("dots-active-title");
    var elMeta = document.getElementById("dots-active-meta");
    var elApprovals = document.getElementById("dots-approvals");
    var elMemories = document.getElementById("dots-memories");
    var elMemSuggestions = document.getElementById("wings-mem-suggestions");
    var elProgress = document.getElementById("dots-progress");
    var elChannels = document.getElementById("dots-channels");
    var elConnectors = document.getElementById("wings-connectors");
    var elMcpServersList = document.getElementById("wings-mcp-servers-list");
    var elIntegrationsBanner = document.getElementById("wings-integrations-banner");
    var elRecipesList = document.getElementById("wings-recipes-list");
    var elRecipesSummary = document.getElementById("wings-recipes-summary");
    var elCiteSyncBtn = document.getElementById("wings-cite-sync-btn");
    var elFilesList = document.getElementById("wings-files-list");
    var elPreviewWrap = document.getElementById("wings-file-preview-wrap");
    var elPreviewName = document.getElementById("wings-file-preview-name");
    var elPreview = document.getElementById("wings-file-preview");
    var elFileHistoryBtn = document.getElementById("wings-file-history-btn");
    var elFileHistoryBox = document.getElementById("wings-file-history-box");
    var elComposerStatus = document.getElementById("dots-composer-status");
    var elPruneBanner = document.getElementById("dots-mem-prune-banner");
    var elTriggersList = document.getElementById("wings-triggers-list");
    var elTriggersSummary = document.getElementById("wings-triggers-summary");
    var elCommitmentsList = document.getElementById("wings-commitments-list");
    var elCommitmentsSummary = document.getElementById("wings-commitments-summary");
    var elWebDomainsHint = document.getElementById("wings-web-domains-hint");
    var elTickBanner = document.getElementById("wings-tick-banner");
    var elVerifyResult = document.getElementById("wings-verify-result");
    var elBriefKpis = document.getElementById("wings-brief-kpis");
    var elBriefDiagKpis = document.getElementById("wings-brief-diag-kpis");
    var elBriefDrafts = document.getElementById("wings-brief-drafts");
    var elBriefDecisions = document.getElementById("wings-brief-decisions");
    var elBriefGaps = document.getElementById("wings-brief-gaps");
    var elBriefSources = document.getElementById("wings-brief-sources");
    var elBriefBody = document.getElementById("wings-brief-body");
    var elBriefMeta = document.getElementById("wings-brief-meta");
    var elBriefHero = document.getElementById("wings-brief-hero");
    var elBriefRadarTitle = document.getElementById("wings-brief-radar-title");
    var elBriefRadarBody = document.getElementById("wings-brief-radar-body");
    var elBriefGapsDetails = document.getElementById("wings-brief-gaps-details");
    var elBriefSourcesDetails = document.getElementById("wings-brief-sources-details");
    var elBriefDayInput = document.getElementById("wings-brief-day-input");
    var btnBriefYesterday = document.getElementById("wings-brief-day-yesterday");
    var btnBriefToday = document.getElementById("wings-brief-day-today");
    var elAboutPortrait = document.getElementById("wings-about-portrait");
    var elFollowupsStatusPill = document.getElementById("wings-followups-status-pill");
    var elRadarOrb = document.getElementById("wings-radar-orb");
    var elRadarOrbDot = document.getElementById("wings-radar-orb-dot");
    var elRadarOrbLabel = document.getElementById("wings-radar-orb-label");
    var elRadarOrbCount = document.getElementById("wings-radar-orb-count");
    var elRadarPanel = document.getElementById("wings-radar-panel");
    var elRadarSummary = document.getElementById("wings-radar-summary");
    var elRadarDiscoverResults = document.getElementById("wings-radar-discover-results");
    var elRadarSourcesList = document.getElementById("wings-radar-sources-list");
    var elRadarItems = document.getElementById("wings-radar-items");
    var elRadarStatusMsg = document.getElementById("wings-radar-status-msg");
    var elMobilePairResult = document.getElementById("wings-mobile-pair-result");
    var elMobileDevicesList = document.getElementById("wings-mobile-devices-list");
    var elMobileActionsList = document.getElementById("wings-mobile-actions-list");
    var elAttachChips = document.getElementById("wings-attach-chips");
    var elRevisionBar = document.getElementById("wings-revision-bar");
    var elSavePrefCheck = document.getElementById("wings-save-pref-check");
    var elCiteBox = document.getElementById("wings-cite-box");
    var elCiteTitle = document.getElementById("wings-cite-title");
    var elCiteMeta = document.getElementById("wings-cite-meta");
    var elCiteBody = document.getElementById("wings-cite-body");
    var elCiteObsidian = document.getElementById("wings-cite-obsidian");
    var elFileObsidian = document.getElementById("wings-file-obsidian");
    var composerForm = document.getElementById("dots-composer");
    var btnPause = document.getElementById("dots-btn-pause");
    var btnClearTaint = document.getElementById("dots-btn-clear-taint");
    var inputBox = document.getElementById("dots-input");
    var modelDialog = document.getElementById("wings-model-dialog");
    var advDialog = document.getElementById("wings-advanced-dialog");
    var moreBtn = document.getElementById("wings-more-btn");
    var moreBadge = document.getElementById("wings-more-badge");
    var fileInput = document.getElementById("wings-file-input");
    function api(path, options) { var opts = Object.assign({ headers: { "Content-Type": "application/json" } }, options || {});
      return fetch(path, opts).then(function (resp) { return resp.text().then(function (raw) { var data = {};
          try { data = raw ? JSON.parse(raw) : {}; } catch (_err) { data = { detail: raw.slice(0, 160) }; }
          if (!resp.ok) throw new Error(data.detail || "HTTP " + resp.status);
          return data; }); }); }
    function applyTheme(theme) { var t = theme === "dark" ? "dark" : "light";
      shell.dataset.wingsTheme = t;
      document.body.style.background = t === "dark" ? "#0f131c" : "#f5f7fb";
      var ico = document.getElementById("wings-theme-ico");
      var lbl = document.getElementById("wings-theme-lbl");
      var railThemeBtn = document.getElementById("wings-rail-theme-btn");
      if (ico) ico.textContent = t === "dark" ? "☀️" : "🌙";
      if (lbl) lbl.textContent = t === "dark" ? "浅色" : "深色";
      if (railThemeBtn) railThemeBtn.textContent = t === "dark" ? "☀️ 浅色外观" : "🌙 深色外观";
      if (window.DaeWingsNative && typeof window.DaeWingsNative.setTheme === "function") { try { window.DaeWingsNative.setTheme(t); } catch (_nativeErr) { /* ignore */ } }
      try { localStorage.setItem("dae_wings_theme", t); } catch (_err) { /* ignore */ } }
    try { applyTheme(localStorage.getItem("dae_wings_theme") || "light"); } catch (_err) { applyTheme("light"); }
    document.getElementById("wings-theme-toggle").addEventListener("click", function () { applyTheme(shell.dataset.wingsTheme === "dark" ? "light" : "dark"); });
    var elNavGroup = document.querySelector(".wings-nav-group");
    var elNavIndicator = document.getElementById("wings-nav-indicator");
    function syncNavIndicator(instant) { if (!elNavGroup || !elNavIndicator) return;
      var activeBtn = elNavGroup.querySelector(".wings-nav-btn.active[data-view]");
      if (!activeBtn) return;
      var rect = computeNavIndicatorRect(activeBtn.getBoundingClientRect(), elNavGroup.getBoundingClientRect());
      if (!rect || !rect.height) return;
      if (instant) { elNavIndicator.style.transition = "none"; }
      elNavIndicator.style.width = rect.width + "px";
      elNavIndicator.style.height = rect.height + "px";
      elNavIndicator.style.transform = "translate3d(" + rect.left + "px, " + rect.top + "px, 0)";
      elNavGroup.dataset.indicatorReady = "true";
      if (instant) { void elNavIndicator.offsetHeight;
        elNavIndicator.style.transition = ""; } }
    function switchView(viewName) { var prevView = state.activeView;
      if (prevView === "chat" && viewName !== "chat" && elStream) { state.savedChatScrollTop = elStream.scrollTop;
        state.savedChatAutoFollow = state.autoFollow; }
      state.activeView = viewName;
      shell.dataset.activeView = viewName;
      document.querySelectorAll(".wings-nav-btn[data-view]").forEach(function (btn) { var isActive = btn.dataset.view === viewName;
        btn.classList.toggle("active", isActive);
        btn.setAttribute("aria-selected", isActive ? "true" : "false"); });
      document.querySelectorAll(".wings-view[data-view-panel]").forEach(function (panel) { panel.classList.toggle("active", panel.dataset.viewPanel === viewName); });
      syncNavIndicator(false);
      if (viewName === "chat" && state.savedChatScrollTop !== null && elStream) { var targetTop = state.savedChatScrollTop;
        var targetFollow = state.savedChatAutoFollow;
        requestAnimationFrame(function () { elStream.scrollTop = targetTop;
          state.autoFollow = targetFollow;
          if (elJumpBottom) { elJumpBottom.hidden = targetFollow || state.unreadBelowCount === 0; } }); }
      if (viewName === "brief") refreshBrief(false);
      if (viewName === "followups") { refreshTriggers();
        refreshRecipes();
        refreshCommitments(); }
      if (viewName === "about") { refreshMemories();
        refreshConnectors();
        refreshChannels(); } }
    document.querySelectorAll(".wings-nav-btn[data-view]").forEach(function (btn) { btn.addEventListener("click", function () { switchView(btn.dataset.view); }); });
    window.addEventListener("resize", function () { syncNavIndicator(true); });
    requestAnimationFrame(function () { syncNavIndicator(true); });
    function setDrawerOpen(open, tabName) { shell.dataset.drawerOpen = open ? "true" : "false";
      if (tabName) { document.querySelectorAll(".dots-tab").forEach(function (t) { t.classList.toggle("active", t.dataset.tab === tabName); });
        document.querySelectorAll(".dots-tab-panel").forEach(function (p) { p.classList.toggle("active", p.dataset.panel === tabName); });
        if (tabName === "artifacts" && state.activeMissionId) { refreshWorkspaceFiles(state.activeMissionId); } } }
    document.getElementById("wings-drawer-toggle").addEventListener("click", function () { setDrawerOpen(shell.dataset.drawerOpen !== "true"); });
    document.getElementById("wings-open-artifacts-btn").addEventListener("click", function () { setDrawerOpen(true, "artifacts"); });
    document.getElementById("wings-drawer-close").addEventListener("click", function () { setDrawerOpen(false); });
    document.getElementById("wings-nav-kill-indicator").addEventListener("click", function () { openAdvancedDialog("system"); });
    document.querySelectorAll(".dots-tab").forEach(function (tab) { tab.addEventListener("click", function () { setDrawerOpen(true, tab.dataset.tab); }); });
    function setThinkingEffort(effort) { var val = effort === "low" || effort === "high" ? effort : "medium";
      state.thinkingEffort = val;
      document.querySelectorAll(".wings-effort-btn").forEach(function (btn) { var on = btn.dataset.effort === val;
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-pressed", on ? "true" : "false"); }); }
    document.querySelectorAll(".wings-effort-btn").forEach(function (btn) { btn.addEventListener("click", function () { setThinkingEffort(btn.dataset.effort); }); });
    function syncAdvancedBadge() { if (!moreBadge) return;
      var tags = [];
      if (state.capabilities.web) tags.push("联网");
      if (state.capabilities.shell) tags.push("终端");
      if (state.capabilities.code) tags.push("代码");
      if (state.capabilities.files_delete) tags.push("删文件");
      if (!state.capabilities.files_write) tags.push("只读");
      if (!state.capabilities.memory) tags.push("无痕");
      var wsEl = document.getElementById("wings-quick-workspace");
      var wrEl = document.getElementById("wings-quick-writable");
      var stEl = document.getElementById("wings-steer-check");
      if (wsEl && wsEl.value.trim()) tags.push("目录");
      if (wrEl && wrEl.value.trim()) tags.push("限写");
      if (stEl && stEl.checked) tags.push("纠偏");
      if (elSavePrefCheck && elSavePrefCheck.checked) tags.push("记口径");
      if (!tags.length) { moreBadge.textContent = "";
        moreBadge.hidden = true;
        if (moreBtn) moreBtn.classList.remove("has-custom"); } else { moreBadge.textContent = tags.length <= 2 ? tags.join("·") : tags.length + "项";
        moreBadge.hidden = false;
        if (moreBtn) moreBtn.classList.add("has-custom"); } }
    function syncWebDomainsHint() { if (!elWebDomainsHint) return;
      var domEl = document.getElementById("wings-quick-domains");
      var domVal = domEl ? domEl.value.trim() : "";
      if (state.capabilities.web && !domVal) { elWebDomainsHint.hidden = false;
        elWebDomainsHint.textContent = "⚠️ 已开启联网：请填写至少 1 个允许访问的域名（如 docs.python.org），否则网页抓取会被安全策略拦截。"; } else { elWebDomainsHint.hidden = true;
        elWebDomainsHint.textContent = ""; } }
    function syncCapabilityButtons() { document.querySelectorAll(".wings-cap-btn").forEach(function (btn) { var on = Boolean(state.capabilities[btn.dataset.cap]);
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-pressed", on ? "true" : "false"); });
      syncWebDomainsHint();
      syncAdvancedBadge(); }
    document.querySelectorAll(".wings-cap-btn").forEach(function (btn) { btn.addEventListener("click", function () { var key = btn.dataset.cap;
        state.capabilities[key] = !state.capabilities[key];
        syncCapabilityButtons();
        if (key === "web" && state.capabilities.web) { var domEl = document.getElementById("wings-quick-domains");
          if (domEl && !domEl.value.trim()) { domEl.focus(); } } }); });
    function enabledCapabilitiesList() { return Object.keys(state.capabilities).filter(function (k) { return Boolean(state.capabilities[k]); }); }
    function selectRole(role) { state.activeRole = role || "general";
      document.querySelectorAll(".wings-role-pill").forEach(function (p) { p.classList.toggle("active", p.dataset.role === state.activeRole); });
      if (state.activeRole === "coder") { state.capabilities.code = true;
        state.capabilities.files_read = true;
        state.capabilities.files_write = true;
        syncCapabilityButtons(); }
      if (inputBox) inputBox.placeholder = ROLE_HINTS[state.activeRole] || ROLE_HINTS.general; }
    document.querySelectorAll(".wings-role-pill").forEach(function (pill) { pill.addEventListener("click", function () { selectRole(pill.dataset.role); }); });
    function hasActiveSelectionInStream() { if (typeof window === "undefined" || !window.getSelection) return false;
      var sel = window.getSelection();
      if (!sel || sel.isCollapsed || !sel.toString().trim()) return false;
      var anchor = sel.anchorNode;
      var focus = sel.focusNode;
      return Boolean((anchor && elStream.contains(anchor)) || (focus && elStream.contains(focus))); }
    function updateJumpBottomButton() { if (!elJumpBottom) return;
      if (state.autoFollow) { elJumpBottom.hidden = true;
        return; }
      if (state.unreadBelowCount > 0) { elJumpBottom.textContent = state.unreadBelowCount > 1 ? "↓ " + state.unreadBelowCount + " 条新回复" : "↓ 新回复";
        elJumpBottom.hidden = false; } }
    function scrollStreamToBottomImmediate() { state.autoFollow = true;
      state.unreadBelowCount = 0;
      if (elJumpBottom) elJumpBottom.hidden = true;
      elStream.scrollTop = elStream.scrollHeight; }
    function maybeFollowStream(kind) { if (kind === "user" || kind === "initial") { scrollStreamToBottomImmediate();
        return; }
      if (state.autoFollow && !hasActiveSelectionInStream()) { if (!state.scrollRafId && typeof requestAnimationFrame === "function") {
          state.scrollRafId = requestAnimationFrame(function () { state.scrollRafId = 0;
            if (state.autoFollow && !hasActiveSelectionInStream()) { elStream.scrollTop = elStream.scrollHeight; } });
        } else if (typeof requestAnimationFrame !== "function") { elStream.scrollTop = elStream.scrollHeight; }
        return; }
      if (kind === "reply") { state.unreadBelowCount += 1;
        updateJumpBottomButton(); } else if (elJumpBottom && elJumpBottom.hidden && !state.autoFollow) { elJumpBottom.textContent = "↓ 新进展";
        elJumpBottom.hidden = false; } }
    elStream.addEventListener("scroll", function () { var near = isNearBottom(elStream, 64);
      state.autoFollow = near;
      if (near) { state.unreadBelowCount = 0;
        if (elJumpBottom) elJumpBottom.hidden = true; } });
    if (elJumpBottom) { elJumpBottom.addEventListener("click", function () { scrollStreamToBottomImmediate(); }); }
    function setSubmitting(submitting) { state.isSubmitting = Boolean(submitting);
      if (btnSend) { btnSend.disabled = state.isSubmitting;
        btnSend.classList.toggle("is-submitting", state.isSubmitting); } }
    var wingSpreadTimer = 0;
    function triggerSendWingSpread() { if (!btnSend) return;
      clearTimeout(wingSpreadTimer);
      btnSend.classList.remove("is-wing-spread");
      void btnSend.offsetWidth;
      btnSend.classList.add("is-wing-spread");
      wingSpreadTimer = setTimeout(function () { btnSend.classList.remove("is-wing-spread"); }, 260); }
    function renderAttachmentChips() { if (!state.attachments.length) { clearNode(elAttachChips);
        elAttachChips.hidden = true;
        return; }
      elAttachChips.hidden = false;
      mountSafeMarkup(elAttachChips, state.attachments.map(function (att, idx) { var st = att.status || "pending";
          var stateBadge = st === "ingested"
              ? '<span class="wings-attach-state">✓ 已入库 · 只读' + (att.shortHash ? " @" + esc(att.shortHash) : "") + "</span>"
              : st === "uploading"
                ? '<span class="wings-attach-state">入库中…</span>'
                : st === "failed"
                  ? '<span class="wings-attach-state" title="' + esc(att.error || "入库失败") + '">✕ ' + esc(String(att.error || "入库失败").slice(0, 28)) + "</span>"
                  : '<span class="wings-attach-state">待发送</span>';
          var retryBtn = st === "failed"
              ? ' <button type="button" class="wings-attach-retry" data-retry-attach="' + idx + '">重试</button>'
              : "";
          var magnetClass = att.justAdded ? " is-magnet-in" : "";
          att.justAdded = false;
          return ('<span class="wings-attach-chip is-' + esc(st) + magnetClass + '">📎 ' + esc(att.name) + " (" +
            esc(formatBytes(att.size)) + ") " + stateBadge + retryBtn + ' <button type="button" data-remove-attach="' + idx + '" aria-label="移除">✕</button></span>'); }).join("")); }
    function enqueueSourceFiles(fileList) { var files = Array.prototype.slice.call(fileList || []).slice(0, 10);
      files.forEach(function (file) { if (file.size > 512000) { state.attachments.push({ name: file.name, size: file.size,
            content: "", status: "failed", error: "超过 512KB 上限", uploadedSource: null, shortHash: "", justAdded: true, });
          renderAttachmentChips();
          elComposerStatus.textContent = file.name + " 超过 512KB 上限，无法入库";
          return; }
        var reader = new FileReader();
        reader.onload = function () { state.attachments.push({ name: file.name, size: file.size, content: String(reader.result || ""), status: "pending", error: "", uploadedSource: null, shortHash: "",
            justAdded: true, });
          renderAttachmentChips(); };
        reader.readAsText(file); }); }
    function uploadSingleAttachment(mid, att) { att.status = "uploading";
      att.error = "";
      renderAttachmentChips();
      return api("/api/dots/missions/" + encodeURIComponent(mid) + "/sources", { method: "POST", body: JSON.stringify({
          actor: "user", files: [{ name: att.name, content: att.content }], }), }).then(function (res) { var src = res && Array.isArray(res.sources) && res.sources[0];
          att.status = "ingested";
          att.error = "";
          att.uploadedSource = src || null;
          att.shortHash = (src && src.short_hash) || "";
          renderAttachmentChips();
          return src; }).catch(function (err) { att.status = "failed";
          att.error = err.message || "上传失败";
          renderAttachmentChips();
          throw new Error(att.name + "：" + att.error); }); }
    document.getElementById("wings-attach-btn").addEventListener("click", function () { if (fileInput) fileInput.click(); });
    if (fileInput) { fileInput.addEventListener("change", function () { enqueueSourceFiles(fileInput.files);
        fileInput.value = ""; }); }
    if (composerForm) { composerForm.addEventListener("dragover", function (ev) { ev.preventDefault();
        composerForm.classList.add("drag-over"); });
      composerForm.addEventListener("dragleave", function (ev) { if (ev.relatedTarget && composerForm.contains(ev.relatedTarget)) return;
        composerForm.classList.remove("drag-over"); });
      composerForm.addEventListener("drop", function (ev) { ev.preventDefault();
        composerForm.classList.remove("drag-over");
        if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) { enqueueSourceFiles(ev.dataTransfer.files); } }); }
    elAttachChips.addEventListener("click", function (ev) { var retryBtn = ev.target.closest("[data-retry-attach]");
      if (retryBtn) { var rIdx = Number(retryBtn.dataset.retryAttach);
        var att = state.attachments[rIdx];
        if (!att) return;
        if (att.size > 512000) { elComposerStatus.textContent = att.name + " 超过 512KB 上限，请精简后重新添加";
          return; }
        if (state.activeMissionId) { elComposerStatus.textContent = "正在重试入库 " + att.name + "...";
          uploadSingleAttachment(state.activeMissionId, att).then(function () { elComposerStatus.textContent = att.name + " 已入库（只读），点击发送即可继续"; }).catch(function (err) {
              elComposerStatus.textContent = "重试失败：" + err.message; }); } else { att.status = "pending";
          att.error = "";
          renderAttachmentChips();
          elComposerStatus.textContent = "已重置 " + att.name + " 为待发送状态"; }
        return; }
      var btn = ev.target.closest("[data-remove-attach]");
      if (!btn) return;
      state.attachments.splice(Number(btn.dataset.removeAttach), 1);
      renderAttachmentChips(); });
    function switchAdvancedTab(tabName) { var target = tabName || "chat";
      document.querySelectorAll(".wings-adv-tab").forEach(function (t) { var on = t.dataset.advTab === target;
        t.classList.toggle("active", on);
        t.setAttribute("aria-selected", on ? "true" : "false"); });
      document.querySelectorAll(".wings-adv-panel").forEach(function (p) { p.classList.toggle("active", p.dataset.advPanel === target); }); }
    function openAdvancedDialog(tabName) { var target = typeof tabName === "string" ? tabName : "chat";
      switchAdvancedTab(target);
      if (target === "mobile") refreshMobileBridge();
      if (target === "integrations") { refreshConnectors(); refreshMcpServers(); }
      if (advDialog && typeof advDialog.showModal === "function") { advDialog.showModal(); } }
    function closeAdvancedDialog() { if (advDialog && advDialog.open) advDialog.close();
      syncAdvancedBadge(); }
    moreBtn.addEventListener("click", function () { openAdvancedDialog("chat"); });
    document.querySelectorAll(".wings-adv-tab").forEach(function (tab) { tab.addEventListener("click", function () { switchAdvancedTab(tab.dataset.advTab);
        if (tab.dataset.advTab === "mobile") refreshMobileBridge();
        if (tab.dataset.advTab === "integrations") { refreshConnectors(); refreshMcpServers(); } }); });
    document.addEventListener("click", function (ev) { var trigger = ev.target.closest("[data-open-adv]");
      if (!trigger) return;
      openAdvancedDialog(trigger.dataset.openAdv || "chat"); });
    document.getElementById("wings-adv-close").addEventListener("click", closeAdvancedDialog);
    document.getElementById("wings-adv-done").addEventListener("click", closeAdvancedDialog);
    if (advDialog) { advDialog.addEventListener("click", function (ev) { if (ev.target === advDialog) closeAdvancedDialog(); }); }
    ["wings-quick-workspace", "wings-quick-writable", "wings-quick-domains", "wings-steer-check", "wings-save-pref-check",].forEach(function (id) { var el = document.getElementById(id);
      if (el) { el.addEventListener("change", function () { syncWebDomainsHint();
          syncAdvancedBadge(); });
        if (id === "wings-quick-domains") el.addEventListener("input", syncWebDomainsHint); } });
    function autoResizeInput() { if (!inputBox) return;
      inputBox.style.height = "auto";
      inputBox.style.height = Math.min(140, Math.max(36, inputBox.scrollHeight)) + "px"; }
    if (inputBox) { inputBox.addEventListener("input", autoResizeInput); }
    function syncTriggerKindFormUI() {
      var kindEl = document.getElementById("wings-trg-kind");
      var specEl = document.getElementById("wings-trg-spec");
      var secRow = document.getElementById("wings-trg-secret-row");
      if (!kindEl) return;
      var k = kindEl.value;
      if (secRow) secRow.hidden = k !== "webhook";
      if (specEl) {
        if (k === "webhook") specEl.placeholder = "如 github_ci_failed 或 alert_webhook";
        else if (k === "interval") specEl.placeholder = "如 30m 或 1h";
        else if (k === "file_watch") specEl.placeholder = "如 /path/to/dir:*";
        else specEl.placeholder = "如 0 17 * * 5";
      }
    }
    var trgKindSelect = document.getElementById("wings-trg-kind");
    if (trgKindSelect) { trgKindSelect.addEventListener("change", syncTriggerKindFormUI); syncTriggerKindFormUI(); }
    document.querySelectorAll("[data-schedule-preset]").forEach(function (btn) { btn.addEventListener("click", function () { var parts = (btn.dataset.schedulePreset || "").split("|");
        if (parts.length === 2) { document.getElementById("wings-trg-kind").value = parts[0];
          document.getElementById("wings-trg-spec").value = parts[1];
          syncTriggerKindFormUI(); } }); });
    function refreshModelStatus() { return api("/api/model").then(function (data) { var dot = document.getElementById("wings-model-dot");
          var lbl = document.getElementById("wings-model-label");
          var activeBox = document.getElementById("wings-model-active-box");
          var roles = Array.isArray(data && data.roles) ? data.roles : [];
          var picked = roles.find(function (r) { return r.role === "coder"; }) || roles[0] || (data && data.override) || null;
          state.activeModelConfig = picked;
          var hasPerRoleOverrides = Boolean(data && data.overrides && Object.keys(data.overrides).length > 0 && !data.override);
          state.activeModelRole = hasPerRoleOverrides && picked && picked.role ? picked.role : "";
          state.activeModelApiKeyEnv = (picked && picked.api_key_env) || "";
          state.activeModelBaseUrl = (picked && picked.base_url) || "";
          state.activeModelFormat = (picked && picked.api_format) || "";
          var hasModel = Boolean(picked && picked.model);
          try { if (typeof CustomEvent === "function" && typeof root.dispatchEvent === "function") { root.dispatchEvent(new CustomEvent("daewings:model-status", { detail: { hasModel: hasModel, picked: picked } })); } } catch (_mErr) {}
          var isReady = Boolean(hasModel && (picked.key_set || picked.loopback));
          if (dot) dot.className = "wings-model-dot" + (isReady ? " ready" : "");
          if (lbl) { lbl.textContent = isReady
              ? picked.model
              : hasModel
                ? picked.model + " · 待填密钥"
                : "未配置模型 · 点此连接"; }
          if (activeBox) { mountSafeMarkup(activeBox, hasModel
              ? "<strong>当前配置：</strong>" + esc(picked.model) + " <span class='mono'>(" + esc(picked.base_url || "") + ")</span> · " + esc(picked.key || picked.source || "")
              : "尚未配置可用模型连接，填写下方信息并测试连通即可开始真实对话。"); }
          var egress = formatEgressBadge(picked);
          var egressBadge = document.getElementById("wings-egress-badge");
          var egressNote = document.getElementById("wings-model-egress-note");
          [egressBadge, egressNote].forEach(function (el) { if (!el) return;
            el.textContent = egress.text;
            el.classList.toggle("local", Boolean(egress.local));
            el.classList.toggle("remote", !egress.local && hasModel); }); }).catch(function () { var lbl = document.getElementById("wings-model-label");
          if (lbl) lbl.textContent = "配置模型"; }); }
    function updateProviderHint(providerObj) { var hintEl = document.getElementById("wings-m-provider-hint");
      if (!hintEl) return;
      if (providerObj && providerObj.hint) { hintEl.textContent = "💡 " + providerObj.hint;
        hintEl.hidden = false; } else { hintEl.textContent = "";
        hintEl.hidden = true; } }
    function applyDiscoveredModels(models) { state.discoveredModels = Array.isArray(models) ? models : [];
      var datalist = document.getElementById("wings-m-model-datalist");
      var picker = document.getElementById("wings-m-model-picker");
      var input = document.getElementById("wings-m-model");
      if (datalist) { mountSafeMarkup(datalist, state.discoveredModels.map(function (m) { var id = typeof m === "string" ? m : m.id;
            return '<option value="' + esc(id) + '"></option>'; }).join("")); }
      if (!picker) return;
      if (!state.discoveredModels.length) { clearNode(picker);
        picker.hidden = true;
        return; }
      var curVal = input ? input.value.trim() : "";
      mountSafeMarkup(picker, '<option value="">— 从已识别的 ' + state.discoveredModels.length + " 个模型中选择 —</option>" + state.discoveredModels.map(function (m) { var id = typeof m === "string" ? m : m.id;
            var label = typeof m === "string" ? m : m.name && m.name !== m.id ? m.id + " · " + m.name : m.id;
            var selected = curVal && curVal === id ? " selected" : "";
            return '<option value="' + esc(id) + '"' + selected + ">" + esc(label) + "</option>"; }).join(""));
      picker.hidden = false;
      if (input && !curVal) { var firstId = typeof state.discoveredModels[0] === "string"
            ? state.discoveredModels[0]
            : state.discoveredModels[0].id;
        if (firstId) { input.value = firstId;
          picker.value = firstId; } } }
    function prefillModelFormFromActive() { var picked = state.activeModelConfig;
      if (!picked) return;
      var urlEl = document.getElementById("wings-m-base-url");
      var modelEl = document.getElementById("wings-m-model");
      var fmtEl = document.getElementById("wings-m-format");
      var provEl = document.getElementById("wings-m-provider");
      if (urlEl && !urlEl.value.trim() && picked.base_url) urlEl.value = picked.base_url;
      if (modelEl && !modelEl.value.trim() && picked.model) modelEl.value = picked.model;
      if (fmtEl && picked.api_format) fmtEl.value = picked.api_format;
      var matched = (picked.provider && state.providerCatalog.find(function (p) { return (p.id || p.provider) === picked.provider; })) ||
        inferProviderFromInput(urlEl ? urlEl.value : "", "", state.providerCatalog);
      if (matched && provEl) { provEl.value = matched.id || matched.provider || "custom";
        updateProviderHint(matched); } }
    function loadProviderCatalog() { return api("/api/model/catalog").then(function (data) { var providers = (data && data.providers) || [];
          state.providerCatalog = providers;
          var sel = document.getElementById("wings-m-provider");
          if (!sel || !providers.length) return;
          mountSafeMarkup(sel, providers.map(function (p) { var grp = p.group ? "[" + p.group + "] " : "";
              return ('<option value="' + esc(p.id || p.provider) + '">' + esc(grp + (p.label || p.name || p.id)) + "</option>"); }).join(""));
          prefillModelFormFromActive(); }).catch(function () { /* keep default custom option */ }); }
    function openModelDialog() { Promise.resolve(refreshModelStatus()).then(function () { return state.providerCatalog.length ? null : loadProviderCatalog(); }).then(function () {
          prefillModelFormFromActive(); });
      if (modelDialog && typeof modelDialog.showModal === "function") { modelDialog.showModal(); } }
    document.getElementById("wings-model-open").addEventListener("click", openModelDialog);
    document.getElementById("wings-model-pill").addEventListener("click", openModelDialog);
    document.getElementById("wings-model-close").addEventListener("click", function () { if (modelDialog) modelDialog.close(); });
    function readModelFormPayload() { var providerId = document.getElementById("wings-m-provider").value || "custom";
      var found = state.providerCatalog.find(function (p) { return (p.id || p.provider) === providerId; });
      var keyVal = document.getElementById("wings-m-key").value.trim();
      var baseUrl = document.getElementById("wings-m-base-url").value.trim();
      var apiFormat = document.getElementById("wings-m-format").value || "openai_chat";
      var keepEnv = !keyVal && state.activeModelApiKeyEnv && baseUrl.replace(/\/+$/, "") === String(state.activeModelBaseUrl || "").replace(/\/+$/, "") && apiFormat === state.activeModelFormat;
      var payload = { provider: providerId, api_format: apiFormat, base_url: baseUrl, model: document.getElementById("wings-m-model").value.trim(), api_key: keyVal, reuse_existing_key: !keyVal,
        request_options: (found && found.request_options) || {}, timeout_sec: Number(document.getElementById("wings-m-timeout").value || 120), persist: document.getElementById("wings-m-persist").checked,
        acknowledge_remote: document.getElementById("wings-m-ack").checked, };
      if (keepEnv) payload.api_key_env = state.activeModelApiKeyEnv;
      if (state.activeModelRole) payload.role = state.activeModelRole;
      return payload; }
    var modelFb = document.getElementById("wings-model-feedback");
    function discoverAvailableModels(opts) { var silent = Boolean(opts && opts.silent);
      var payload = readModelFormPayload();
      if (!payload.base_url) { if (!silent) { modelFb.hidden = false;
          modelFb.classList.add("error");
          modelFb.textContent = "请先选择服务商或填写 API 地址后再自动识别模型。"; }
        return Promise.resolve(); }
      var btn = document.getElementById("wings-model-discover");
      if (btn) { btn.disabled = true;
        btn.textContent = "识别中..."; }
      if (!silent) { modelFb.hidden = false;
        modelFb.classList.remove("error");
        modelFb.textContent = "正在连接接口并自动识别可用模型列表..."; }
      return api("/api/model/models", { method: "POST", body: JSON.stringify(payload) }).then(function (res) { var verdict = formatModelDiscoverResult(res);
          applyDiscoveredModels(verdict.models);
          if (!silent || verdict.models.length) { modelFb.hidden = false;
            modelFb.classList.toggle("error", !verdict.ok);
            modelFb.textContent = verdict.text; } }).catch(function (err) { applyDiscoveredModels([]);
          if (!silent) { modelFb.hidden = false;
            modelFb.classList.add("error");
            modelFb.textContent = "❌ 自动识别失败：" + err.message; } }).finally(function () { if (btn) { btn.disabled = false;
            btn.textContent = "🔍 自动识别模型"; } }); }
    document.getElementById("wings-model-discover").addEventListener("click", function () { discoverAvailableModels({ silent: false }); });
    document.getElementById("wings-m-model-picker").addEventListener("change", function (ev) { if (ev.target.value) { document.getElementById("wings-m-model").value = ev.target.value; } });
    document.getElementById("wings-m-provider").addEventListener("change", function (ev) { var id = ev.target.value;
      var found = state.providerCatalog.find(function (p) { return (p.id || p.provider) === id; });
      updateProviderHint(found);
      applyDiscoveredModels([]);
      if (!found) return;
      if (found.base_url) document.getElementById("wings-m-base-url").value = found.base_url;
      if (found.api_format) document.getElementById("wings-m-format").value = found.api_format;
      if (found.default_model) { document.getElementById("wings-m-model").value = found.default_model; } else { document.getElementById("wings-m-model").value = ""; }
      if (found.group === "本地" && found.base_url) { discoverAvailableModels({ silent: true }); } });
    function syncInferredProvider() { var urlEl = document.getElementById("wings-m-base-url");
      var keyEl = document.getElementById("wings-m-key");
      var provEl = document.getElementById("wings-m-provider");
      var fmtEl = document.getElementById("wings-m-format");
      var matched = inferProviderFromInput(urlEl ? urlEl.value : "", keyEl ? keyEl.value : "", state.providerCatalog);
      if (!matched) return;
      if (provEl) provEl.value = matched.id || matched.provider || "custom";
      if (fmtEl && matched.api_format) fmtEl.value = matched.api_format;
      if (urlEl && !urlEl.value.trim() && matched.base_url) urlEl.value = matched.base_url;
      updateProviderHint(matched); }
    document.getElementById("wings-m-base-url").addEventListener("change", function () { syncInferredProvider(); });
    document.getElementById("wings-m-key").addEventListener("change", function () { syncInferredProvider();
      var urlVal = document.getElementById("wings-m-base-url").value.trim();
      var keyVal = document.getElementById("wings-m-key").value.trim();
      var modelVal = document.getElementById("wings-m-model").value.trim();
      if (urlVal && keyVal && !modelVal) { discoverAvailableModels({ silent: false }); } });
    document.getElementById("wings-model-test").addEventListener("click", function () { var payload = readModelFormPayload();
      modelFb.hidden = false;
      modelFb.classList.remove("error");
      modelFb.textContent = "正在探测模型接口连通性...";
      api("/api/model/test", { method: "POST", body: JSON.stringify(payload) }).then(function (res) { var verdict = formatModelTestResult(res, payload.model);
          modelFb.classList.toggle("error", !verdict.ok);
          modelFb.textContent = verdict.text; }).catch(function (err) { modelFb.classList.add("error");
          modelFb.textContent = "❌ 探测失败：" + err.message; }); });
    document.getElementById("wings-model-form").addEventListener("submit", function (ev) { ev.preventDefault();
      var payload = readModelFormPayload();
      modelFb.hidden = false;
      modelFb.textContent = "正在保存并启用模型连接...";
      api("/api/model", { method: "POST", body: JSON.stringify(payload) }).then(function () { modelFb.textContent = "✅ 已启用 " + payload.model;
          document.getElementById("wings-m-key").value = "";
          refreshModelStatus(); }).catch(function (err) { modelFb.textContent = "❌ 保存失败：" + err.message; }); });
    document.getElementById("wings-model-reset").addEventListener("click", function () { api("/api/model", { method: "DELETE" }).then(function () { modelFb.hidden = false;
          modelFb.textContent = "已恢复启动默认配置。";
          refreshModelStatus(); }).catch(function (err) { modelFb.hidden = false;
          modelFb.textContent = "恢复失败：" + err.message; }); });
    function settleLiveTaskCard() { var liveEl = elStream.querySelector('[data-live-task="true"]');
      if (liveEl) { if (!state.liveTaskEvents.length && liveEl.classList.contains("phase-starting")) { liveEl.remove(); } else { liveEl.removeAttribute("data-live-task"); } }
      state.liveTaskEvents = [];
      state.liveTaskHeadline = ""; }
    function upsertLiveTaskCard(evt, settleAfter) { var welcome = elStream.querySelector(".wings-welcome, .dots-empty");
      if (welcome) clearNode(elStream);
      if (evt) state.liveTaskEvents.push(evt);
      var summary = summarizeTaskRun(state.liveTaskEvents, { role: state.activeRole });
      var headlineChanged = summary.headline !== state.liveTaskHeadline;
      state.liveTaskHeadline = summary.headline;
      var card = elStream.querySelector('[data-live-task="true"]');
      if (!card) { var wrap = document.createElement("div");
        mountSafeMarkup(wrap, renderTaskCard(summary, { live: !settleAfter, animateStatus: false, morphFinish: Boolean(settleAfter && summary.isDeliverable), }));
        card = wrap.firstElementChild;
        if (card) elStream.appendChild(card); } else { var logDetails = card.querySelector(".wings-task-details");
        var keepOpen = Boolean(logDetails && logDetails.open);
        var wasDeliverable = card.classList.contains("is-deliverable");
        var shouldMorph = Boolean(settleAfter && summary.isDeliverable && !wasDeliverable);
        card.className = "wings-task-card phase-" + summary.phase + (summary.isDeliverable ? " is-deliverable" : "") + (shouldMorph ? " is-morph-finish" : "");
        if (summary.lastSeq) card.dataset.seq = String(summary.lastSeq);
        mountSafeMarkup(card, renderTaskCardInner(summary, { animateStatus: headlineChanged, keepLogOpen: keepOpen, }));
        if (shouldMorph) { (function (morphEl) { setTimeout(function () { morphEl.classList.remove("is-morph-finish"); }, 220); })(card); }
        if (settleAfter) card.removeAttribute("data-live-task"); }
      if (settleAfter) { state.liveTaskEvents = [];
        state.liveTaskHeadline = ""; }
      return card; }
    function getProactiveStateSnapshot() { return { commitments: state.allCommitments, feedbackByKey: state.actionFeedbackByKey, enabledChannels: state.enabledChannels, }; }
    function hydrateProactiveCards() { if (!elStream) return;
      var cards = elStream.querySelectorAll("[data-proactive-card][data-proactive-group-json]");
      if (!cards || !cards.length) return;
      var snap = getProactiveStateSnapshot();
      Array.prototype.forEach.call(cards, function (card) { var meta = null;
        try { meta = JSON.parse(card.dataset.proactiveGroupJson || "{}"); } catch (_err) { meta = null; }
        if (!meta || !Array.isArray(meta.ops)) return;
        var resolved = resolveProactiveGroupState(meta, snap);
        var pill = card.querySelector("[data-proactive-status-pill]");
        var actWrap = card.querySelector(".wings-proactive-actions");
        var resBox = card.querySelector("[data-proactive-result]");
        if (pill) { pill.className = "dots-pill " + resolved.pillCls;
          pill.textContent = resolved.pillText; }
        if (resolved.settled) { if (actWrap) actWrap.hidden = true;
          if (resBox) { resBox.hidden = false;
            mountSafeMarkup(resBox, resolved.resultHtml); } } }); }
    function appendStandaloneEventNode(evt) { var welcome = elStream.querySelector(".wings-welcome, .dots-empty");
      if (welcome) clearNode(elStream);
      var wrapper = document.createElement("div");
      mountSafeMarkup(wrapper, renderTimelineEvent(evt, getProactiveStateSnapshot()));
      var isFreshUser = evt && evt.type === "user_message" && state.justSentAt && Date.now() - state.justSentAt < 3500;
      if (isFreshUser) state.justSentAt = 0;
      while (wrapper.firstElementChild) { var node = wrapper.firstElementChild;
        if (isFreshUser) { node.classList.add("is-fresh-lift");
          (function (elLift) { setTimeout(function () { elLift.classList.remove("is-fresh-lift"); }, 220); })(node); }
        elStream.appendChild(node); } }
    function applyStreamEvent(evt) { if (!evt) return;
      var evName = evt.type || "";
      var data = evt.payload || {};
      if (TASK_CARD_PROGRESS_TYPES[evName]) { upsertLiveTaskCard(evt, false);
        maybeFollowStream(evName === "approval_parked" ? "reply" : "progress");
        return; }
      if (evName === "session_finished" || evName === "session_failed") { if (state.liveTaskEvents.length || elStream.querySelector('[data-live-task="true"]')) { upsertLiveTaskCard(evt, true); }
        var hasVisibleBody = evName === "session_failed" || Boolean(String(data.answer || "").trim()) || String(data.status || "") === "FAILED" || String(data.status || "") === "PARTIAL_FAILURE";
        if (hasVisibleBody) { appendStandaloneEventNode(evt); }
        maybeFollowStream("reply");
        return; }
      if (evName === "user_message") { settleLiveTaskCard();
        appendStandaloneEventNode(evt);
        maybeFollowStream("user");
        return; }
      appendStandaloneEventNode(evt);
      maybeFollowStream("progress"); }
    function isTerminalMissionStatus(status) { var s = String(status || "").toUpperCase();
      return s === "COMPLETED" || s === "FAILED" || s === "PARTIAL_FAILURE" || s === "CANCELLED"; }
    function closeStream() { if (state.source) { state.source.close();
        state.source = null; } }
    function connectStream(missionId) { closeStream();
      if (!missionId || typeof EventSource === "undefined") return;
      var url = "/api/dots/missions/" + encodeURIComponent(missionId) + "/stream?after_seq=" + state.lastSeq;
      var es = new EventSource(url);
      state.source = es;
      es.addEventListener("stream_end", function () { es.close();
        if (state.source === es) state.source = null; });
      ["mission_created", "mission_reopened", "sources_ingested", "preference_saved", "preference_save_skipped",
        "memory_write_skipped", "memory_recall_skipped", "memory_maintenance_skipped", "user_message", "session_started",
        "turn_started", "context_compacted", "output_budget_expanded", "tool_called", "tool_result", "steering_applied",
        "mission_steered", "approval_parked", "approval_approved", "approval_rejected", "approved_tool_executed",
        "memory_auto_updated", "delivery_verified", "proactive_opportunities", "commitment_reminder_delivered",
        "commitment_reminder_unavailable", "commitment_reminder_failed", "session_finished", "session_failed", "mission_paused",
        "mission_resumed", "mission_cancelled", "mission_recovered", "taint_cleared", "trigger_fired", "model_thinking",
        "verification_started", "redteam_started", "redteam_finished", "redteam_tool_denied", "taint_detected",
        "policy_blocked", "egress_blocked", "drift_detected", "truth_seal_verified"].forEach(function (evName) { es.addEventListener(evName, function (ev) { try { var data = JSON.parse(ev.data);
            var seq = Number(data.seq || ev.lastEventId || 0);
            if (seq <= state.lastSeq) return;
            state.lastSeq = seq;
            if (evName === "session_started" || evName === "turn_started") { shell.dataset.busy = "true"; } else if (
              evName === "session_finished" || evName === "session_failed" || evName === "approval_parked") { shell.dataset.busy = "false";
              if (evName === "session_finished") { var finStatus = String(data.status || "COMPLETED");
                if (finStatus === "FAILED" || finStatus === "PARTIAL_FAILURE") { elComposerStatus.textContent = "本轮执行失败（" + (data.stop_reason || "请查看原因") + "），可直接发送指令重试";
                  if (elRevisionBar) elRevisionBar.hidden = true; } else if (finStatus === "AWAITING_APPROVAL") { elComposerStatus.textContent = "等你确认 · 查看右侧抽屉动作"; } else if (finStatus === "PAUSED") { elComposerStatus.textContent = "本轮已暂停（" + (data.stop_reason || "可继续推进") + "）"; } else {
                  elComposerStatus.textContent = "已完成回复（可直接追问或要求修订）";
                  if (elRevisionBar) elRevisionBar.hidden = false; }
                } else if (evName === "session_failed") { elComposerStatus.textContent = "本轮执行出错，请查看上方原因后重试";
                es.close();
                if (state.source === es) state.source = null; } else if (evName === "approval_parked") {
                elComposerStatus.textContent = "等你确认 · 查看右侧抽屉动作"; } } else if (evName === "preference_save_skipped") { if (elComposerStatus) { elComposerStatus.textContent = "⚠️ 长期偏好未能保存（记忆空间已满或异常，对话不受影响）"; } }
            applyStreamEvent({ seq: seq, type: evName, payload: data });
            try { if (typeof CustomEvent === "function" && typeof root.dispatchEvent === "function") { root.dispatchEvent(new CustomEvent("daewings:sse", { detail: { seq: seq, type: evName, payload: data, mission_id: missionId } })); } } catch (_evErr) {}
            if (evName === "approval_parked") { setDrawerOpen(true, "approvals"); }
            if (evName === "approval_parked" || evName === "session_finished" || evName === "session_failed" || evName === "approval_approved" || evName === "approval_rejected" || evName === "memory_auto_updated") { refreshMissions();
              refreshApprovals();
              refreshMemories();
              refreshCommitments();
              loadMissionDetail(missionId, true);
              refreshWorkspaceFiles(missionId); } else if (evName === "commitment_reminder_delivered" ||
              evName === "commitment_reminder_unavailable" || evName === "commitment_reminder_failed") { refreshCommitments(); } } catch (_err) { /* ignore heartbeat */ } }); }); }
    function syncMissionScopeInputs(mission) { var wsEl = document.getElementById("wings-quick-workspace");
      var wrEl = document.getElementById("wings-quick-writable");
      var lockNote = document.getElementById("wings-scope-lock-note");
      if (mission) { var writableList = (mission.constraints && mission.constraints.writable_paths) || [];
        if (wsEl) { wsEl.value = mission.workspace_root || "";
          wsEl.disabled = true;
          wsEl.title = "当前会话工作目录已在创建时锁定"; }
        if (wrEl) { wrEl.value = writableList.join(", ");
          wrEl.disabled = true;
          wrEl.title = "当前会话服务端生效的限写范围已锁定；如需修改请新建会话"; }
        if (lockNote) { lockNote.textContent = "🔒 当前会话服务端生效范围：" + (writableList.length
              ? "仅允许写入 " + writableList.join(", ")
              : "默认整个工作目录（sources/ 始终只读）") + "；如需修改范围请点左上角「+ 新对话」。";
          lockNote.hidden = false; } } else { if (wsEl) { wsEl.disabled = false;
          wsEl.value = "";
          wsEl.title = ""; }
        if (wrEl) { wrEl.disabled = false;
          wrEl.value = "";
          wrEl.title = ""; }
        if (lockNote) { lockNote.textContent = "";
          lockNote.hidden = true; } }
      syncAdvancedBadge(); }
    function clearDrawerPreviews() { state.activeFilePath = "";
      state.activeFileContent = "";
      if (elPreviewWrap) elPreviewWrap.hidden = true;
      if (elPreview) clearNode(elPreview);
      if (elPreviewName) elPreviewName.textContent = "";
      if (elFileObsidian) elFileObsidian.hidden = true;
      closeCitationPreview(false); }
    var mascotState = { lastActionId: "", lastDialogueId: "", lastCategory: "", lastTapAt: 0, comboCount: 0, actionTimer: null, bubbleTimer: null, };
    function prefersReducedMotion() { return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches); }
    function openMascotBubble() { var stageEl = document.getElementById("wings-mascot-stage");
      var bubbleEl = document.getElementById("wings-mascot-bubble");
      if (bubbleEl) bubbleEl.hidden = false;
      if (stageEl) stageEl.dataset.bubbleOpen = "true"; }
    function closeMascotBubble() { var stageEl = document.getElementById("wings-mascot-stage");
      var bubbleEl = document.getElementById("wings-mascot-bubble");
      if (bubbleEl) bubbleEl.hidden = true;
      if (stageEl) stageEl.dataset.bubbleOpen = "false"; }
    function refreshMascotHintNotice() { var hintEl = document.getElementById("wings-mascot-hint");
      if (!hintEl) return;
      var pendingCount = (state.approvals || []).filter(function (a) { return a && a.status === "AWAITING_APPROVAL"; }).length;
      var memCount = (state.allMemories || []).length;
      var runningMissions = (state.missions || []).filter(function (m) { return m && (m.status === "RUNNING" || m.status === "AWAITING_APPROVAL"); }).length;
      var attnRadar = (state.radarItems || []).filter(function (it) { return it && (it.status === "attention" || it.status === "running"); }).length;
      var cmtCount = (state.commitments || []).filter(function (c) { return c && c.status === "pending"; }).length;
      if (pendingCount > 0 || cmtCount > 0) { hintEl.textContent = "点一下小鸮聊聊 · 有 " + (pendingCount + cmtCount) + " 项待确认/待办想提醒你";
        hintEl.classList.add("has-notice"); } else if (runningMissions > 0 || attnRadar > 0) { hintEl.textContent = "点一下小鸮聊聊 · 刚留意到手头有新动态，点我汇报";
        hintEl.classList.add("has-notice"); } else if (memCount > 0) { hintEl.textContent = "点一下小鸮聊聊 · 我记着你的 " + memCount + " 条记忆与事项，也可下方开聊";
        hintEl.classList.remove("has-notice"); } else { hintEl.textContent = "点一下小鸮聊聊 · 会分享小技巧与记忆陪伴，也可下方直接开聊";
        hintEl.classList.remove("has-notice"); } }
    function applyMascotDialogue(dialogue, action, animateBubble) { var speechEl = document.getElementById("wings-mascot-speech");
      var moodEl = document.getElementById("wings-mascot-mood");
      var ctaEl = document.getElementById("wings-mascot-cta");
      var bubbleEl = document.getElementById("wings-mascot-bubble");
      if (speechEl && dialogue && dialogue.speech) { speechEl.textContent = dialogue.speech; }
      if (moodEl && dialogue) { moodEl.textContent = dialogue.badge || (action && action.moodLabel) || "🪶 随时待命";
        moodEl.dataset.cat = dialogue.category || "task"; }
      if (ctaEl && dialogue) { var labelSpan = ctaEl.querySelector("span:first-child");
        if (labelSpan) { labelSpan.textContent = dialogue.ctaLabel || "📌 开始协作"; }
        delete ctaEl.dataset.quickRole;
        delete ctaEl.dataset.quickEffort;
        delete ctaEl.dataset.quickCaps;
        delete ctaEl.dataset.quickTitle;
        delete ctaEl.dataset.quickPrompt;
        delete ctaEl.dataset.mascotAction;
        delete ctaEl.dataset.mascotMissionId;
        delete ctaEl.dataset.mascotPrefill;
        if (dialogue.quickPrompt) { ctaEl.dataset.quickRole = dialogue.quickRole || "general";
          ctaEl.dataset.quickEffort = dialogue.quickEffort || "medium";
          ctaEl.dataset.quickCaps = dialogue.quickCaps || "files_read,files_write,memory";
          ctaEl.dataset.quickTitle = dialogue.quickTitle || "日常协作会话";
          ctaEl.dataset.quickPrompt = dialogue.quickPrompt; } else if (dialogue.action) { ctaEl.dataset.mascotAction = dialogue.action;
          if (dialogue.missionId) ctaEl.dataset.mascotMissionId = dialogue.missionId;
          if (dialogue.prefill) ctaEl.dataset.mascotPrefill = dialogue.prefill; } }
      openMascotBubble();
      if (bubbleEl && animateBubble && !prefersReducedMotion()) { bubbleEl.classList.remove("is-popping");
        void bubbleEl.offsetWidth;
        bubbleEl.classList.add("is-popping");
        if (mascotState.bubbleTimer) clearTimeout(mascotState.bubbleTimer);
        mascotState.bubbleTimer = setTimeout(function () { bubbleEl.classList.remove("is-popping"); }, 420); } }
    function spawnMascotParticles(fxEl, particles, count) { if (!fxEl || prefersReducedMotion()) return;
      var list = Array.isArray(particles) && particles.length ? particles : ["✨", "🪶"];
      var total = Math.max(3, Math.min(14, Number(count || 6)));
      for (var i = 0; i < total; i++) { var node = document.createElement("span");
        node.className = "wings-mascot-particle";
        node.textContent = list[i % list.length];
        var angle = ((Math.PI * 2) / total) * i + (Math.random() - 0.5) * 0.45;
        var radius = 58 + Math.random() * 52;
        var dx = Math.cos(angle) * radius;
        var dy = Math.sin(angle) * radius - 22;
        node.style.setProperty("--dx", dx.toFixed(1) + "px");
        node.style.setProperty("--dy", dy.toFixed(1) + "px");
        node.style.setProperty("--rot", Math.round((Math.random() - 0.5) * 70) + "deg");
        node.style.setProperty("--psize", Math.round(13 + Math.random() * 8) + "px");
        node.style.setProperty("--dur", Math.round(760 + Math.random() * 280) + "ms");
        node.style.animationDelay = i * 24 + "ms";
        fxEl.appendChild(node);
        (function (el) { setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 1250); })(node); } }
    function triggerMascotPoke(opts) { var cfg = opts || {};
      var rigEl = document.getElementById("wings-mascot-rig");
      var vpEl = document.getElementById("wings-mascot-viewport");
      var fxEl = document.getElementById("wings-mascot-fx");
      var now = Date.now();
      if (!cfg.isReroll) { if (now - mascotState.lastTapAt <= 2400) { mascotState.comboCount += 1; } else { mascotState.comboCount = 1; }
        mascotState.lastTapAt = now; }
      var reaction = pickMascotReaction(mascotState, { isReroll: Boolean(cfg.isReroll), comboCount: mascotState.comboCount,
        context: { memories: state.allMemories, promotionCandidates: state.promotionCandidates, missions: state.missions,
          approvals: state.approvals, triggers: state.triggers, radarItems: state.radarItems, commitments: state.commitments, hour: new Date().getHours(), }, });
      mascotState.lastActionId = reaction.nextState.lastActionId;
      mascotState.lastDialogueId = reaction.nextState.lastDialogueId;
      mascotState.lastCategory = reaction.nextState.lastCategory;
      if (reaction.action.id === "super-star") { mascotState.comboCount = 0; }
      applyMascotDialogue(reaction.dialogue, reaction.action, true);
      if (rigEl && vpEl && !prefersReducedMotion()) { var allClasses = MASCOT_ACTIONS.map(function (a) { return a.className; }).concat([MASCOT_SUPER_ACTION.className]);
        allClasses.forEach(function (cls) { rigEl.classList.remove(cls);
          vpEl.classList.remove(cls); });
        rigEl.classList.add("is-busy");
        vpEl.classList.add("is-acting");
        void rigEl.offsetWidth;
        rigEl.classList.add(reaction.action.className);
        vpEl.classList.add(reaction.action.className);
        if (mascotState.actionTimer) clearTimeout(mascotState.actionTimer);
        mascotState.actionTimer = setTimeout(function () { rigEl.classList.remove(reaction.action.className, "is-busy");
          vpEl.classList.remove(reaction.action.className, "is-acting"); }, reaction.action.durationMs + 40); }
      spawnMascotParticles(fxEl, reaction.action.particles, reaction.action.particleCount); }
    function bindWelcomeMascotParallax() { var stageEl = document.getElementById("wings-mascot-stage");
      var vpEl = document.getElementById("wings-mascot-viewport");
      var tiltEl = document.getElementById("wings-mascot-tilt");
      refreshMascotHintNotice();
      if (!vpEl || !tiltEl || vpEl.dataset.parallaxBound === "true") return;
      vpEl.dataset.parallaxBound = "true";
      if (prefersReducedMotion() || (window.matchMedia && window.matchMedia("(pointer: coarse)").matches)) { return; }
      var targetEl = stageEl || vpEl;
      targetEl.addEventListener("pointermove", function (ev) { var rect = vpEl.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        var nx = Math.max(-1.4, Math.min(1.4, (ev.clientX - (rect.left + rect.width / 2)) / (rect.width * 0.75)));
        var ny = Math.max(-1.4, Math.min(1.4, (ev.clientY - (rect.top + rect.height / 2)) / (rect.height * 0.75)));
        tiltEl.style.setProperty("--mx", (nx * 10).toFixed(2) + "deg");
        tiltEl.style.setProperty("--my", (-ny * 8).toFixed(2) + "deg"); });
      targetEl.addEventListener("pointerleave", function () { tiltEl.style.setProperty("--mx", "0deg");
        tiltEl.style.setProperty("--my", "0deg"); }); }
    function resetToNewChat() { if (state.source) { state.source.close();
        state.source = null; }
      state.activeMissionId = "";
      state.lastSeq = 0;
      state.autoFollow = true;
      state.unreadBelowCount = 0;
      state.savedChatScrollTop = null;
      state.savedChatAutoFollow = true;
      state.liveTaskEvents = [];
      state.liveTaskHeadline = "";
      if (elJumpBottom) elJumpBottom.hidden = true;
      shell.dataset.busy = "false";
      elTitle.hidden = true;
      elTitle.textContent = "";
      clearNode(elMeta);
      btnPause.hidden = true;
      btnClearTaint.hidden = true;
      if (elRevisionBar) elRevisionBar.hidden = true;
      if (elSavePrefCheck) elSavePrefCheck.checked = false;
      clearDrawerPreviews();
      if (elFilesList) mountSafeMarkup(elFilesList, '<div class="dots-empty">本次对话还没有生成文件。</div>');
      syncMissionScopeInputs(null);
      clearNode(elStream); if (initialWelcomeClone && typeof initialWelcomeClone.cloneNode === "function") { elStream.appendChild(initialWelcomeClone.cloneNode(true)); }
      mascotState.comboCount = 0;
      closeMascotBubble();
      root.DotsBridge = {
      getState: function () {
        return {
          activeMissionId: state.activeMissionId,
          activeView: state.activeView,
          activeRole: state.activeRole,
          missions: state.missions.slice(),
          workspaceFiles: state.workspaceFiles.slice(),
          activeFilePath: state.activeFilePath,
          hasConfiguredModel: Boolean(state.activeModelConfig && state.activeModelConfig.model),
        };
      },
      switchView: function (viewName) { switchView(viewName); },
      openMission: function (missionId) {
        if (!missionId) return;
        state.activeMissionId = missionId;
        switchView("chat");
        loadMissionDetail(missionId, false).then(function () { connectStream(missionId); });
      },
      newChat: function () {
        var btn = document.getElementById("dots-toggle-new");
        if (btn) btn.click();
      },
      openModelDialog: function () {
        var btn = document.getElementById("wings-model-open");
        if (btn) btn.click();
      },
      openDrawer: function (tab) { setDrawerOpen(true, tab || "files"); },
      openAdvTab: function (tab) {
        var btn = document.querySelector('[data-open-adv="' + tab + '"]') || document.getElementById("wings-more-btn");
        if (btn) btn.click();
      },
      openArtifact: function (relPath) {
        if (!state.activeMissionId || !relPath) return;
        setDrawerOpen(true, "files");
        openWorkspaceFile(state.activeMissionId, relPath);
      },
      setRole: function (roleId) {
        state.activeRole = String(roleId || "general");
        var inp = document.getElementById("dots-input");
        if (inp && ROLE_HINTS[state.activeRole]) inp.placeholder = ROLE_HINTS[state.activeRole];
      },
      insertPrompt: function (snippet) {
        var inp = document.getElementById("dots-input");
        if (!inp) return;
        var val = String(inp.value || "");
        inp.value = val ? (val.endsWith(" ") || val.endsWith("\n") ? val + snippet : val + " " + snippet) : snippet;
        if (typeof inp.focus === "function") inp.focus();
      },
      refreshMissions: function () { return refreshMissions(); },
      refreshWorkspaceFiles: function (mid) { return refreshWorkspaceFiles(mid || state.activeMissionId); },
      refreshModelStatus: function () { return refreshModelStatus(); },
    };
    bindWelcomeMascotParallax();
      mountSafeMarkup(elMissions, renderMissionList(state.missions, ""));
      if (inputBox) inputBox.focus(); }
    function loadMissionDetail(missionId, keepStream) { if (!missionId) return Promise.resolve();
      var switchingMission = state.activeMissionId && state.activeMissionId !== missionId;
      state.activeMissionId = missionId;
      if (!keepStream && switchingMission) { state.savedChatScrollTop = null;
        state.savedChatAutoFollow = true;
        clearDrawerPreviews(); }
      return api("/api/dots/missions/" + encodeURIComponent(missionId)).then(function (detail) { var m = detail.mission;
        shell.dataset.busy = detail.running_in_background ? "true" : "false";
        elTitle.hidden = false;
        elTitle.textContent = m.title || m.mission_id;
        mountSafeMarkup(elMeta, detail.tainted
          ? '<span class="dots-pill warn" title="已读取外部网页，敏感操作会先征求你确认">🛡️ 已隔离外部内容</span>'
          : "");
        btnPause.hidden = m.status !== "RUNNING" && m.status !== "WAITING_EVENT";
        btnClearTaint.hidden = !detail.tainted;
        syncMissionScopeInputs(m);
        try { if (typeof CustomEvent === "function" && typeof root.dispatchEvent === "function") { root.dispatchEvent(new CustomEvent("daewings:mission-loaded", { detail: { mission: m, tainted: Boolean(detail.tainted), events: detail.events || [] } })); } } catch (_mlErr) {}
        mountSafeMarkup(elProgress, renderProgressCard(detail));
        var evs = detail.events || [];
        if (!keepStream) { state.lastSeq = evs.length ? Number(evs[evs.length - 1].seq || 0) : 0;
          state.liveTaskEvents = [];
          state.liveTaskHeadline = "";
          if (evs.length) { var grouped = groupTimelineItems(evs, { role: state.activeRole });
            mountSafeMarkup(elStream, grouped.map(function (item, idx) { if (item.kind === "task") { var isTailLive = !item.settled && idx === grouped.length - 1;
                  if (isTailLive) { state.liveTaskEvents = item.events.slice();
                    state.liveTaskHeadline = item.summary.headline; }
                  return renderTaskCard(item.summary, { live: isTailLive }); }
                return renderTimelineEvent(item.event, getProactiveStateSnapshot()); }).join(""));
            maybeFollowStream("initial"); } else { mountSafeMarkup(elStream, '<div class="dots-empty">会话已就绪，输入下一条指令即可开始推进。</div>'); }
          if (detail.running_in_background || !isTerminalMissionStatus(m.status)) { connectStream(missionId); } else { closeStream(); } } else { evs.forEach(function (evt) { var seq = Number(evt.seq || 0);
            if (seq <= state.lastSeq) return;
            state.lastSeq = seq;
            applyStreamEvent(evt); });
          if (detail.running_in_background || !isTerminalMissionStatus(m.status)) { if (!state.source || state.source.readyState === 2) { connectStream(missionId); } } else { closeStream(); } }
        if (!detail.running_in_background && (elComposerStatus.textContent.indexOf("思考中") !== -1 || elComposerStatus.textContent.indexOf("处理中") !== -1)) { elComposerStatus.textContent = m.status === "COMPLETED"
              ? "已完成回复（可直接追问）"
              : m.status === "FAILED"
                ? "本轮执行失败（可直接发送指令重试）"
                : ""; }
        var hasReplies = evs.some(function (e) { return e.type === "session_finished" && String((e.payload && e.payload.status) || "COMPLETED") === "COMPLETED"; });
        if (elRevisionBar) elRevisionBar.hidden = !hasReplies;
        mountSafeMarkup(elMissions, renderMissionList(state.missions, state.activeMissionId));
        refreshWorkspaceFiles(missionId); }); }
    function refreshWorkspaceFiles(missionId) { if (!missionId) return Promise.resolve();
      return api("/api/dots/missions/" + encodeURIComponent(missionId) + "/files").then(function (data) {
          state.workspaceFiles = data.files || [];
          mountSafeMarkup(elFilesList, renderWorkspaceFiles(state.workspaceFiles, state.activeFilePath)); }).catch(function () { mountSafeMarkup(elFilesList, '<div class="dots-empty">无法读取工作区文件列表。</div>'); }); }
    function refreshFileSnapshots(missionId, relPath) {
      if (!elFileHistoryBtn || !elFileHistoryBox) return;
      elFileHistoryBtn.hidden = true;
      elFileHistoryBox.hidden = true;
      clearNode(elFileHistoryBox);
      if (!missionId || !relPath) return;
      api("/api/dots/missions/" + encodeURIComponent(missionId) + "/snapshots?path=" + encodeURIComponent(relPath) + "&limit=20").then(function (res) {
        if (state.activeMissionId !== missionId || state.activeFilePath !== relPath) return;
        var snaps = (res && res.snapshots) || [];
        if (!snaps.length) return;
        elFileHistoryBtn.hidden = false;
        elFileHistoryBtn.textContent = "🕘 历史版本 (" + snaps.length + ")";
        mountSafeMarkup(elFileHistoryBox, snaps.map(function (s) {
          var ts = String(s.created_at || "").replace("T", " ").replace("Z", "") || "历史快照";
          var desc = s.existed ? "回退到写入前内容" : "删除此新建文件（写入前不存在）";
          return ('<div class="dots-card"><div class="dots-card-head"><span class="mono">' + esc(s.snapshot_id) + '</span><span class="wings-sub">' + esc(ts) +
            '</span></div><div class="dots-card-actions"><span class="wings-sub">' + esc(desc) +
            '</span><button type="button" class="wings-btn ghost small" data-rollback-snap="' + esc(s.snapshot_id) + '">↩️ 恢复此版本</button></div></div>');
        }).join(""));
      }).catch(function () {});
    }
    function openWorkspaceFile(relPath) { if (!state.activeMissionId || !relPath) return;
      state.activeFilePath = relPath;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/file?path=" + encodeURIComponent(relPath)).then(function (data) { state.activeFileContent = data.content || "";
          elPreviewWrap.hidden = false;
          elPreviewName.textContent = data.path + (data.truncated ? " (已截断)" : "");
          if (elFileObsidian) { var safeFileObs = safeObsidianUri(data.obsidian_uri);
            if (safeFileObs) { elFileObsidian.href = safeFileObs;
              elFileObsidian.hidden = false; } else { elFileObsidian.hidden = true; } }
          if (data.binary) { mountSafeMarkup(elPreview, '<div class="dots-empty">二进制文件，暂不支持文本预览。</div>'); } else if (data.is_markdown) { mountSafeMarkup(elPreview, renderMd(data.content || "")); } else {
            mountSafeMarkup(elPreview, '<pre class="wings-step-pre">' + esc(data.content || "") + "</pre>"); }
          if (elPreviewWrap && typeof elPreviewWrap.scrollIntoView === "function") { elPreviewWrap.scrollIntoView({ block: "nearest" }); }
          refreshWorkspaceFiles(state.activeMissionId);
          refreshFileSnapshots(state.activeMissionId, data.path || relPath); }).catch(function (err) { elPreviewWrap.hidden = false;
          elPreviewName.textContent = relPath;
          if (elFileHistoryBtn) elFileHistoryBtn.hidden = true;
          if (elFileHistoryBox) elFileHistoryBox.hidden = true;
          mountSafeMarkup(elPreview, '<div class="dots-empty">读取失败：' + esc(err.message) + "</div>"); }); }
    function syncTriggerMissionSelect() { var sel = document.getElementById("wings-trg-mission");
      if (!sel) return;
      mountSafeMarkup(sel, state.missions.length
        ? state.missions.map(function (m) { return ('<option value="' + esc(m.mission_id) + '"' + (m.mission_id === state.activeMissionId ? " selected" : "") + ">" + esc(m.title || m.mission_id) + "</option>");
            }).join("")
        : '<option value="">请先在对话页新建会话</option>'); }
    function refreshMissions() { return api("/api/dots/missions").then(function (data) { state.missions = data.missions || [];
        mountSafeMarkup(elMissions, renderMissionList(state.missions, state.activeMissionId));
        syncTriggerMissionSelect();
        refreshMascotHintNotice();
        if (state.activeMissionId) { var exists = state.missions.some(function (m) { return m.mission_id === state.activeMissionId; });
          if (!exists) state.activeMissionId = ""; } }); }
    function refreshApprovals() { return Promise.all([
        api("/api/dots/approvals?status=AWAITING_APPROVAL&limit=100").catch(function () { return null; }),
        api("/api/dots/approvals?limit=40").catch(function () { return null; }),
      ]).then(function (pair) {
        var pendingData = pair[0];
        var recentData = pair[1];
        if (!pendingData && !recentData) return;
        pendingData = pendingData || {};
        recentData = recentData || {};
        var seen = {};
        var list = [];
        [].concat(pendingData.approvals || [], recentData.approvals || []).forEach(function (a) {
          if (a && a.outbox_id && !seen[a.outbox_id]) { seen[a.outbox_id] = true; list.push(a); }
        });
        state.approvals = list;
        refreshMascotHintNotice();
        var pending = list.filter(function (a) { return a.status === "AWAITING_APPROVAL"; }).length;
        var navCount = document.getElementById("dots-tab-approvals-count");
        if (navCount) { navCount.textContent = String(pending);
          navCount.hidden = pending === 0; }
        var drawerBadge = document.getElementById("wings-drawer-approvals-badge");
        if (drawerBadge) drawerBadge.textContent = String(pending);
        mountSafeMarkup(elApprovals, renderApprovalCards(list, Boolean(pendingData.signature_enforced || recentData.signature_enforced)));
        if (pending > 0 && shell.dataset.initialOutbox) { shell.dataset.initialOutbox = "";
          setDrawerOpen(true, "approvals"); } }); }
    function refreshCommitments() { return api("/api/dots/commitments").then(function (data) { var allCmts = (data && data.commitments) || [];
          state.allCommitments = allCmts;
          state.commitments = allCmts.filter(function (c) { return c && c.status === "pending"; });
          var fbMap = {};
          ((data && data.action_feedback) || []).forEach(function (fb) { if (fb && fb.action_key) fbMap[fb.action_key] = fb; });
          state.actionFeedbackByKey = fbMap;
          state.enabledChannels = (data && data.enabled_channels) || [];
          if (elCommitmentsSummary) { elCommitmentsSummary.textContent = state.commitments.length + " 项待办"; }
          if (elCommitmentsList) { mountSafeMarkup(elCommitmentsList, renderCommitmentsPanel(allCmts)); }
          hydrateProactiveCards();
          refreshMascotHintNotice(); }).catch(function () { /* ignore offline */ }); }
    if (elCommitmentsList) { elCommitmentsList.addEventListener("click", function (ev) { var cmtBtn = ev.target.closest("[data-commitment-status]");
        if (!cmtBtn) return;
        var cid = cmtBtn.dataset.commitmentId || "";
        var nextSt = cmtBtn.dataset.commitmentStatus || "completed";
        if (!cid) return;
        cmtBtn.disabled = true;
        api("/api/dots/commitments/" + encodeURIComponent(cid), { method: "PATCH", body: JSON.stringify({ status: nextSt }), })
          .then(function () { refreshCommitments(); })
          .catch(function (err) { cmtBtn.disabled = false;
            if (elTickBanner) { elTickBanner.hidden = false;
              elTickBanner.textContent = "更新待办状态失败：" + err.message; } }); }); }
    function renderFilteredMemories() { var q = state.memQuery.trim().toLowerCase();
      var band = state.memBand;
      var filtered = state.allMemories.filter(function (m) { if (band && temperatureMeta(m.temperature).band !== band) return false;
        if (q) { var hay = ((m.memory_key || "") + " " + (m.content || "") + " " + (m.layer || "")).toLowerCase();
          if (hay.indexOf(q) === -1) return false; }
        return true; });
      mountSafeMarkup(elMemories, renderMemoryCards(filtered)); }
    function refreshMemories() { var layer = document.getElementById("dots-mem-layer-filter").value || "";
      var qs = layer ? "?layer=" + encodeURIComponent(layer) : "";
      return api("/api/dots/memories" + qs).then(function (data) { state.allMemories = data.memories || [];
        state.promotionCandidates = data.promotion_candidates || [];
        var badge = document.getElementById("dots-tab-memories-count");
        if (badge) { badge.textContent = String(state.allMemories.length);
          badge.hidden = state.allMemories.length === 0; }
        if (elMemSuggestions) { var sugHtml = renderMemorySuggestions(state.allMemories, state.promotionCandidates);
          mountSafeMarkup(elMemSuggestions, sugHtml);
          elMemSuggestions.hidden = !sugHtml; }
        if (elAboutPortrait) { mountSafeMarkup(elAboutPortrait, renderMemoryPortrait(state.allMemories)); }
        renderFilteredMemories();
        refreshMascotHintNotice(); }); }
    function refreshChannels() { return api("/api/dots/channels").then(function (data) { mountSafeMarkup(elChannels, renderChannels(data)); }); }
    function refreshConnectors() { return api("/api/dots/connectors").then(function (data) { if (elConnectors) mountSafeMarkup(elConnectors, renderConnectors(data)); }); }
    function refreshMcpServers() { return api("/api/dots/mcp/servers").then(function (data) { if (elMcpServersList) mountSafeMarkup(elMcpServersList, renderMcpServers(data)); }); }
    function refreshRecipes() { return api("/api/dots/recipes").then(function (data) { var list = (data && data.recipes) || [];
      if (elRecipesList) mountSafeMarkup(elRecipesList, renderRecipesList(list));
      if (elRecipesSummary) elRecipesSummary.textContent = list.length + " 套配方"; }); }
    function updateKillSwitchUI(ks, daemonRunning) { var active = Boolean(ks && ks.active);
      if (typeof daemonRunning === "boolean") { state.daemonRunning = daemonRunning; }
      var running = state.daemonRunning;
      state.killSwitchActive = active;
      var dot = document.getElementById("wings-kill-dot");
      var card = document.getElementById("wings-kill-card");
      var title = document.getElementById("wings-kill-title");
      var desc = document.getElementById("wings-kill-desc");
      var btn = document.getElementById("wings-kill-toggle-btn");
      if (dot) dot.className = "wings-kill-dot " + (active ? "bad" : running ? "ok" : "warn");
      if (elFollowupsStatusPill) { elFollowupsStatusPill.textContent = active
          ? "已全局暂停"
          : running
            ? "后台守护中"
            : "手动巡检模式";
        elFollowupsStatusPill.className = "dots-pill " + (active ? "bad" : running ? "ok" : "neutral"); }
      if (card) card.classList.toggle("active", active);
      if (title) { title.textContent = active
          ? "🛑 全局急停开关已激活（全部自动触发已冻结）"
          : running
            ? "🛡️ 后台定时跟进守护中"
            : "⏸️ 后台定时轮询未开启（仅手动点击「立即检查一次」生效）"; }
      if (desc) { desc.textContent = active
          ? "原因：" + (ks.reason || "手动冻结") + "（操作者：" + (ks.actor || "owner") + "）"
          : running
            ? "定时巡检与触发器按预算和去重策略正常运行；紧急情况下可一键冻结所有自动触发。"
            : "当前进程未开启后台轮询线程（启动前设置 DAEDALUS_DOTS_TRIGGERS_ENABLED=1 启用）；你仍可随时手动点右上角「⚡ 立即检查一次」。"; }
      if (btn) { btn.textContent = active ? "解除全局急停" : "开启全局急停";
        btn.className = "wings-btn small " + (active ? "primary" : "danger-soft"); } }
    function refreshTriggers() { return api("/api/dots/triggers").then(function (data) { var list = data.triggers || [];
        state.triggers = list;
        refreshMascotHintNotice();
        mountSafeMarkup(elTriggersList, renderTriggersList(list));
        elTriggersSummary.textContent = list.length + " 条计划";
        var navTrg = document.getElementById("wings-nav-triggers-count");
        if (navTrg) { navTrg.textContent = String(list.length);
          navTrg.hidden = list.length === 0; }
        updateKillSwitchUI(data.kill_switch, Boolean(data.daemon_running)); }); }
    function clearActiveCiteHighlight() { document.querySelectorAll(".wmd-cite.is-active-cite").forEach(function (el) { el.classList.remove("is-active-cite"); }); }
    function closeCitationPreview(restoreFocus) { state.citeRequestSeq += 1;
      if (elCiteBox) { elCiteBox.hidden = true;
        elCiteBox.classList.remove("is-exact"); }
      clearActiveCiteHighlight();
      if (state.drawerOpenedByCite && window.innerWidth <= 1140) { setDrawerOpen(false); }
      state.drawerOpenedByCite = false;
      if (restoreFocus && state.lastCiteTrigger && document.contains(state.lastCiteTrigger)) { try { state.lastCiteTrigger.focus({ preventScroll: true }); } catch (_err) { state.lastCiteTrigger.focus(); } } }
    function openCitationPreview(citePath, citeHeading, citeHash, triggerEl) { if (!state.activeMissionId || !citePath) return;
      var reqSeq = ++state.citeRequestSeq;
      var drawerWasClosed = shell.dataset.drawerOpen !== "true";
      state.drawerOpenedByCite = drawerWasClosed;
      state.lastCiteTrigger = triggerEl || document.activeElement || null;
      clearActiveCiteHighlight();
      if (triggerEl && triggerEl.classList) triggerEl.classList.add("is-active-cite");
      setDrawerOpen(true, "artifacts");
      var artifactsPanel = document.querySelector('.dots-tab-panel[data-panel="artifacts"]');
      if (artifactsPanel) artifactsPanel.scrollTop = 0;
      if (elCiteBox) { elCiteBox.hidden = false;
        elCiteBox.classList.remove("is-exact"); }
      if (elCiteTitle) elCiteTitle.textContent = "📎 原文出处对照 · " + citePath;
      if (elCiteMeta) mountSafeMarkup(elCiteMeta, '<span class="dots-pill">加载原文片段...</span>');
      if (elCiteBody) clearNode(elCiteBody);
      if (elCiteObsidian) elCiteObsidian.hidden = true;
      if (elCiteSyncBtn) elCiteSyncBtn.hidden = true;
      state.lastCiteSnippet = null;
      var qs = "?path=" + encodeURIComponent(citePath) + "&heading=" + encodeURIComponent(citeHeading || "") + "&expected_hash=" + encodeURIComponent(citeHash || "");
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/source-snippet" + qs).then(function (snip) { if (reqSeq !== state.citeRequestSeq) return;
          state.lastCiteSnippet = snip;
          var isExact = Boolean(!snip.version_changed && snip.heading && snip.heading_found === true && snip.heading_exact === true);
          if (elCiteBox) elCiteBox.classList.toggle("is-exact", isExact);
          if (elCiteTitle) { elCiteTitle.textContent = "📎 " + (snip.path || citePath) + (snip.heading ? " · #" + snip.heading : ""); }
          if (elCiteMeta) mountSafeMarkup(elCiteMeta, renderSourceSnippetMeta(snip));
          if (elCiteBody) { mountSafeMarkup(elCiteBody, renderSourceSnippetBody(snip));
            elCiteBody.scrollTop = 0; }
          if (elCiteSyncBtn) elCiteSyncBtn.hidden = !Boolean(snip.version_changed);
          if (elCiteObsidian) { var safeCiteObs = safeObsidianUri(snip.obsidian_uri);
            if (safeCiteObs) { elCiteObsidian.href = safeCiteObs;
              elCiteObsidian.hidden = false; } else { elCiteObsidian.hidden = true; } } }).catch(function (err) { if (reqSeq !== state.citeRequestSeq) return;
          if (elCiteMeta) { mountSafeMarkup(elCiteMeta, '<span class="dots-pill bad">无法定位原文：' + esc(err.message) + "</span>"); } }); }
    function triggerStaleCitationSync(missionId, draftPath, sourcePath, heading, expectedHash) {
      if (!missionId || !draftPath || !sourcePath) return Promise.resolve();
      elComposerStatus.textContent = "正在按最新原文增量修订草稿 " + draftPath + "...";
      return api("/api/dots/missions/" + encodeURIComponent(missionId) + "/citations/sync", {
        method: "POST",
        body: JSON.stringify({ draft_path: draftPath, source_path: sourcePath, heading: heading || "", expected_hash: expectedHash || "", wait: false, actor: "owner" }),
      }).then(function (res) {
        elComposerStatus.textContent = "已启动增量同步（@" + (res.old_hash || "旧") + " → @" + (res.new_hash || "新") + "），修订前会自动留存可回滚快照";
        switchView("chat");
        return loadMissionDetail(missionId, false).then(function () { connectStream(missionId); });
      }).catch(function (err) {
        elComposerStatus.textContent = "增量同步启动失败：" + err.message;
      });
    }
    if (elCiteSyncBtn) {
      elCiteSyncBtn.addEventListener("click", function () {
        var snip = state.lastCiteSnippet;
        if (!state.activeMissionId || !snip) return;
        var candidateDraft = state.activeFilePath && state.activeFilePath.indexOf("sources/") !== 0 && state.activeFilePath !== snip.path ? state.activeFilePath : "";
        if (!candidateDraft && Array.isArray(state.workspaceFiles)) {
          var found = state.workspaceFiles.find(function (f) { return f.path && f.path.indexOf("drafts/") === 0 && f.is_markdown; });
          if (found) candidateDraft = found.path;
        }
        if (!candidateDraft) {
          elComposerStatus.textContent = "请先在右侧「产出文件」点选要修订的草稿文件，再点击一键修订。";
          return;
        }
        elCiteSyncBtn.disabled = true;
        triggerStaleCitationSync(state.activeMissionId, candidateDraft, snip.path, snip.heading, snip.expected_hash).finally(function () { elCiteSyncBtn.disabled = false; });
      });
    }
    document.getElementById("wings-cite-close").addEventListener("click", function () { closeCitationPreview(true); });
    document.addEventListener("keydown", function (ev) { if (ev.key !== "Escape") return;
      if ((modelDialog && modelDialog.open) || (advDialog && advDialog.open)) return;
      if (elCiteBox && !elCiteBox.hidden) { ev.preventDefault();
        closeCitationPreview(true); } });
    function syncBriefDayButtons() { if (btnBriefYesterday) { btnBriefYesterday.classList.toggle("active", state.briefDayMode === "yesterday"); }
      if (btnBriefToday) { btnBriefToday.classList.toggle("active", state.briefDayMode === "today"); } }
    function refreshBrief(push, scanNow) { var dayParam = state.briefDayMode === "custom" && state.briefCustomDay
          ? state.briefCustomDay
          : state.briefDayMode || "yesterday";
      var q = "?day=" + encodeURIComponent(dayParam);
      if (push) q += "&push=true";
      if (scanNow) q += "&scan=true&fetch_remote=true";
      return api("/api/dots/radar/daily-report" + q).then(function (res) { var report = res && res.report;
        var repSummary = (report && report.summary) || {};
        if (!state.briefUserSelectedDay && state.briefDayMode === "yesterday" && report && report.is_yesterday && Number(repSummary.total_activities || 0) === 0 && Number(repSummary.day_drafts_count || 0) === 0 && repSummary.has_today_activities) {
          state.briefDayMode = "today";
          syncBriefDayButtons();
          return refreshBrief(push, scanNow);
        }
        var brief = report && report.work_brief;
        var diag = (brief && brief.diagnostics) || null;
        state.lastDailyReport = report || null;
        state.lastWorkBrief = brief || null;
        state.lastDigest = diag;
        if (elBriefHero) { mountSafeMarkup(elBriefHero, renderBriefVisualHero(report, brief)); }
        if (elBriefDayInput && report && report.day && elBriefDayInput.value !== report.day) { elBriefDayInput.value = report.day; }
        if (elBriefRadarTitle && report) { elBriefRadarTitle.textContent = (report.is_yesterday ? "🏆 昨日成果与进展 · " : "🏆 成果与进展 · ") + (report.day || ""); }
        if (elBriefRadarBody) { mountSafeMarkup(elBriefRadarBody, renderDailyRadarReport(report)); }
        if (elBriefGapsDetails && brief && brief.summary) { var gapsN = Number(brief.summary.evidence_gaps_count || 0);
          var gapsSum = elBriefGapsDetails.querySelector("summary");
          if (gapsSum) gapsSum.textContent = "🔍 出处待核验提醒（" + gapsN + " 项）"; }
        if (elBriefSourcesDetails && brief && brief.summary) { var srcN = Number(brief.summary.changed_sources_count || 0);
          var srcSum = elBriefSourcesDetails.querySelector("summary");
          if (srcSum) srcSum.textContent = "📂 参考过的只读素材（" + srcN + " 份）"; }
        mountSafeMarkup(elBriefKpis, renderWorkBriefKpis(brief));
        if (elBriefDrafts) mountSafeMarkup(elBriefDrafts, renderWorkBriefDrafts(brief && brief.recent_drafts));
        if (elBriefDecisions) mountSafeMarkup(elBriefDecisions, renderWorkBriefDecisions(brief && brief.pending_decisions));
        if (elBriefGaps) mountSafeMarkup(elBriefGaps, renderWorkBriefGaps(brief && brief.evidence_gaps));
        if (elBriefSources) mountSafeMarkup(elBriefSources, renderWorkBriefSources(brief && brief.changed_sources));
        if (elBriefDiagKpis) mountSafeMarkup(elBriefDiagKpis, renderBriefKpis(diag));
        var pushNote = " · 点击展开运行指标";
        if (push && report) { if (report.push_status === "sent") { pushNote = " · 已推送工作复盘通知";
          } else if (report.push_status === "failed") { pushNote = " · 通知推送失败，请检查渠道配置"; } else { pushNote = " · 未启用通知渠道（未外发）"; } }
        elBriefMeta.textContent = brief ? (brief.day || (diag && diag.day) || "") + pushNote : "";
        mountSafeMarkup(elBriefBody, diag ? renderMd(diag.rendered_summary || "") : '<div class="dots-empty">暂无诊断摘要。</div>'); }); }
    function verifyCurrentMission() { if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/verify", { method: "POST",
        body: JSON.stringify({ auto_pause_on_drift: true, actor: "workbench_verifier" }), }).then(function (data) { mountSafeMarkup(elVerifyResult, renderVerificationReport(data.verification));
          elComposerStatus.textContent = "独立核验完成：" + statusLabel(data.verification.status);
          refreshMissions();
          loadMissionDetail(state.activeMissionId, true); }).catch(function (err) { elComposerStatus.textContent = "核验失败：" + err.message; }); }
    elStream.addEventListener("click", function (ev) { var copyCodeBtn = ev.target.closest("[data-md-copy]");
      if (copyCodeBtn) { copyToClipboard(copyCodeBtn.dataset.mdCopy, copyCodeBtn);
        return; }
      var copyTxtBtn = ev.target.closest("[data-copy-text]");
      if (copyTxtBtn) { copyToClipboard(copyTxtBtn.dataset.copyText, copyTxtBtn);
        return; }
      var exportBtn = ev.target.closest("[data-export-md]");
      if (exportBtn) { triggerDownload(exportBtn.dataset.exportName || "dae-wings-report.md", exportBtn.dataset.exportMd);
        return; }
      var dlBlobBtn = ev.target.closest("[data-download-blob]");
      if (dlBlobBtn && state.activeMissionId) { var blobSha = dlBlobBtn.dataset.downloadBlob;
        dlBlobBtn.disabled = true;
        api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/blobs/" + encodeURIComponent(blobSha))
          .then(function (res) { triggerDownload("dae-wings-full-answer-" + blobSha.slice(0, 8) + ".md", res.content || ""); })
          .catch(function (err) { elComposerStatus.textContent = "下载完整归档失败：" + err.message; }).finally(function () { dlBlobBtn.disabled = false; });
        return; }
      var citeBtn = ev.target.closest("[data-cite-path]");
      if (citeBtn) { openCitationPreview(citeBtn.dataset.citePath, citeBtn.dataset.citeHeading || "", citeBtn.dataset.citeHash || "", citeBtn);
        return; }
      var openApprBtn = ev.target.closest("[data-open-approvals]");
      if (openApprBtn) { setDrawerOpen(true, "approvals");
        refreshApprovals();
        return; }
      var openArtifactBtn = ev.target.closest("[data-open-artifact]");
      if (openArtifactBtn) { setDrawerOpen(true, "artifacts");
        openWorkspaceFile(openArtifactBtn.dataset.openArtifact);
        return; }
      var reviseArtifactBtn = ev.target.closest("[data-revise-artifact]");
      if (reviseArtifactBtn) { var revPath = reviseArtifactBtn.dataset.reviseArtifact || "";
        if (revPath && inputBox) { var prefix = "请修改 " + revPath + "：";
          if (!inputBox.value.trim()) { inputBox.value = prefix; } else if (inputBox.value.indexOf(revPath) === -1) { inputBox.value = prefix + inputBox.value.trim(); }
          autoResizeInput();
          inputBox.focus();
          if (typeof inputBox.setSelectionRange === "function") { var endPos = inputBox.value.length;
            inputBox.setSelectionRange(endPos, endPos); }
          elComposerStatus.textContent = "已定位改稿目标：" + shortFileBase(revPath); }
        return; }
      var exportArtifactBtn = ev.target.closest("[data-export-artifact]");
      if (exportArtifactBtn && state.activeMissionId) { var expPath = exportArtifactBtn.dataset.exportArtifact || "";
        if (!expPath) return;
        exportArtifactBtn.disabled = true;
        api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/file?path=" + encodeURIComponent(expPath))
          .then(function (res) { triggerDownload(shortFileBase(expPath) || "draft.md", (res && res.content) || "");
            elComposerStatus.textContent = "已导出 " + shortFileBase(expPath); }).catch(function (err) {
            elComposerStatus.textContent = "导出失败：" + err.message; }).finally(function () { exportArtifactBtn.disabled = false; });
        return; }
      var streamMemConfirm = ev.target.closest("[data-stream-mem-confirm]");
      if (streamMemConfirm) { var confirmMid = streamMemConfirm.dataset.streamMemConfirm;
        if (!confirmMid) return;
        streamMemConfirm.disabled = true;
        var confirmRow = streamMemConfirm.closest(".wings-auto-mem-row");
        api("/api/dots/memories/" + encodeURIComponent(confirmMid) + "/confirm", { method: "POST", body: JSON.stringify({ confirmed_by: "owner", pin: true }), }).then(function () { if (confirmRow) {
              confirmRow.classList.add("is-settled");
              var acts = confirmRow.querySelector(".wings-auto-mem-actions");
              if (acts) mountSafeMarkup(acts, '<span class="dots-pill ok">✓ 已记住</span>'); } else { streamMemConfirm.textContent = "✓ 已记住"; }
            refreshMemories(); }).catch(function (err) { streamMemConfirm.disabled = false;
            elComposerStatus.textContent = "确认记忆失败：" + err.message; });
        return; }
      var streamMemDelete = ev.target.closest("[data-stream-mem-delete]");
      if (streamMemDelete) { var delMid = streamMemDelete.dataset.streamMemDelete;
        if (!delMid) return;
        streamMemDelete.disabled = true;
        var delRow = streamMemDelete.closest(".wings-auto-mem-row");
        var isIgnore = streamMemDelete.dataset.streamMemIgnore === "true";
        var isEvolved = streamMemDelete.dataset.streamMemEvolved === "true";
        api("/api/dots/memories/" + encodeURIComponent(delMid), { method: "DELETE", }).then(function () { var doneLabel = isIgnore
              ? "已忽略"
              : isEvolved
                ? "已撤销（已恢复旧记忆）"
                : "已撤销";
            if (delRow) { delRow.classList.add("is-settled");
              var acts = delRow.querySelector(".wings-auto-mem-actions");
              if (acts) mountSafeMarkup(acts, '<span class="dots-pill neutral">' + esc(doneLabel) + "</span>"); } else { streamMemDelete.textContent = doneLabel; }
            refreshMemories(); }).catch(function (err) { streamMemDelete.disabled = false;
            elComposerStatus.textContent = "撤销记忆失败：" + err.message; });
        return; }
      var proactiveAcceptBtn = ev.target.closest("[data-proactive-accept]");
      if (proactiveAcceptBtn) { var proCard = proactiveAcceptBtn.closest("[data-proactive-card]");
        var actionKey = proactiveAcceptBtn.dataset.proactiveAccept || "";
        var actionType = proactiveAcceptBtn.dataset.proactiveType || "";
        var payloadObj = {};
        try { payloadObj = JSON.parse(proactiveAcceptBtn.dataset.proactiveJson || "{}"); } catch (_err) { payloadObj = {}; }
        if ((actionType === "create_reminder" || actionType === "create_checklist") && proCard) { var dueInput = proCard.querySelector("[data-proactive-due]");
          if (dueInput && dueInput.value) { var editedDueDt = new Date(dueInput.value);
            if (!isNaN(editedDueDt.getTime())) { payloadObj.due_at = editedDueDt.toISOString(); } }
          if (actionType === "create_reminder") { var timeInput = proCard.querySelector("[data-proactive-time]");
            if (timeInput && timeInput.value) { var editedDt = new Date(timeInput.value);
              if (!isNaN(editedDt.getTime())) { payloadObj.reminder_at = editedDt.toISOString(); } } } }
        if (actionType === "recall_shares" && state.activeMissionId && !payloadObj.mission_id) { payloadObj.mission_id = state.activeMissionId; }
        var originMissionId = state.activeMissionId || "";
        var originInputVal = inputBox ? String(inputBox.value || "") : "";
        proactiveAcceptBtn.disabled = true;
        api("/api/dots/proactive/actions/accept", { method: "POST", body: JSON.stringify({ action_type: actionType, action_key: actionKey, payload: payloadObj, actor: "owner", }), }).then(function (res) {
            var resEl = proCard ? proCard.querySelector("[data-proactive-result]") : null;
            var statusPill = proCard ? proCard.querySelector("[data-proactive-status-pill]") : null;
            var actWrap = proCard ? proCard.querySelector(".wings-proactive-actions") : null;
            if (res && res.commitment) { var cmt = res.commitment;
              var icsUrl = "/api/dots/commitments/" + encodeURIComponent(cmt.commitment_id) + "/ics";
              var stTxt = res.delivery_hint || (cmt.reminder_status === "scheduled" ? "已设提醒，到点通知你" : "已保存为待办清单");
              if (statusPill) { statusPill.className = "dots-pill ok";
                statusPill.textContent = cmt.reminder_status === "scheduled" ? "已安排" : "已保存"; }
              if (actWrap) actWrap.hidden = true;
              if (resEl) { resEl.hidden = false;
                mountSafeMarkup(resEl, '<span class="dots-pill ok">' + esc(stTxt) + '</span> <a class="wings-btn ghost small" href="' + esc(icsUrl) + '" download>导出日历 .ics</a> ' +
                  '<button type="button" class="wings-btn ghost small" data-commitment-status="completed" data-commitment-id="' + esc(cmt.commitment_id) + '">✓ 标记完成</button> ' +
                  '<button type="button" class="wings-btn ghost small" data-commitment-status="dismissed" data-commitment-id="' + esc(cmt.commitment_id) + '">↩ 撤销</button>'); }
              refreshCommitments(); } else if (res && Array.isArray(res.shares)) { var titles = res.shares.map(function (s) {
                  return "「" + (s.title || s.topic || s.mounted_rel_path || s.rel_path) + "」"; }).join("、");
              var stillSameMission = (state.activeMissionId || "") === originMissionId;
              var draftUntouched = Boolean(inputBox && String(inputBox.value || "") === originInputVal);
              var wrotePrompt = false;
              if (stillSameMission && draftUntouched && inputBox && res.shares.length) { inputBox.value = "请结合我之前保存的 " +
                  titles + " 继续帮我整理：" + res.shares.slice(0, 3).map(function (s) { return s.mounted_rel_path || s.rel_path; }).join(" ");
                if (typeof inputBox.focus === "function") inputBox.focus();
                wrotePrompt = true; }
              if (stillSameMission && originMissionId) { refreshWorkspaceFiles(originMissionId); }
              if (statusPill) { statusPill.className = "dots-pill ok";
                statusPill.textContent = "已挂载引用"; }
              if (actWrap) actWrap.hidden = true;
              if (resEl) { resEl.hidden = false;
                mountSafeMarkup(resEl, wrotePrompt
                  ? '<span class="dots-pill ok">已关联历史收藏：' + esc(titles || "无") + "</span>"
                  : '<span class="dots-pill ok">已挂载至原会话（未覆盖当前草稿）：' + esc(titles || "无") + "</span>"); } } else if (res && res.memory) { if (statusPill) { statusPill.className = "dots-pill ok";
                statusPill.textContent = "已记住"; }
              if (actWrap) actWrap.hidden = true;
              if (resEl) { resEl.hidden = false;
                mountSafeMarkup(resEl, '<span class="dots-pill ok">已确认记住偏好</span>'); }
              refreshMemories(); } }).catch(function (err) { proactiveAcceptBtn.disabled = false;
            if (elComposerStatus) elComposerStatus.textContent = "执行建议失败：" + err.message; });
        return; }
      var proactiveDismissBtn = ev.target.closest("[data-proactive-dismiss]");
      if (proactiveDismissBtn) { var dismissCard = proactiveDismissBtn.closest("[data-proactive-card]");
        var dismissTargets = [];
        try { var rawList = JSON.parse(proactiveDismissBtn.dataset.proactiveDismissAll || "[]");
          if (Array.isArray(rawList)) dismissTargets = rawList; } catch (_err) { dismissTargets = []; }
        if (!dismissTargets.length) { dismissTargets = [{ action_key: proactiveDismissBtn.dataset.proactiveDismiss || "", action_type: proactiveDismissBtn.dataset.proactiveType || "", },]; }
        dismissTargets = dismissTargets.filter(function (t) { return t && t.action_key; });
        proactiveDismissBtn.disabled = true;
        Promise.all(dismissTargets.map(function (t) { return api("/api/dots/proactive/actions/dismiss", { method: "POST",
              body: JSON.stringify({ action_key: t.action_key, action_type: t.action_type || "", }), }); })).then(function () {
            if (dismissCard) { var statusPill = dismissCard.querySelector("[data-proactive-status-pill]");
              if (statusPill) { statusPill.className = "dots-pill neutral";
                statusPill.textContent = "已跳过"; }
              var actWrap = dismissCard.querySelector(".wings-proactive-actions");
              if (actWrap) mountSafeMarkup(actWrap, '<span class="dots-pill neutral">已跳过，近期不再重复打扰</span>'); }
            refreshCommitments(); }).catch(function (err) { proactiveDismissBtn.disabled = false;
            if (elComposerStatus) elComposerStatus.textContent = "忽略失败：" + err.message; });
        return; }
      var cmtStatusBtn = ev.target.closest("[data-commitment-status]");
      if (cmtStatusBtn) { var targetCid = cmtStatusBtn.dataset.commitmentId || "";
        var nextCmtSt = cmtStatusBtn.dataset.commitmentStatus || "completed";
        if (!targetCid) return;
        cmtStatusBtn.disabled = true;
        api("/api/dots/commitments/" + encodeURIComponent(targetCid), { method: "PATCH", body: JSON.stringify({ status: nextCmtSt }), }).then(function () {
            var parentCard = cmtStatusBtn.closest(".wings-proactive-card");
            var labelDone = nextCmtSt === "completed" ? "✓ 已完成，停止提醒" : "已取消该待办";
            if (parentCard) { var resBox = parentCard.querySelector("[data-proactive-result]") || parentCard.querySelector(".wings-proactive-actions");
              if (resBox) mountSafeMarkup(resBox, '<span class="dots-pill neutral">' + esc(labelDone) + "</span>"); }
            refreshCommitments(); }).catch(function (err) { cmtStatusBtn.disabled = false;
            if (elComposerStatus) elComposerStatus.textContent = "更新事项失败：" + err.message; });
        return; }
      var closeTarget = ev.target.closest("[data-mascot-close]");
      if (closeTarget) { closeMascotBubble();
        return; }
      var pokeTarget = ev.target.closest("[data-mascot-poke]");
      if (pokeTarget) { triggerMascotPoke({ isReroll: false });
        return; }
      var rerollTarget = ev.target.closest("[data-mascot-reroll]");
      if (rerollTarget) { triggerMascotPoke({ isReroll: true });
        return; }
      var mascotActionBtn = ev.target.closest("[data-mascot-action]");
      if (mascotActionBtn) { var mAct = mascotActionBtn.dataset.mascotAction;
        var mMissionId = mascotActionBtn.dataset.mascotMissionId || "";
        var mPrefill = mascotActionBtn.dataset.mascotPrefill || "";
        closeMascotBubble();
        if (mAct === "brief") { switchView("brief"); } else if (mAct === "followups") { switchView("followups"); } else if (mAct === "about") { switchView("about"); } else if (mAct === "nebula") {
          var nebulaLink = document.getElementById("wings-nav-nebula");
          if (nebulaLink) nebulaLink.click(); } else if (mAct === "drawer-approvals") { setDrawerOpen(true, "approvals");
        } else if (mAct === "open-mission" && mMissionId) { loadMissionDetail(mMissionId, false); } else if (mAct === "attach") { var attachBtn = document.getElementById("wings-attach-btn");
          if (attachBtn) attachBtn.click(); } else if (mAct === "role-coder") { selectRole("coder");
          if (inputBox) inputBox.focus();
          elComposerStatus.textContent = "已切换到工程官，遇到报错或需求尽管甩过来～"; } else if (mAct === "effort-high") { setThinkingEffort("high");
          if (inputBox) inputBox.focus();
          elComposerStatus.textContent = "已切换为深度思考模式"; } else if (mAct === "prefill-input" && inputBox) { inputBox.value = mPrefill;
          autoResizeInput();
          inputBox.focus(); } else if (mAct === "focus-input" && inputBox) { inputBox.focus();
          elComposerStatus.textContent = "小鸮竖起耳朵在听，随时输入就好～"; }
        return; }
      var quick = ev.target.closest("[data-quick-prompt]");
      if (quick) { if (!ensureModelReadyForChat()) return;
        selectRole(quick.dataset.quickRole || "general");
        if (quick.dataset.quickEffort) setThinkingEffort(quick.dataset.quickEffort);
        if (quick.dataset.quickCaps) { var setCaps = quick.dataset.quickCaps.split(",");
          Object.keys(state.capabilities).forEach(function (k) { state.capabilities[k] = setCaps.indexOf(k) !== -1; });
          syncCapabilityButtons(); }
        var title = quick.dataset.quickTitle || "日常协作会话";
        var prompt = quick.dataset.quickPrompt || "";
        var quickWsCard = (document.getElementById("wings-quick-workspace").value || "").trim();
        var quickWritableCard = (document.getElementById("wings-quick-writable").value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        var cardCreatePayload = { title: title, objective: prompt, workspace_root: quickWsCard, };
        if (quickWritableCard.length) { cardCreatePayload.constraints = { writable_paths: quickWritableCard }; }
        elComposerStatus.textContent = "正在创建会话并启动...";
        api("/api/dots/missions", { method: "POST", body: JSON.stringify(cardCreatePayload), }).then(function (res) { var mid = res.mission.mission_id;
            return refreshMissions().then(function () { return loadMissionDetail(mid, false); }).then(function () {
                return api("/api/dots/missions/" + encodeURIComponent(mid) + "/chat", { method: "POST", body: JSON.stringify({ actor: "user", message: prompt, wait: false, thinking_effort: state.thinkingEffort,
                    role_preset: state.activeRole, enabled_capabilities: enabledCapabilitiesList(), }), }); }); }).then(function () { elComposerStatus.textContent = "Dae-Wings 推进中"; }).catch(function (err) {
            elComposerStatus.textContent = "启动失败：" + err.message; }); } });
    var elSidebarBackdrop = document.getElementById("wings-sidebar-backdrop");
    var elSidebarToggle = document.getElementById("wings-sidebar-toggle");
    var elMobileNewBtn = document.getElementById("wings-mobile-new-btn");
    var elRailModelBtn = document.getElementById("wings-rail-model-btn");
    var elRailThemeBtn = document.getElementById("wings-rail-theme-btn");
    var elRailAndroidBtn = document.getElementById("wings-rail-android-btn");
    var elTopAndroidBtn = document.getElementById("wings-android-native-btn");
    function setMobileSidebarOpen(open) { var isOpen = Boolean(open);
      shell.dataset.mobileSidebar = isOpen ? "open" : "closed";
      if (elSidebarBackdrop) elSidebarBackdrop.hidden = !isOpen; }
    try { if (window.innerWidth > 900 && localStorage.getItem("dae_wings_sidebar_collapsed") === "true") { shell.dataset.sidebarCollapsed = "true"; } } catch (_sbErr) { /* ignore */ }
    if (elSidebarToggle) { elSidebarToggle.addEventListener("click", function () { if (window.innerWidth <= 900) { setMobileSidebarOpen(shell.dataset.mobileSidebar !== "open"); } else {
          var nextCollapsed = shell.dataset.sidebarCollapsed !== "true";
          shell.dataset.sidebarCollapsed = nextCollapsed ? "true" : "false";
          try { localStorage.setItem("dae_wings_sidebar_collapsed", nextCollapsed ? "true" : "false"); } catch (_sbSaveErr) { /* ignore */ } } }); }
    if (elSidebarBackdrop) { elSidebarBackdrop.addEventListener("click", function () { setMobileSidebarOpen(false); }); }
    if (elMobileNewBtn) { elMobileNewBtn.addEventListener("click", function () { setMobileSidebarOpen(false);
        resetToNewChat(); }); }
    if (elRailModelBtn) { elRailModelBtn.addEventListener("click", function () { setMobileSidebarOpen(false);
        openModelDialog(); }); }
    if (elRailThemeBtn) { elRailThemeBtn.addEventListener("click", function () { applyTheme(shell.dataset.wingsTheme === "dark" ? "light" : "dark"); }); }
    if (window.DaeWingsNative && typeof window.DaeWingsNative.openSettings === "function") { if (elTopAndroidBtn) { elTopAndroidBtn.hidden = false;
        elTopAndroidBtn.addEventListener("click", function () { window.DaeWingsNative.openSettings(); }); }
      if (elRailAndroidBtn) { elRailAndroidBtn.hidden = false;
        elRailAndroidBtn.addEventListener("click", function () { setMobileSidebarOpen(false);
          window.DaeWingsNative.openSettings(); }); } }
    document.getElementById("dots-toggle-new").addEventListener("click", function () { setMobileSidebarOpen(false);
      resetToNewChat(); });
    elMissions.addEventListener("click", function (ev) { var btn = ev.target.closest("[data-mission-id]");
      if (btn) { setMobileSidebarOpen(false);
        loadMissionDetail(btn.dataset.missionId, false); } });
    function cpLen(s) { return Array.from(String(s || "")).length; }
    function isModelReady() { var picked = state.activeModelConfig;
      return Boolean(picked && picked.model && (picked.key_set || picked.loopback)); }
    function ensureModelReadyForChat() { if (state.activeModelConfig !== null && !isModelReady()) {
        elComposerStatus.textContent = "⚠️ 尚未配置可用模型连接，请先填写 API 密钥或连接本地模型后再发送";
        openModelDialog();
        return false; }
      return true; }
    function formatUserFacingError(rawMsg) { var msg = String(rawMsg || "操作失败");
      if (/no credential available for role/i.test(msg)) {
        return "尚未配置模型 API 密钥：请点右上角「配置模型」填写 API Key 或切换本地模型后重试。"; }
      return msg; }
    function submitComposer() { if (state.isSubmitting) return;
      var baseText = inputBox.value.trim();
      var baseCpLen = cpLen(baseText);
      var pendingAttachments = state.attachments.slice();
      if (!baseText && !pendingAttachments.length) return;
      if (!ensureModelReadyForChat()) return;
      var oversized = pendingAttachments.find(function (a) { return a.size > 512000; });
      if (oversized) { elComposerStatus.textContent = oversized.name + " 超过 512KB 上限，请移除或精简后再发送。";
        return; }
      var steerEl = document.getElementById("wings-steer-check");
      var isSteer = Boolean(steerEl && steerEl.checked && state.activeMissionId);
      if (!state.activeMissionId && !isSteer && state.capabilities.web) { var domElCheck = document.getElementById("wings-quick-domains");
        var domCheckVal = domElCheck ? domElCheck.value.trim() : "";
        if (!domCheckVal) { elComposerStatus.textContent = "⚠️ 已开启联网但未填写允许访问的域名，请先填写白名单域名（或关闭联网）";
          openAdvancedDialog("chat");
          syncWebDomainsHint();
          if (domElCheck) domElCheck.focus();
          return; } }
      if (isSteer && baseCpLen > 1000) { elComposerStatus.textContent = "方向调整指令上限为 1,000 字，当前 " + baseCpLen + " 字，请精简后再发送。";
        return; }
      if (!isSteer && baseCpLen > 8000) { elComposerStatus.textContent = "当前指令共 " + baseCpLen + " 字，超出单条消息上限（8,000 字）；建议存成 .md 文件通过「📎 添素材」挂载到只读区。";
        return; }
      var savePref = Boolean(elSavePrefCheck && elSavePrefCheck.checked && !isSteer);
      closeAdvancedDialog();
      setSubmitting(true);
      function uploadAndDispatch(mid) { var uploadedSources = [];
        var chain = Promise.resolve();
        pendingAttachments.forEach(function (att) { chain = chain.then(function () { if (att.status === "ingested" && att.uploadedSource) { uploadedSources.push(att.uploadedSource);
              return null; }
            return uploadSingleAttachment(mid, att).then(function (src) { if (src) uploadedSources.push(src); }); }); });
        return chain.then(function () { var sourceRefLines = uploadedSources.map(function (s) { var hs = (s.headings || []).slice(0, 4).map(function (h) { return h.text; }).join(" / ");
                  return ("[已挂载只读素材: " + s.path + " @" + s.short_hash + (hs ? " · 小标题: " + hs : "") + "]"); });
          var refBlock = sourceRefLines.length ? ("\n\n" + sourceRefLines.join("\n")) : "";
          var bodyText = baseText || "请使用 source_search 或 fs_read 阅读刚挂载到 sources/ 的只读素材，生成带 [来源: 文件#小标题 @短哈希] 出处的草稿写入 drafts/。";
          if (isSteer && cpLen(bodyText + refBlock) > 1000) {
            throw new Error("方向调整指令连同素材引用共 " + cpLen(bodyText + refBlock) + " 字，超过 1,000 字上限，请精简后再发送。");
          }
          var path = isSteer
            ? "/api/dots/missions/" + encodeURIComponent(mid) + "/steer"
            : "/api/dots/missions/" + encodeURIComponent(mid) + "/chat";
          var body = isSteer
            ? { actor: "owner", instruction: bodyText + refBlock }
            : { actor: "user", message: bodyText, user_text: baseText, attached_sources: sourceRefLines, wait: false, thinking_effort: state.thinkingEffort,
                role_preset: state.activeRole, enabled_capabilities: enabledCapabilitiesList(), save_preference: savePref, preference_rule: savePref ? extractPreferenceSummary(baseText) : "", };
          elComposerStatus.textContent = isSteer ? "正在调整方向..." : "发送中...";
          return api(path, { method: "POST", body: JSON.stringify(body) }).then(function () { state.justSentAt = Date.now();
            triggerSendWingSpread();
            inputBox.value = "";
            autoResizeInput();
            state.attachments = [];
            renderAttachmentChips();
            if (steerEl) steerEl.checked = false;
            if (elSavePrefCheck) elSavePrefCheck.checked = false;
            syncAdvancedBadge();
            elComposerStatus.textContent = isSteer
              ? "方向已调整"
              : effortLabel(state.thinkingEffort) + " · 处理中";
            refreshMissions();
            if (savePref) refreshMemories();
            return loadMissionDetail(mid, true).then(function () { if (!isSteer && shell.dataset.busy === "true" && !elStream.querySelector('[data-live-task="true"]')) { upsertLiveTaskCard(null, false); }
              if (!isSteer) maybeFollowStream("user");
              if (!state.source || state.source.readyState === 2) { connectStream(mid); } }); }); }); }
      if (!state.activeMissionId) { var quickWs = (document.getElementById("wings-quick-workspace").value || "").trim();
        var quickWritable = (document.getElementById("wings-quick-writable").value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        if (!quickWritable.length && pendingAttachments.length) { quickWritable = ["drafts/**"]; }
        var quickDomains = (document.getElementById("wings-quick-domains").value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        var createPayload = { title: (baseText || (pendingAttachments[0] && pendingAttachments[0].name) || "新对话").slice(0, 42),
          objective: (baseText || "基于 sources/ 只读素材整理可溯源草稿").slice(0, 3800), workspace_root: quickWs, };
        if (quickDomains.length || quickWritable.length) { createPayload.constraints = {};
          if (quickDomains.length) { createPayload.constraints.allowed_egress_domains = quickDomains;
            createPayload.constraints.allowed_egress_methods = ["GET"]; }
          if (quickWritable.length) { createPayload.constraints.writable_paths = quickWritable; } }
        elComposerStatus.textContent = pendingAttachments.length ? "正在创建会话并入库素材..." : "正在创建会话...";
        api("/api/dots/missions", { method: "POST", body: JSON.stringify(createPayload) }).then(function (res) {
            return refreshMissions().then(function () { return loadMissionDetail(res.mission.mission_id, false); })
              .then(function () { return uploadAndDispatch(res.mission.mission_id); }); }).catch(function (err) {
            elComposerStatus.textContent = "发送失败（已保留原输入与素材）：" + formatUserFacingError(err.message); }).finally(function () { setSubmitting(false); });
        return; }
      uploadAndDispatch(state.activeMissionId).catch(function (err) { elComposerStatus.textContent = "发送失败（已保留原输入与素材）：" + formatUserFacingError(err.message); }).finally(function () { setSubmitting(false); }); }
    document.getElementById("dots-composer").addEventListener("submit", function (ev) { ev.preventDefault();
      submitComposer(); });
    inputBox.addEventListener("keydown", function (ev) { if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === "Enter" && !ev.shiftKey && !ev.altKey) { ev.preventDefault();
        submitComposer();
        return; }
      if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") { ev.preventDefault();
        submitComposer(); } });
    inputBox.addEventListener("input", function () { closeMascotBubble(); });
    document.addEventListener("click", function (ev) { var bEl = document.getElementById("wings-mascot-bubble");
      if (!bEl || bEl.hidden) return;
      if (!ev.target.closest("#wings-mascot-stage")) { closeMascotBubble(); } });
    document.addEventListener("keydown", function (ev) { if (ev.key !== "Escape") return;
      var bEl = document.getElementById("wings-mascot-bubble");
      if (bEl && !bEl.hidden) { closeMascotBubble(); } });
    btnPause.addEventListener("click", function () { if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/pause", { method: "POST",
        body: JSON.stringify({ actor: "owner", reason: "paused_from_workbench" }), }).then(function () { refreshMissions();
        loadMissionDetail(state.activeMissionId, true); }); });
    document.getElementById("wings-verify-active-btn").addEventListener("click", verifyCurrentMission);
    btnClearTaint.addEventListener("click", function () { if (!state.activeMissionId) return;
      api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/clear-taint", { method: "POST",
        body: JSON.stringify({ actor: "owner", reason: "reviewed_in_workbench" }), }).then(function () { refreshMissions();
        loadMissionDetail(state.activeMissionId, true); }); });
    document.getElementById("wings-refresh-files").addEventListener("click", function () { if (state.activeMissionId) refreshWorkspaceFiles(state.activeMissionId); });
    elFilesList.addEventListener("click", function (ev) { var btn = ev.target.closest("[data-ws-file]");
      if (btn) openWorkspaceFile(btn.dataset.wsFile); });
    elPreview.addEventListener("click", function (ev) { var copyCodeBtn = ev.target.closest("[data-md-copy]");
      if (copyCodeBtn) { copyToClipboard(copyCodeBtn.dataset.mdCopy, copyCodeBtn);
        return; }
      var citeBtn = ev.target.closest("[data-cite-path]");
      if (citeBtn) { openCitationPreview(citeBtn.dataset.citePath, citeBtn.dataset.citeHeading || "", citeBtn.dataset.citeHash || "", citeBtn); } });
    if (elBriefBody) { elBriefBody.addEventListener("click", function (ev) { var copyCodeBtn = ev.target.closest("[data-md-copy]");
        if (copyCodeBtn) { copyToClipboard(copyCodeBtn.dataset.mdCopy, copyCodeBtn); } }); }
    var briefPanel = document.querySelector('.wings-view[data-view-panel="brief"]');
    if (briefPanel) { briefPanel.addEventListener("click", function (ev) { var syncBtn = ev.target.closest("[data-brief-sync-mission]");
        if (syncBtn) {
          syncBtn.disabled = true;
          triggerStaleCitationSync(syncBtn.dataset.briefSyncMission, syncBtn.dataset.briefSyncDraft, syncBtn.dataset.briefSyncSource, syncBtn.dataset.briefSyncHeading, syncBtn.dataset.briefSyncHash).finally(function () { syncBtn.disabled = false; });
          return;
        }
        var btn = ev.target.closest("[data-brief-open-mission]");
        if (!btn) return;
        var targetMid = btn.dataset.briefOpenMission;
        var targetFile = btn.dataset.briefOpenFile || "";
        var targetTab = btn.dataset.briefOpenTab || "artifacts";
        switchView("chat");
        loadMissionDetail(targetMid, false).then(function () { setDrawerOpen(true, targetTab);
          if (targetFile && targetTab === "artifacts") { openWorkspaceFile(targetFile); } }); }); }
    document.getElementById("wings-file-copy").addEventListener("click", function (ev) { copyToClipboard(state.activeFileContent, ev.currentTarget); });
    document.getElementById("wings-file-download").addEventListener("click", function () { var name = state.activeFilePath.split("/").pop() || "artifact.md";
      triggerDownload(name, state.activeFileContent); });
    if (elFileHistoryBtn && elFileHistoryBox) {
      elFileHistoryBtn.addEventListener("click", function () { elFileHistoryBox.hidden = !elFileHistoryBox.hidden; });
      elFileHistoryBox.addEventListener("click", function (ev) {
        var rbBtn = ev.target.closest("[data-rollback-snap]");
        if (!rbBtn || !state.activeMissionId) return;
        var snapId = rbBtn.dataset.rollbackSnap;
        if (!snapId) return;
        rbBtn.disabled = true;
        api("/api/dots/missions/" + encodeURIComponent(state.activeMissionId) + "/snapshots/" + encodeURIComponent(snapId) + "/rollback", {
          method: "POST",
          body: JSON.stringify({ actor: "owner" }),
        }).then(function (res) {
          elComposerStatus.textContent = "已回滚文件 " + (res.path || state.activeFilePath) + "（已自动保留撤销快照 " + (res.undo_snapshot_id || "") + "）";
          if (res.existed_before && res.path) { openWorkspaceFile(res.path); } else {
            elPreviewWrap.hidden = true;
            refreshWorkspaceFiles(state.activeMissionId);
          }
        }).catch(function (err) {
          elComposerStatus.textContent = "回滚失败：" + err.message;
        }).finally(function () { rbBtn.disabled = false; });
      });
    }
    document.getElementById("dots-refresh-approvals").addEventListener("click", refreshApprovals);
    elApprovals.addEventListener("click", function (ev) { var apprBtn = ev.target.closest("[data-approve-id]");
      if (apprBtn) { var card = apprBtn.closest(".dots-card");
        var sigEl = card ? card.querySelector(".dots-sig-input") : null;
        api("/api/dots/approvals/" + encodeURIComponent(apprBtn.dataset.approveId) + "/approve", { method: "POST", body: JSON.stringify({ approved_by: "owner", signature: sigEl ? sigEl.value.trim() : "",
            expected_args_digest: apprBtn.dataset.argsDigest || "", auto_resume: true, wait: false, }), }).then(function () { refreshApprovals();
            refreshMissions(); }).catch(function (err) { elComposerStatus.textContent = "签批失败：" + err.message; });
        return; }
      var rejBtn = ev.target.closest("[data-reject-id]");
      if (rejBtn) { api("/api/dots/approvals/" + encodeURIComponent(rejBtn.dataset.rejectId) + "/reject", { method: "POST",
          body: JSON.stringify({ rejected_by: "owner", reason: "rejected_in_workbench" }), }).then(function () { refreshApprovals();
          refreshMissions();
          if (state.activeMissionId) loadMissionDetail(state.activeMissionId, true);
          elComposerStatus.textContent = "已拒绝该动作，可直接发送新指令继续推进"; }).catch(function (err) {
          elComposerStatus.textContent = "拒绝失败：" + err.message; }); } });
    if (btnBriefYesterday) { btnBriefYesterday.addEventListener("click", function () { state.briefUserSelectedDay = true;
        state.briefDayMode = "yesterday";
        syncBriefDayButtons();
        refreshBrief(false); }); }
    if (btnBriefToday) { btnBriefToday.addEventListener("click", function () { state.briefUserSelectedDay = true;
        state.briefDayMode = "today";
        syncBriefDayButtons();
        refreshBrief(false); }); }
    if (elBriefDayInput) { elBriefDayInput.addEventListener("change", function () { if (!elBriefDayInput.value) return;
        state.briefUserSelectedDay = true;
        state.briefDayMode = "custom";
        state.briefCustomDay = elBriefDayInput.value;
        syncBriefDayButtons();
        refreshBrief(false); }); }
    var btnBriefRadarSync = document.getElementById("wings-brief-radar-sync");
    if (btnBriefRadarSync) { btnBriefRadarSync.addEventListener("click", function () { btnBriefRadarSync.disabled = true;
        refreshBrief(false, true).finally(function () { btnBriefRadarSync.disabled = false;
          refreshRadar(false, false); }); }); }
    if (elBriefRadarBody) { elBriefRadarBody.addEventListener("click", function (ev) { var promoteBtn = ev.target.closest("[data-radar-promote]");
        if (!promoteBtn) return;
        promoteBtn.disabled = true;
        api("/api/dots/radar/items/" + encodeURIComponent(promoteBtn.dataset.radarPromote) + "/promote", { method: "POST", })
          .then(function (res) { if (res && res.mission) { state.activeMissionId = res.mission.mission_id;
              switchView("chat");
              refreshMissions();
              loadMissionDetail(res.mission.mission_id, false); } }).finally(function () { promoteBtn.disabled = false; }); }); }
    document.getElementById("wings-brief-refresh").addEventListener("click", function () { refreshBrief(false); });
    document.getElementById("wings-brief-push").addEventListener("click", function () { refreshBrief(true); });
    document.getElementById("wings-brief-export").addEventListener("click", function () { var md = (state.lastDailyReport && state.lastDailyReport.rendered_markdown) ||
        (state.lastWorkBrief && state.lastWorkBrief.rendered_markdown) || (state.lastDigest && state.lastDigest.rendered_summary) || "";
      if (!md) return;
      var day = (state.lastDailyReport && state.lastDailyReport.day) || (state.lastWorkBrief && state.lastWorkBrief.day) || (state.lastDigest && state.lastDigest.day) || "yesterday";
      triggerDownload("dae-wings-daily-report-" + day + ".md", md); });
    document.querySelectorAll("[data-oneclick-routine]").forEach(function (btn) { btn.addEventListener("click", function () { var parts = String(btn.dataset.oneclickRoutine || "").split("|");
        if (parts.length < 2) return;
        var kind = parts[0];
        var spec = parts[1];
        var label = parts[2] || spec;
        var templateId = parts[3] || "";
        var browserTz = "";
        try { browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (_e) { browserTz = ""; }
        btn.disabled = true;
        api("/api/dots/triggers", { method: "POST", body: JSON.stringify({ mission_id: "auto", kind: kind, schedule_or_pattern: spec, template_id: templateId, name: label, timezone: browserTz,
            max_fires_per_day: templateId === "hourly_patrol" ? 24 : 4, actor: "owner", }), }).then(function (res) { elTickBanner.hidden = false;
            var tzShow = (res && res.trigger && res.trigger.timezone) || browserTz || "本地时区";
            var daemonNote = res && res.daemon_running ? "后台调度已自动启动" : "规则已保存";
            elTickBanner.textContent = "已为你开启「" + label + "」（独立任务 · 时区 " + tzShow + " · " + daemonNote + "）。";
            refreshTriggers();
            refreshMissions(); }).catch(function (err) { elTickBanner.hidden = false;
            elTickBanner.textContent = "开启失败：" + err.message; }).finally(function () { btn.disabled = false; }); }); });
    var trgForm = document.getElementById("wings-trigger-form");
    document.getElementById("wings-trigger-new-toggle").addEventListener("click", function () { trgForm.hidden = !trgForm.hidden; });
    document.getElementById("wings-trigger-cancel").addEventListener("click", function () { trgForm.hidden = true; });
    trgForm.addEventListener("submit", function (ev) { ev.preventDefault();
      var mid = document.getElementById("wings-trg-mission").value;
      if (!mid) return;
      var kindVal = document.getElementById("wings-trg-kind").value;
      var reqSecEl = document.getElementById("wings-trg-require-secret");
      var requireSecret = kindVal === "webhook" && Boolean(reqSecEl && reqSecEl.checked);
      api("/api/dots/triggers", { method: "POST", body: JSON.stringify({ mission_id: mid, kind: kindVal,
          schedule_or_pattern: document.getElementById("wings-trg-spec").value.trim(), max_fires_per_day: Number(document.getElementById("wings-trg-max").value || 12), require_secret: requireSecret, actor: "owner", }), })
        .then(function (res) { trgForm.reset();
          syncTriggerKindFormUI();
          trgForm.hidden = true;
          if (res && res.webhook_secret) {
            elTickBanner.hidden = false;
            elTickBanner.textContent = "Webhook 已创建！独立密钥仅展示这一次，请立即复制保存：X-Webhook-Secret: " + res.webhook_secret + " · 接口：" + ((res.trigger && res.trigger.webhook_path) || "");
          }
          refreshTriggers(); }).catch(function (err) { elTickBanner.hidden = false;
          elTickBanner.textContent = "创建失败：" + err.message; }); });
    document.getElementById("wings-trigger-tick-btn").addEventListener("click", function () { api("/api/dots/triggers/tick", { method: "POST" }).then(function (res) { var list = res.decisions || [];
        var fired = list.filter(function (d) { return d.fired; }).length;
        elTickBanner.hidden = false;
        elTickBanner.textContent = "巡检完成：共评估 " + list.length + " 项计划，唤醒 " + fired + " 项。";
        refreshTriggers(); }); });
    elTriggersList.addEventListener("click", function (ev) {
      var copyWh = ev.target.closest("[data-webhook-copy]");
      if (copyWh) {
        var fullUrl = (window.location && window.location.origin ? window.location.origin : "") + copyWh.dataset.webhookCopy;
        copyToClipboard(fullUrl, copyWh);
        return;
      }
      var testWh = ev.target.closest("[data-webhook-test]");
      if (testWh) {
        testWh.disabled = true;
        api("/api/dots/triggers/" + encodeURIComponent(testWh.dataset.webhookTest) + "/webhook", {
          method: "POST",
          body: JSON.stringify({ payload: { source: "workbench_test", at: new Date().toISOString() }, dedup_key: "ui_test_" + Date.now() }),
        }).then(function (res) {
          elTickBanner.hidden = false;
          var dec = (res && res.decision) || {};
          elTickBanner.textContent = dec.fired ? "Webhook 测试点火成功，已唤醒对应任务。" : ("未点火：" + (dec.reason || "已跳过"));
          refreshTriggers();
        }).catch(function (err) {
          elTickBanner.hidden = false;
          elTickBanner.textContent = "Webhook 测试失败：" + err.message;
        }).finally(function () { testWh.disabled = false; });
        return;
      }
      var btn = ev.target.closest("[data-trigger-toggle]");
      if (!btn) return;
      api("/api/dots/triggers/" + encodeURIComponent(btn.dataset.triggerToggle) + "/toggle", { method: "POST",
        body: JSON.stringify({ enabled: btn.dataset.nextEnabled === "true" }), }).then(refreshTriggers); });
    document.getElementById("wings-kill-toggle-btn").addEventListener("click", function () { api("/api/dots/kill-switch", {
        method: "POST", body: JSON.stringify({ active: !state.killSwitchActive, actor: "owner",
          reason: !state.killSwitchActive ? "activated_from_workbench" : "resumed_from_workbench", }), }).then(function (data) { updateKillSwitchUI(data.kill_switch); }); });
    document.getElementById("dots-mem-layer-filter").addEventListener("change", refreshMemories);
    document.getElementById("wings-mem-search").addEventListener("input", function (ev) { state.memQuery = ev.target.value || "";
      renderFilteredMemories(); });
    document.querySelectorAll(".wings-band-btn").forEach(function (btn) { btn.addEventListener("click", function () { state.memBand = btn.dataset.band || "";
        document.querySelectorAll(".wings-band-btn").forEach(function (b) { b.classList.toggle("active", b === btn); });
        renderFilteredMemories(); }); });
    document.getElementById("dots-mem-add-form").addEventListener("submit", function (ev) { ev.preventDefault();
      var pinned = document.getElementById("dots-mem-pin").checked;
      var layer = document.getElementById("dots-mem-layer").value;
      api("/api/dots/memories", { method: "POST", body: JSON.stringify({ layer: layer, memory_key: document.getElementById("dots-mem-key").value.trim(),
          content: document.getElementById("dots-mem-content").value.trim(), pinned: pinned, confirmed_by: pinned || layer === "procedural" ? "owner" : "", }), }).then(function () {
          document.getElementById("dots-mem-add-form").reset();
          refreshMemories(); }).catch(function (err) { elPruneBanner.hidden = false;
          elPruneBanner.textContent = "写入失败：" + err.message; }); });
    function showMemoryActionError(prefix, err) { if (elPruneBanner) { elPruneBanner.hidden = false;
        elPruneBanner.textContent = prefix + "：" + ((err && err.message) || "操作失败"); } }
    if (elMemSuggestions) { elMemSuggestions.addEventListener("click", function (ev) { var confirmBtn = ev.target.closest("[data-mem-confirm]");
        if (confirmBtn) { api("/api/dots/memories/" + encodeURIComponent(confirmBtn.dataset.memConfirm) + "/confirm", {
            method: "POST", body: JSON.stringify({ confirmed_by: "owner", pin: confirmBtn.dataset.memPinOnConfirm === "true",
            }), }).then(refreshMemories).catch(function (err) { showMemoryActionError("确认失败", err); });
          return; }
        var promoteBtn = ev.target.closest("[data-mem-promote-pin]");
        if (promoteBtn) { api("/api/dots/memories/" + encodeURIComponent(promoteBtn.dataset.memPromotePin) + "/confirm", {
            method: "POST", body: JSON.stringify({ confirmed_by: "owner", pin: true }), }).then(refreshMemories).catch(function (err) { showMemoryActionError("升格失败", err); });
          return; }
        var delBtn = ev.target.closest("[data-mem-delete]");
        if (delBtn) { api("/api/dots/memories/" + encodeURIComponent(delBtn.dataset.memDelete), { method: "DELETE", })
            .then(refreshMemories).catch(function (err) { showMemoryActionError("忽略失败", err); }); } }); }
    elMemories.addEventListener("click", function (ev) { var confirmBtn = ev.target.closest("[data-mem-confirm]");
      if (confirmBtn) { api("/api/dots/memories/" + encodeURIComponent(confirmBtn.dataset.memConfirm) + "/confirm", {
          method: "POST", body: JSON.stringify({ confirmed_by: "owner" }), }).then(refreshMemories).catch(function (err) { showMemoryActionError("确认失败", err); });
        return; }
      var reinBtn = ev.target.closest("[data-mem-reinforce]");
      if (reinBtn) { api("/api/dots/memories/" + encodeURIComponent(reinBtn.dataset.memReinforce) + "/reinforce", {
          method: "POST", body: JSON.stringify({ actor: "owner" }), }).then(refreshMemories).catch(function (err) { showMemoryActionError("升温失败", err); });
        return; }
      var evOpen = ev.target.closest("[data-mem-evolve-open]");
      if (evOpen) { var cardOpen = evOpen.closest(".dots-card");
        var box = cardOpen ? cardOpen.querySelector(".wings-evolve-box") : null;
        if (box) box.hidden = !box.hidden;
        return; }
      var evCancel = ev.target.closest("[data-mem-evolve-cancel]");
      if (evCancel) { var cardCancel = evCancel.closest(".dots-card");
        var cbox = cardCancel ? cardCancel.querySelector(".wings-evolve-box") : null;
        if (cbox) cbox.hidden = true;
        return; }
      var evSave = ev.target.closest("[data-mem-evolve-save]");
      if (evSave) { var mid = evSave.dataset.memEvolveSave;
        var cardSave = evSave.closest(".dots-card");
        var ta = cardSave ? cardSave.querySelector(".wings-evolve-input") : null;
        if (!ta || !ta.value.trim()) return;
        api("/api/dots/memories/" + encodeURIComponent(mid) + "/evolve", { method: "POST", body: JSON.stringify({ new_content: ta.value.trim(), actor: "owner", confirmed_by: "owner" }), })
          .then(refreshMemories).catch(function (err) { showMemoryActionError("演化失败", err); });
        return; }
      var delBtn = ev.target.closest("[data-mem-delete]");
      if (delBtn) { api("/api/dots/memories/" + encodeURIComponent(delBtn.dataset.memDelete), { method: "DELETE", }).then(refreshMemories).catch(function (err) { showMemoryActionError("遗忘失败", err); }); } });
    function runPrune(dryRun) { api("/api/dots/memories/prune", { method: "POST", body: JSON.stringify({ threshold: 0.15, dry_run: dryRun, actor: "owner" }), }).then(function (rep) {
        elPruneBanner.hidden = false;
        elPruneBanner.textContent = dryRun
          ? "预览结果：共评估 " + rep.evaluated + " 条，可遗忘低温记忆 " + rep.forgotten_count + " 条（保护核心底色 " + rep.protected_count + " 条）。"
          : "已清理 " + rep.forgotten_count + " 条低温记忆（保护核心底色 " + rep.protected_count + " 条）。";
        if (!dryRun) refreshMemories(); }); }
    document.getElementById("dots-mem-prune-dry").addEventListener("click", function () { runPrune(true); });
    document.getElementById("dots-mem-prune-run").addEventListener("click", function () { runPrune(false); });
    function applyBubbleGeometry(x, y, edge, savePos) { if (!elRadarOrb) return;
      elRadarOrb.style.left = x + "px";
      elRadarOrb.style.top = y + "px";
      if (edge) elRadarOrb.dataset.edge = edge;
      if (savePos) { try { localStorage.setItem("dae_wings_radar_orb_pos", JSON.stringify({ edge: edge || elRadarOrb.dataset.edge || "right", y: y })); } catch (_err) { /* ignore */ } }
      if (state.radarPanelOpen && elRadarPanel) { var anchor = computeRadarPanelAnchor(elRadarOrb.getBoundingClientRect(), window.innerWidth, window.innerHeight, 410, 520);
        elRadarPanel.style.left = anchor.left + "px";
        elRadarPanel.style.top = anchor.top + "px"; } }
    function setRadarPanelOpen(open) { state.radarPanelOpen = Boolean(open);
      if (elRadarPanel) elRadarPanel.hidden = !state.radarPanelOpen;
      if (elRadarOrb) elRadarOrb.setAttribute("aria-expanded", state.radarPanelOpen ? "true" : "false");
      if (state.radarPanelOpen && elRadarOrb && elRadarPanel) { var anchor = computeRadarPanelAnchor(elRadarOrb.getBoundingClientRect(), window.innerWidth, window.innerHeight, 410, 520);
        elRadarPanel.style.left = anchor.left + "px";
        elRadarPanel.style.top = anchor.top + "px";
        refreshRadar(false, false); } }
    function applyRadarSnapshot(snap) { state.radarSnapshot = snap || null;
      var summary = (snap && snap.summary) || {};
      state.radarItems = (snap && snap.items) || [];
      state.radarSummary = summary;
      refreshMascotHintNotice();
      var runningCount = Number(summary.running || 0);
      var attnCount = Number(summary.attention || 0) + Number(summary.pending_sync || 0);
      var orbState = runningCount > 0 ? "running" : attnCount > 0 ? "attention" : "idle";
      if (elRadarOrb) elRadarOrb.dataset.state = orbState;
      if (elRadarOrbDot) { elRadarOrbDot.className = "wings-radar-orb-dot " + orbState; }
      if (elRadarOrbLabel) { elRadarOrbLabel.textContent = runningCount > 0
            ? "进行中 " + runningCount + " 项"
            : attnCount > 0
              ? "需关注 " + attnCount + " 项"
              : "实时泡泡 · " + Number(summary.total || 0) + " 条成果"; }
      if (elRadarOrbCount) { elRadarOrbCount.textContent = String(summary.total || 0);
        elRadarOrbCount.hidden = Number(summary.total || 0) === 0; }
      if (elRadarSummary) { elRadarSummary.textContent = "进行中 " + runningCount + " · 本地Git " + (summary.local_git || 0) + " · 线上 " + (summary.remote_git || 0) + " · Agent " + (summary.local_agent || 0); }
      var items = (snap && snap.items) || [];
      var filtered = items.filter(function (it) { if (!state.radarFilter) return true;
        if (state.radarFilter === "running") { return it.status === "running" || it.status === "attention" || it.status === "pending_sync"; }
        return it.source_kind === state.radarFilter; });
      if (elRadarItems) mountSafeMarkup(elRadarItems, renderRadarItems(filtered));
      if (elRadarSourcesList) mountSafeMarkup(elRadarSourcesList, renderRadarSources(snap && snap.sources)); }
    function refreshRadar(scanNow, fetchRemote) { var parts = [];
      if (scanNow) parts.push("scan=true");
      if (fetchRemote) parts.push("fetch_remote=true");
      var url = "/api/dots/radar" + (parts.length ? "?" + parts.join("&") : "");
      return api(url).then(function (snap) { applyRadarSnapshot(snap);
          if (elRadarStatusMsg) { elRadarStatusMsg.textContent = scanNow
              ? fetchRemote
                ? "已同步本地与线上"
                : "已更新本地任务成果"
              : "侧栏轻贴 · 不打扰聊天"; } }).catch(function (err) { if (elRadarStatusMsg) elRadarStatusMsg.textContent = "同步失败：" + err.message; }); }
    if (elRadarOrb) { var savedOrbPos = null;
      try { var rawPos = localStorage.getItem("dae_wings_radar_orb_pos");
        if (rawPos) savedOrbPos = JSON.parse(rawPos); } catch (_err) { savedOrbPos = null; }
      var initEdge = savedOrbPos && savedOrbPos.edge === "left" ? "left" : "right";
      var initX = initEdge === "left" ? 0 : window.innerWidth - 50;
      var initSnap = snapBubbleToEdge(initX, savedOrbPos && typeof savedOrbPos.y === "number" ? savedOrbPos.y : window.innerHeight * 0.56, window.innerWidth, window.innerHeight, 50);
      applyBubbleGeometry(initSnap.x, initSnap.y, initSnap.edge, false);
      window.addEventListener("resize", function () { var edgeNow = elRadarOrb.dataset.edge === "left" ? "left" : "right";
        var rx = edgeNow === "left" ? 0 : window.innerWidth - 50;
        var resnap = snapBubbleToEdge(rx, parseFloat(elRadarOrb.style.top), window.innerWidth, window.innerHeight, 50);
        applyBubbleGeometry(resnap.x, resnap.y, resnap.edge, false); });
      var orbDrag = { active: false, moved: false, startX: 0, startY: 0, origLeft: 0, origTop: 0 };
      elRadarOrb.addEventListener("pointerdown", function (ev) { if (ev.button !== 0) return;
        orbDrag.active = true;
        orbDrag.moved = false;
        orbDrag.startX = ev.clientX;
        orbDrag.startY = ev.clientY;
        orbDrag.origLeft = parseFloat(elRadarOrb.style.left) || 0;
        orbDrag.origTop = parseFloat(elRadarOrb.style.top) || 0;
        elRadarOrb.classList.remove("is-snapping");
        if (elRadarOrb.setPointerCapture) { try { elRadarOrb.setPointerCapture(ev.pointerId); } catch (_err) { /* ignore */ } } });
      window.addEventListener("pointermove", function (ev) { if (!orbDrag.active) return;
        var dx = ev.clientX - orbDrag.startX;
        var dy = ev.clientY - orbDrag.startY;
        if (Math.hypot(dx, dy) > 5) { orbDrag.moved = true;
          elRadarOrb.classList.add("is-dragging"); }
        if (orbDrag.moved) { var freePos = clampFloatingOrbPos(orbDrag.origLeft + dx, orbDrag.origTop + dy, window.innerWidth, window.innerHeight, 50, 50);
          applyBubbleGeometry(freePos.x, freePos.y, elRadarOrb.dataset.edge, false); } });
      window.addEventListener("pointerup", function () { if (!orbDrag.active) return;
        var wasDrag = orbDrag.moved;
        orbDrag.active = false;
        orbDrag.moved = false;
        elRadarOrb.classList.remove("is-dragging");
        if (wasDrag) { var snapped = snapBubbleToEdge(parseFloat(elRadarOrb.style.left), parseFloat(elRadarOrb.style.top), window.innerWidth, window.innerHeight, 50);
          elRadarOrb.classList.add("is-snapping");
          applyBubbleGeometry(snapped.x, snapped.y, snapped.edge, true);
          setTimeout(function () { elRadarOrb.classList.remove("is-snapping"); }, 300); } else { setRadarPanelOpen(!state.radarPanelOpen); } }); }
    if (elRadarPanel) { document.getElementById("wings-radar-close").addEventListener("click", function () { setRadarPanelOpen(false); });
      document.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && state.radarPanelOpen) { setRadarPanelOpen(false); } });
      document.getElementById("wings-radar-scan-btn").addEventListener("click", function () { if (elRadarStatusMsg) elRadarStatusMsg.textContent = "正在扫描本地...";
        refreshRadar(true, false); });
      document.getElementById("wings-radar-remote-btn").addEventListener("click", function () { if (elRadarStatusMsg) elRadarStatusMsg.textContent = "正在拉取线上 Git...";
        refreshRadar(true, true); });
      document.getElementById("wings-radar-cfg-toggle").addEventListener("click", function () { setRadarPanelOpen(false);
        openAdvancedDialog("radar"); });
      document.getElementById("wings-radar-open-yesterday").addEventListener("click", function () { state.briefDayMode = "yesterday";
        syncBriefDayButtons();
        setRadarPanelOpen(false);
        switchView("brief"); });
      elRadarPanel.querySelectorAll("[data-radar-filter]").forEach(function (btn) { btn.addEventListener("click", function () { state.radarFilter = btn.dataset.radarFilter || "";
          elRadarPanel.querySelectorAll("[data-radar-filter]").forEach(function (b) { b.classList.toggle("active", b === btn); });
          if (state.radarSnapshot) applyRadarSnapshot(state.radarSnapshot); }); });
      document.getElementById("wings-radar-discover-btn").addEventListener("click", function () {
        api("/api/dots/radar/discover", { method: "POST", body: JSON.stringify({ auto_add: false }), }).then(function (res) { var list = (res && res.candidates) || [];
          if (!elRadarDiscoverResults) return;
          elRadarDiscoverResults.hidden = false;
          if (!list.length) { mountSafeMarkup(elRadarDiscoverResults, '<div class="dots-empty">未检测到更多常见本地仓库或 Agent 目录。</div>');
            return; }
          mountSafeMarkup(elRadarDiscoverResults, list.map(function (c) { return ('<div class="wings-radar-src-row"><div class="wings-radar-src-meta"><strong>' + esc(c.label) +
                "</strong><span>" + esc(c.path) + "</span></div>" + (c.already_added
                  ? '<span class="dots-pill ok">已监控</span>'
                  : '<button type="button" class="wings-btn primary small" data-radar-quick-add="true" data-kind="' +
                    esc(c.kind) + '" data-label="' + esc(c.label) + '" data-path="' + esc(c.path) + '" data-agent-type="' + esc(c.agent_type || "auto") + '">加入</button>') + "</div>"); }).join("")); }); });
      if (elRadarDiscoverResults) { elRadarDiscoverResults.addEventListener("click", function (ev) { var addBtn = ev.target.closest("[data-radar-quick-add]");
          if (!addBtn) return;
          addBtn.disabled = true;
          api("/api/dots/radar/sources", { method: "POST", body: JSON.stringify({ kind: addBtn.dataset.kind,
              label: addBtn.dataset.label, path: addBtn.dataset.path, agent_type: addBtn.dataset.agentType || "auto", fetch_remote: addBtn.dataset.kind === "git_repo", }), }).then(function () {
              var donePill = document.createElement("span");
              donePill.className = "dots-pill ok";
              donePill.textContent = "已加入";
              if (addBtn.parentNode) addBtn.parentNode.replaceChild(donePill, addBtn);
              refreshRadar(true, false); }).catch(function (err) { addBtn.disabled = false;
              if (elRadarStatusMsg) elRadarStatusMsg.textContent = "添加失败：" + err.message; }); }); }
      document.getElementById("wings-radar-add-form").addEventListener("submit", function (ev) { ev.preventDefault();
        var kind = document.getElementById("wings-radar-src-kind").value;
        var label = document.getElementById("wings-radar-src-label").value.trim();
        var pathVal = document.getElementById("wings-radar-src-path").value.trim();
        var fetchRemote = document.getElementById("wings-radar-src-remote").checked;
        if (!pathVal) return;
        api("/api/dots/radar/sources", { method: "POST", body: JSON.stringify({ kind: kind, label: label, path: pathVal,
            fetch_remote: fetchRemote, }), }).then(function () { document.getElementById("wings-radar-add-form").reset();
            refreshRadar(true, fetchRemote); }).catch(function (err) { if (elRadarStatusMsg) elRadarStatusMsg.textContent = "添加失败：" + err.message; }); });
      if (elRadarSourcesList) { elRadarSourcesList.addEventListener("click", function (ev) { var toggleBtn = ev.target.closest("[data-radar-toggle-src]");
          if (toggleBtn) { api("/api/dots/radar/sources/" + encodeURIComponent(toggleBtn.dataset.radarToggleSrc) + "/toggle", {
              method: "POST", body: JSON.stringify({ enabled: toggleBtn.dataset.nextEnabled === "true" }), }).then(function () { refreshRadar(false, false); });
            return; }
          var delBtn = ev.target.closest("[data-radar-del-src]");
          if (delBtn) { api("/api/dots/radar/sources/" + encodeURIComponent(delBtn.dataset.radarDelSrc), { method: "DELETE", }).then(function () { refreshRadar(false, false); }); } }); }
      if (elRadarItems) { elRadarItems.addEventListener("click", function (ev) { var openBtn = ev.target.closest("[data-radar-open-mission]");
          if (openBtn) { var mid = openBtn.dataset.radarOpenMission;
            state.activeMissionId = mid;
            setRadarPanelOpen(false);
            switchView("chat");
            loadMissionDetail(mid, false);
            return; }
          var promoteBtn = ev.target.closest("[data-radar-promote]");
          if (promoteBtn) { promoteBtn.disabled = true;
            api("/api/dots/radar/items/" + encodeURIComponent(promoteBtn.dataset.radarPromote) + "/promote", { method: "POST",
            }).then(function (res) { if (res && res.mission) { state.activeMissionId = res.mission.mission_id;
                  setRadarPanelOpen(false);
                  switchView("chat");
                  refreshMissions();
                  loadMissionDetail(res.mission.mission_id, false);
                  refreshRadar(false, false); } }).catch(function (err) { promoteBtn.disabled = false;
                if (elRadarStatusMsg) elRadarStatusMsg.textContent = "转任务失败：" + err.message; });
            return; }
          var disBtn = ev.target.closest("[data-radar-dismiss]");
          if (disBtn) { api("/api/dots/radar/items/" + encodeURIComponent(disBtn.dataset.radarDismiss) + "/dismiss", {
              method: "POST", body: JSON.stringify({ dismissed: true }), }).then(function () { refreshRadar(false, false); }); } }); } }
    function refreshMobileBridge() { if (!elMobileDevicesList && !elMobileActionsList) return Promise.resolve();
      return Promise.all([api("/api/dots/mobile/devices"), api("/api/dots/mobile/actions"),]).then(function (results) { var devs = results[0] && results[0].devices;
          var acts = results[1] && results[1].actions;
          if (elMobileDevicesList) mountSafeMarkup(elMobileDevicesList, renderMobileDevices(devs));
          if (elMobileActionsList) mountSafeMarkup(elMobileActionsList, renderMobileActions(acts));
          var devSelect = document.getElementById("wings-ma-device");
          if (devSelect) { var prevVal = devSelect.value || "android-default";
            var opts = '<option value="android-default">任意已连接手机</option>';
            (Array.isArray(devs) ? devs : []).forEach(function (d) { opts += '<option value="' + esc(d.device_id) + '">' + esc((d.name || d.device_id) + " (" + d.device_id + ")") + "</option>"; });
            mountSafeMarkup(devSelect, opts);
            if (Array.from(devSelect.options).some(function (o) { return o.value === prevVal; })) { devSelect.value = prevVal; } } }).catch(function (_err) { /* ignore */ }); }
    var mobilePairForm = document.getElementById("wings-mobile-pair-form");
    if (mobilePairForm) { mobilePairForm.addEventListener("submit", function (ev) { ev.preventDefault();
        var devName = document.getElementById("wings-mobile-dev-name").value.trim() || "我的安卓手机";
        api("/api/dots/mobile/devices", { method: "POST", body: JSON.stringify({ name: devName, platform: "android" }), }).then(function (res) { if (elMobilePairResult) { elMobilePairResult.hidden = false;
              var devId = (res.device && res.device.device_id) ? res.device.device_id : "";
              elMobilePairResult.textContent = "服务器：" + res.server_url + (devId ? " ｜ 设备ID：" + devId : "") + " ｜ 一次性配对令牌：" + res.token + (res.pair_uri ? " ｜ 配对链接：" + res.pair_uri : ""); }
            mobilePairForm.reset();
            refreshMobileBridge(); }).catch(function (err) { if (elMobilePairResult) { elMobilePairResult.hidden = false;
              elMobilePairResult.textContent = "生成配对令牌失败：" + err.message; } }); }); }
    if (elMobileDevicesList) { elMobileDevicesList.addEventListener("click", function (ev) { var btn = ev.target.closest("[data-mobile-revoke]");
        if (!btn) return;
        api("/api/dots/mobile/devices/" + encodeURIComponent(btn.dataset.mobileRevoke), { method: "DELETE", }).then(refreshMobileBridge); }); }
    var mobileActionForm = document.getElementById("wings-mobile-action-form");
    if (mobileActionForm) { mobileActionForm.addEventListener("submit", function (ev) { ev.preventDefault();
        var devEl = document.getElementById("wings-ma-device");
        var targetDevice = devEl && devEl.value ? devEl.value.trim() : "android-default";
        var targetApp = document.getElementById("wings-ma-app").value.trim();
        var actionKind = document.getElementById("wings-ma-kind").value;
        var textVal = document.getElementById("wings-ma-text").value.trim();
        var reasonVal = document.getElementById("wings-ma-reason").value.trim();
        if (!targetApp) return;
        api("/api/dots/mobile/actions", { method: "POST", body: JSON.stringify({ device_id: targetDevice || "android-default",
            target_app: targetApp, action_kind: actionKind, payload: textVal ? { text: textVal } : {}, reason: reasonVal, }), }).then(function () { mobileActionForm.reset();
          refreshMobileBridge(); }); }); }
    if (elMobileActionsList) { elMobileActionsList.addEventListener("click", function (ev) { var onErr = function (err) { if (elMobilePairResult) { elMobilePairResult.hidden = false; elMobilePairResult.textContent = "手机动作操作失败：" + (err && err.message ? err.message : String(err)); } refreshMobileBridge(); };
        var appBtn = ev.target.closest("[data-ma-approve]");
        if (appBtn) { api("/api/dots/mobile/actions/" + encodeURIComponent(appBtn.dataset.maApprove) + "/approve", { method: "POST", body: JSON.stringify({ approved_by: "owner" }), }).then(refreshMobileBridge).catch(onErr);
          return; }
        var rejBtn = ev.target.closest("[data-ma-reject]");
        if (rejBtn) { api("/api/dots/mobile/actions/" + encodeURIComponent(rejBtn.dataset.maReject) + "/reject", {
            method: "POST", body: JSON.stringify({ rejected_by: "owner", reason: "rejected_in_workbench" }), }).then(refreshMobileBridge).catch(onErr);
          return; }
        var recBtn = ev.target.closest("[data-ma-reconcile]");
        if (recBtn) { api("/api/dots/mobile/actions/" + encodeURIComponent(recBtn.dataset.maReconcile) + "/reconcile", {
            method: "POST", body: JSON.stringify({ outcome: recBtn.dataset.maOutcome || "FAILED", actor: "owner", note: "reconciled_in_workbench", expected_claim_token: recBtn.dataset.maClaimToken || "", }),
          }).then(refreshMobileBridge).catch(onErr); } }); }
    var connForm = document.getElementById("wings-connector-form");
    var connToggle = document.getElementById("wings-conn-new-toggle");
    var connCancel = document.getElementById("wings-conn-cancel");
    if (connToggle && connForm) connToggle.addEventListener("click", function () { connForm.hidden = !connForm.hidden; });
    if (connCancel && connForm) connCancel.addEventListener("click", function () { connForm.hidden = true; });
    if (connForm) {
      connForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var tools = document.getElementById("wings-conn-tools").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        var domains = document.getElementById("wings-conn-domains").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        api("/api/dots/connectors", {
          method: "POST",
          body: JSON.stringify({
            connector_id: document.getElementById("wings-conn-id").value.trim(),
            name: document.getElementById("wings-conn-name").value.trim(),
            allowed_tools: tools,
            allowed_domains: domains,
            secret_env: document.getElementById("wings-conn-env").value.trim(),
            secret_value: document.getElementById("wings-conn-secret").value,
            persist_secret: Boolean(document.getElementById("wings-conn-persist").checked),
          }),
        }).then(function (res) {
          connForm.reset();
          connForm.hidden = true;
          if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "已保存连接器「" + ((res.connector && res.connector.name) || "") + "」（凭据绝不明文落盘）。"; }
          refreshConnectors();
        }).catch(function (err) {
          if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "保存连接器失败：" + err.message; }
        });
      });
    }
    if (elConnectors) {
      elConnectors.addEventListener("click", function (ev) {
        var delBtn = ev.target.closest("[data-conn-delete]");
        if (!delBtn) return;
        api("/api/dots/connectors/" + encodeURIComponent(delBtn.dataset.connDelete), { method: "DELETE" }).then(refreshConnectors).catch(function (err) {
          if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "移除失败：" + err.message; }
        });
      });
    }
    var mcpForm = document.getElementById("wings-mcp-form");
    var mcpToggle = document.getElementById("wings-mcp-new-toggle");
    var mcpCancel = document.getElementById("wings-mcp-cancel");
    var mcpTransportSel = document.getElementById("wings-mcp-transport");
    function syncMcpTransportUI() {
      var isHttp = mcpTransportSel && mcpTransportSel.value === "http";
      var cmdRow = document.getElementById("wings-mcp-cmd-row");
      var urlRow = document.getElementById("wings-mcp-url-row");
      var domRow = document.getElementById("wings-mcp-domains-row");
      var lbRow = document.getElementById("wings-mcp-loopback-row");
      if (cmdRow) cmdRow.hidden = Boolean(isHttp);
      if (urlRow) urlRow.hidden = !isHttp;
      if (domRow) domRow.hidden = !isHttp;
      if (lbRow) lbRow.hidden = !isHttp;
    }
    if (mcpTransportSel) { mcpTransportSel.addEventListener("change", syncMcpTransportUI); syncMcpTransportUI(); }
    if (mcpToggle && mcpForm) mcpToggle.addEventListener("click", function () { mcpForm.hidden = !mcpForm.hidden; syncMcpTransportUI(); });
    if (mcpCancel && mcpForm) mcpCancel.addEventListener("click", function () { mcpForm.hidden = true; });
    if (mcpForm) {
      mcpForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var tr = mcpTransportSel ? mcpTransportSel.value : "stdio";
        var cmdParts = document.getElementById("wings-mcp-cmd").value.trim().split(/\s+/).filter(Boolean);
        var domParts = document.getElementById("wings-mcp-domains").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        api("/api/dots/mcp/servers", {
          method: "POST",
          body: JSON.stringify({
            server_id: document.getElementById("wings-mcp-id").value.trim(),
            name: document.getElementById("wings-mcp-name").value.trim(),
            transport: tr,
            command: tr === "stdio" ? cmdParts : [],
            url: tr === "http" ? document.getElementById("wings-mcp-url").value.trim() : "",
            allowed_domains: tr === "http" ? domParts : [],
            allow_loopback: tr === "http" && Boolean(document.getElementById("wings-mcp-loopback").checked),
            connector_id: document.getElementById("wings-mcp-connector").value.trim(),
            default_risk: document.getElementById("wings-mcp-risk").value,
            tainted_output: Boolean(document.getElementById("wings-mcp-taint").checked),
            enabled: true,
          }),
        }).then(function (res) {
          mcpForm.reset();
          syncMcpTransportUI();
          mcpForm.hidden = true;
          if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "已登记 MCP 服务器「" + ((res.server && res.server.name) || "") + "」，请点「🔎 探测工具」发现能力并在对话中开启「🔌 MCP 工具」。"; }
          refreshMcpServers();
        }).catch(function (err) {
          if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "登记 MCP 失败：" + err.message; }
        });
      });
    }
    if (elMcpServersList) {
      elMcpServersList.addEventListener("click", function (ev) {
        var probeBtn = ev.target.closest("[data-mcp-probe]");
        if (probeBtn) {
          probeBtn.disabled = true;
          api("/api/dots/mcp/servers/" + encodeURIComponent(probeBtn.dataset.mcpProbe) + "/probe", { method: "POST" }).then(function (res) {
            if (elIntegrationsBanner) {
              elIntegrationsBanner.hidden = false;
              elIntegrationsBanner.textContent = res.ok
                ? "探测成功：发现 " + ((res.server && res.server.tools_count) || 0) + " 个受控 MCP 工具。"
                : "探测失败：" + (res.error || "连接异常");
            }
            refreshMcpServers();
          }).catch(function (err) {
            if (elIntegrationsBanner) { elIntegrationsBanner.hidden = false; elIntegrationsBanner.textContent = "探测异常：" + err.message; }
          }).finally(function () { probeBtn.disabled = false; });
          return;
        }
        var togBtn = ev.target.closest("[data-mcp-toggle]");
        if (togBtn) {
          api("/api/dots/mcp/servers/" + encodeURIComponent(togBtn.dataset.mcpToggle) + "/toggle", {
            method: "POST",
            body: JSON.stringify({ enabled: togBtn.dataset.nextEnabled === "true" }),
          }).then(refreshMcpServers);
          return;
        }
        var delBtn = ev.target.closest("[data-mcp-delete]");
        if (delBtn) {
          api("/api/dots/mcp/servers/" + encodeURIComponent(delBtn.dataset.mcpDelete), { method: "DELETE" }).then(refreshMcpServers);
        }
      });
    }
    var rcpForm = document.getElementById("wings-recipe-form");
    var rcpToggle = document.getElementById("wings-recipe-new-toggle");
    var rcpCancel = document.getElementById("wings-recipe-cancel");
    if (rcpToggle && rcpForm) rcpToggle.addEventListener("click", function () { rcpForm.hidden = !rcpForm.hidden; });
    if (rcpCancel && rcpForm) rcpCancel.addEventListener("click", function () { rcpForm.hidden = true; });
    if (rcpForm) {
      rcpForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var rawLines = document.getElementById("wings-rcp-steps").value.split("\n").map(function (s) { return s.trim(); }).filter(Boolean);
        var steps = rawLines.map(function (ln, idx) {
          var parts = ln.split("|");
          return {
            step_id: "step_" + (idx + 1),
            title: (parts[0] || ("步骤 " + (idx + 1))).trim(),
            instruction: (parts.slice(1).join("|") || parts[0] || ln).trim(),
          };
        });
        var caps = document.getElementById("wings-rcp-caps").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        api("/api/dots/recipes", {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("wings-rcp-name").value.trim(),
            description: document.getElementById("wings-rcp-desc").value.trim(),
            category: document.getElementById("wings-rcp-category").value,
            output_path: document.getElementById("wings-rcp-output").value.trim(),
            enabled_capabilities: caps.length ? caps : ["files_read", "files_write", "memory"],
            steps: steps,
          }),
        }).then(function () {
          rcpForm.reset();
          rcpForm.hidden = true;
          elTickBanner.hidden = false;
          elTickBanner.textContent = "自定义多步骤配方已保存，可随时一键运行或绑定定时任务。";
          refreshRecipes();
        }).catch(function (err) {
          elTickBanner.hidden = false;
          elTickBanner.textContent = "保存配方失败：" + err.message;
        });
      });
    }
    if (elRecipesList) {
      elRecipesList.addEventListener("click", function (ev) {
        var runBtn = ev.target.closest("[data-recipe-run]");
        if (runBtn) {
          runBtn.disabled = true;
          api("/api/dots/recipes/" + encodeURIComponent(runBtn.dataset.recipeRun) + "/run", {
            method: "POST",
            body: JSON.stringify({ mission_id: "auto", wait: false, actor: "owner" }),
          }).then(function (res) {
            if (res && res.mission_id) {
              state.activeMissionId = res.mission_id;
              switchView("chat");
              refreshMissions().then(function () { loadMissionDetail(res.mission_id, false).then(function () { connectStream(res.mission_id); }); });
            }
          }).catch(function (err) {
            elTickBanner.hidden = false;
            elTickBanner.textContent = "运行配方失败：" + err.message;
          }).finally(function () { runBtn.disabled = false; });
          return;
        }
        var schedBtn = ev.target.closest("[data-recipe-schedule]");
        if (schedBtn) {
          schedBtn.disabled = true;
          var tz = "";
          try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (_e) { tz = ""; }
          api("/api/dots/recipes/" + encodeURIComponent(schedBtn.dataset.recipeSchedule) + "/schedule", {
            method: "POST",
            body: JSON.stringify({ mission_id: "auto", timezone: tz, actor: "owner" }),
          }).then(function (res) {
            elTickBanner.hidden = false;
            elTickBanner.textContent = "已将配方绑定为自动化跟进规则（" + ((res.trigger && res.trigger.schedule_or_pattern) || "") + "）。";
            refreshTriggers();
            refreshMissions();
          }).catch(function (err) {
            elTickBanner.hidden = false;
            elTickBanner.textContent = "绑定定时规则失败：" + err.message;
          }).finally(function () { schedBtn.disabled = false; });
          return;
        }
        var delBtn = ev.target.closest("[data-recipe-delete]");
        if (delBtn) {
          api("/api/dots/recipes/" + encodeURIComponent(delBtn.dataset.recipeDelete), { method: "DELETE" }).then(refreshRecipes);
        }
      });
    }
    bindWelcomeMascotParallax();
    refreshMissions().then(function () { if (state.activeMissionId) loadMissionDetail(state.activeMissionId, false); });
    refreshApprovals();
    refreshMemories();
    refreshCommitments();
    refreshTriggers();
    refreshRecipes();
    refreshChannels();
    refreshConnectors();
    refreshMcpServers();
    refreshModelStatus();
    refreshRadar(false, false);
    setInterval(function () { if (document.visibilityState === "visible") { refreshRadar(true, false); } }, 45000); }); })(typeof window !== "undefined" ? window : globalThis);
