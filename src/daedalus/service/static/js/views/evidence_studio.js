/**
 * C07 Dual-Pane Evidence & Revision Studio + Truth Seal + C08 Red-Team Panel (P1-REQ-26).
 * 100% safe DOM construction via `dom.js`.
 */
import { el, replaceChildren, sanitizeHref, svgIcon } from "../dom.js";

const CITE_REGEX = /\[来源:\s*([^\]@#\n]+?)(?:#([^\]@\n]+?))?(?:\s*@([A-Za-z0-9_-]{4,64}))?\s*\]/g;

export const EXPORT_FORMATS = Object.freeze([
  { id: "html", label: "离线 HTML（含印章）" },
  { id: "md", label: "净化 Markdown (.md)" },
  { id: "docx", label: "Word 文档 (.docx)" },
  { id: "xlsx", label: "Excel 表格 (.xlsx)" },
  { id: "ics", label: "日程待办 (.ics)" },
  { id: "zip", label: "自验真证据包 (.zip)" },
]);

/**
 * Extract all `[来源: path#heading @short_hash]` citations from draft markdown text.
 */
export function parseDraftCitations(draftText) {
  const lines = String(draftText || "").split(/\r?\n/);
  const out = [];
  lines.forEach((line, idx) => {
    CITE_REGEX.lastIndex = 0;
    let m;
    while ((m = CITE_REGEX.exec(line)) !== null) {
      const path = String(m[1] || "").trim();
      const heading = String(m[2] || "").trim();
      const hash = String(m[3] || "").trim();
      out.push({
        key: `${path}#${heading}@${hash}`,
        raw: m[0],
        line: idx + 1,
        path,
        heading,
        short_hash: hash,
      });
    }
  });
  return out;
}

/**
 * Determine visual state (`verified` | `stale` | `broken`) of a citation against `truth_seal`.
 */
export function classifyCitationState(citation, truthSeal) {
  if (!citation) return "broken";
  const seal = truthSeal && typeof truthSeal === "object" ? truthSeal : null;
  if (!seal) return "verified";

  const brokenList = Array.isArray(seal.broken_citations) ? seal.broken_citations : [];
  const staleList = Array.isArray(seal.stale_citations) ? seal.stale_citations : [];
  const missingFiles = Array.isArray(seal.missing_files) ? seal.missing_files : [];

  const matchesList = (list) =>
    list.some((item) => {
      if (typeof item === "string") {
        return item.includes(citation.path) || (citation.short_hash && item.includes(citation.short_hash));
      }
      if (item && typeof item === "object") {
        const samePath = item.path === citation.path || item.source_path === citation.path;
        const sameHash = !item.short_hash || !citation.short_hash || item.short_hash === citation.short_hash;
        return samePath && sameHash;
      }
      return false;
    });

  if (matchesList(brokenList) || missingFiles.includes(citation.path)) {
    return "broken";
  }
  if (matchesList(staleList)) {
    return "stale";
  }
  if (Number(seal.broken_citations_count || 0) > 0 && Number(seal.verified_citations || 0) === 0) {
    return "broken";
  }
  if (Number(seal.stale_citations_count || 0) > 0 && Number(seal.verified_citations || 0) === 0) {
    return "stale";
  }
  return "verified";
}

/**
 * Normalize Truth Seal payload into display-ready summary metrics.
 */
export function formatTruthSealSummary(seal) {
  const s = seal && typeof seal === "object" ? seal : {};
  const grade = String(s.seal_grade || "INCONCLUSIVE").toUpperCase();
  const verStatus = String(s.verification_status || "INCONCLUSIVE").toUpperCase();
  const ratio = Number.isFinite(Number(s.evidence_coverage_ratio))
    ? Math.max(0, Math.min(1, Number(s.evidence_coverage_ratio)))
    : 0;
  const brokenCount = Number(s.broken_citations_count || 0);
  const staleCount = Number(s.stale_citations_count || 0);
  const conflictCount = Number(s.conflict_count || 0);
  const uncitedCount = Number(s.uncited_claims_count || 0);
  const missingHeadingCount = Number(s.missing_heading_count || 0);
  const taintedContext = Boolean(s.tainted_context);

  let tone = "warn";
  if (verStatus === "DRIFT_DETECTED" || grade === "PARTIAL" || brokenCount > 0) {
    tone = "bad";
  } else if (grade === "VERIFIED" && verStatus === "VERIFIED" && !taintedContext) {
    tone = "ok";
  }

  const labelMap = {
    VERIFIED: "已验真",
    GENERATED: "已生成",
    NEEDS_CONFIRMATION: "待人工复核",
    PARTIAL: "部分完成（存在缺口）",
    EXECUTED: "已执行",
    REPLIED: "已回复",
  };

  return {
    seal_grade: grade,
    seal_label: String(s.seal_label || labelMap[grade] || grade),
    verification_status: verStatus,
    coveragePct: Math.round(ratio * 100),
    citedClaims: Number(s.cited_claims || 0),
    totalCheckedClaims: Number(s.total_checked_claims || 0),
    verifiedCitations: Number(s.verified_citations || 0),
    totalCitations: Number(s.total_citations || 0),
    brokenCount,
    staleCount,
    missingHeadingCount,
    uncitedCount,
    conflictCount,
    taintedContext,
    sealDigest: String(s.seal_digest || ""),
    sealDigestShort: String(s.seal_digest || "").slice(0, 12),
    verifiedAt: String(s.verified_at || ""),
    tone,
  };
}

/**
 * Render Truth Seal summary card strictly via `dom.js`.
 */
export function renderTruthSealCard(seal, doc = typeof document !== "undefined" ? document : null) {
  const m = formatTruthSealSummary(seal);
  const metrics = [
    { label: "证据覆盖率", value: `${m.coveragePct}%`, cls: m.coveragePct >= 80 ? "ok" : "warn" },
    { label: "已验真引用", value: `${m.verifiedCitations}/${m.totalCitations}`, cls: "neutral" },
    { label: "断链引用", value: String(m.brokenCount), cls: m.brokenCount > 0 ? "bad" : "ok" },
    { label: "过期引用", value: String(m.staleCount), cls: m.staleCount > 0 ? "warn" : "neutral" },
    { label: "口径冲突", value: String(m.conflictCount), cls: m.conflictCount > 0 ? "warn" : "neutral" },
    { label: "无据断言", value: String(m.uncitedCount), cls: m.uncitedCount > 0 ? "warn" : "neutral" },
  ];

  return el(
    "div",
    {
      className: `wings-seal-card tone-${m.tone}`,
      dataset: {
        sealGrade: m.seal_grade,
        verificationStatus: m.verification_status,
        tainted: m.taintedContext ? "true" : "false",
      },
    },
    [
      el(
        "div",
        { className: "wings-seal-head" },
        [
          el(
            "div",
            { className: "wings-seal-title" },
            [
              svgIcon(m.tone === "ok" ? "verified" : m.tone === "bad" ? "warning" : "shield", { size: 18 }, doc),
              el("strong", null, `真相验真印章 · ${m.seal_label}`, doc),
            ],
            doc
          ),
          el(
            "div",
            { className: "wings-seal-badges" },
            [
              el("span", { className: `dots-pill ${m.tone}` }, m.seal_grade, doc),
              m.taintedContext
                ? el("span", { className: "dots-pill warn" }, "含外部污点上下文", doc)
                : el("span", { className: "dots-pill ok" }, "洁净上下文", doc),
            ],
            doc
          ),
        ],
        doc
      ),
      el(
        "div",
        { className: "wings-seal-grid" },
        metrics.map((item) =>
          el(
            "div",
            { className: "wings-seal-metric" },
            [
              el("span", { className: "wings-seal-m-lbl" }, item.label, doc),
              el("strong", { className: `wings-seal-m-val ${item.cls}` }, item.value, doc),
            ],
            doc
          )
        ),
        doc
      ),
      m.sealDigestShort
        ? el(
            "div",
            { className: "wings-seal-foot" },
            [
              el("span", { className: "mono" }, `SHA-256: ${m.sealDigestShort}`, doc),
              m.verifiedAt ? el("span", { className: "wings-sub" }, m.verifiedAt.replace("T", " ").slice(0, 19), doc) : null,
            ],
            doc
          )
        : null,
    ],
    doc
  );
}

/**
 * Render draft text with interactive clickable citation chips strictly via `dom.js`.
 */
export function renderDraftWithCitations(
  draftText,
  truthSeal,
  { activeCiteKey = "", onSelectCitation = null, doc = typeof document !== "undefined" ? document : null } = {}
) {
  const lines = String(draftText || "").split(/\r?\n/);
  const rows = lines.map((line, idx) => {
    const lineNum = idx + 1;
    const parts = [];
    CITE_REGEX.lastIndex = 0;
    let lastPos = 0;
    let match;
    while ((match = CITE_REGEX.exec(line)) !== null) {
      if (match.index > lastPos) {
        parts.push(line.slice(lastPos, match.index));
      }
      const cite = {
        key: `${String(match[1] || "").trim()}#${String(match[2] || "").trim()}@${String(match[3] || "").trim()}`,
        raw: match[0],
        line: lineNum,
        path: String(match[1] || "").trim(),
        heading: String(match[2] || "").trim(),
        short_hash: String(match[3] || "").trim(),
      };
      const state = classifyCitationState(cite, truthSeal);
      const isSelected = Boolean(activeCiteKey && activeCiteKey === cite.key);
      const badgeLabel =
        cite.path + (cite.heading ? `#${cite.heading}` : "") + (cite.short_hash ? ` @${cite.short_hash}` : "");
      const stateText = state === "verified" ? "已验真" : state === "stale" ? "已过期" : "断链";

      parts.push(
        el(
          "button",
          {
            type: "button",
            className: `wings-studio-cite state-${state}${isSelected ? " is-selected" : ""}`,
            dataset: {
              citeKey: cite.key,
              citePath: cite.path,
              citeHeading: cite.heading,
              citeHash: cite.short_hash,
              citeState: state,
            },
            title: `${stateText} · 点击右侧定位冻结原文`,
            listeners: {
              click: () => {
                if (typeof onSelectCitation === "function") onSelectCitation(cite);
              },
            },
          },
          [
            svgIcon(state === "verified" ? "verified" : "warning", { size: 12 }, doc),
            el("span", null, badgeLabel, doc),
          ],
          doc
        )
      );
      lastPos = match.index + match[0].length;
    }
    if (lastPos < line.length) {
      parts.push(line.slice(lastPos));
    }
    if (!parts.length) parts.push("\u00a0");

    return el(
      "div",
      { className: "wings-studio-line", dataset: { line: String(lineNum) } },
      [
        el("span", { className: "wings-studio-ln" }, String(lineNum), doc),
        el("span", { className: "wings-studio-code" }, parts, doc),
      ],
      doc
    );
  });

  return el("div", { className: "wings-studio-draft-lines" }, rows, doc);
}

/**
 * Render right-pane frozen source anchor snippet strictly via `dom.js`.
 */
export function renderSourceAnchorPane(snippet, { doc = typeof document !== "undefined" ? document : null } = {}) {
  if (!snippet) {
    return el(
      "div",
      { className: "dots-empty" },
      "点击左栏草稿中的任意引用徽章，即可在此联动高亮冻结原文片段、行号与 @short_hash。",
      doc
    );
  }
  const versionChanged = Boolean(snippet.version_changed);
  const headingExact = Boolean(snippet.heading_exact);
  const headingFound = Boolean(snippet.heading_found);
  const statusText = versionChanged
    ? "源文件已变更（引用版本过期）"
    : snippet.heading && !headingFound
      ? "文件版本一致，未定位到该小节"
      : "冻结原文版本一致";
  const statusCls = versionChanged ? "bad" : snippet.heading && !headingFound ? "warn" : "ok";

  const rawLines = String(snippet.snippet || "").split(/\r?\n/);
  const startLine = Number(snippet.line_start || 1);
  const shouldPulse = !versionChanged && headingFound && headingExact;

  const obsidianHref = snippet.obsidian_uri ? sanitizeHref(snippet.obsidian_uri) : "";

  return el(
    "div",
    { className: "wings-anchor-view", dataset: { sourcePath: String(snippet.path || "") } },
    [
      el(
        "div",
        { className: "wings-anchor-meta" },
        [
          el("strong", { className: "mono" }, String(snippet.path || ""), doc),
          snippet.heading ? el("span", { className: "dots-pill neutral" }, `#${snippet.heading}`, doc) : null,
          snippet.short_hash ? el("code", { className: "wings-inline-hash" }, `@${snippet.short_hash}`, doc) : null,
          el("span", { className: `dots-pill ${statusCls}` }, statusText, doc),
          obsidianHref
            ? el("a", { className: "wings-btn ghost small", href: obsidianHref }, "在 Obsidian 打开", doc)
            : null,
        ],
        doc
      ),
      el(
        "div",
        { className: "wings-anchor-lines" },
        rawLines.map((ln, idx) =>
          el(
            "div",
            {
              className: `wings-anchor-line${shouldPulse && idx === 0 ? " is-target-pulse" : ""}`,
              dataset: { line: String(startLine + idx) },
            },
            [
              el("span", { className: "wings-studio-ln" }, String(startLine + idx), doc),
              el("span", { className: "wings-studio-code" }, ln || "\u00a0", doc),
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

/**
 * Render C08 Red-Team findings & rollbackable patch actions strictly via `dom.js`.
 */
export function renderRedteamPanel(
  report,
  { onApplyPatch = null, doc = typeof document !== "undefined" ? document : null } = {}
) {
  if (!report) {
    return el("div", { className: "dots-empty" }, "点击「只读红队挑刺」对当前草稿执行零写权限证据与逻辑审校。", doc);
  }
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const failedClosed = String(report.status || "").toUpperCase() === "FAILED_CLOSED";

  const head = el(
    "div",
    { className: "wings-rt-head" },
    [
      el(
        "div",
        { className: "wings-rt-title" },
        [
          svgIcon("redteam", { size: 15 }, doc),
          el("strong", null, report.summary || `红队质询单（${findings.length} 项）`, doc),
        ],
        doc
      ),
      el(
        "span",
        { className: `dots-pill ${failedClosed ? "warn" : findings.length ? "warn" : "ok"}` },
        failedClosed ? "FAILED_CLOSED（保留确定性审计）" : `预算 ${report.tokens_used || 0}/${report.token_budget || 8000}`,
        doc
      ),
    ],
    doc
  );

  if (!findings.length) {
    return el(
      "div",
      { className: "wings-rt-box" },
      [
        head,
        el(
          "div",
          { className: "dots-empty" },
          failedClosed ? "审校降级，未返回额外模型质询项。" : "未发现高危缺口或口径冲突。",
          doc
        ),
      ],
      doc
    );
  }

  const list = findings.map((f) => {
    const sev = String(f.severity || "minor").toLowerCase();
    const sevCls = sev === "critical" ? "bad" : sev === "major" ? "warn" : "neutral";
    const patch = f.suggested_patch && typeof f.suggested_patch === "object" ? f.suggested_patch : null;

    return el(
      "div",
      { className: "wings-rt-finding", dataset: { findingId: String(f.finding_id || ""), severity: sev } },
      [
        el(
          "div",
          { className: "wings-rt-f-head" },
          [
            el("span", { className: `dots-pill ${sevCls}` }, sev.toUpperCase(), doc),
            el("span", { className: "dots-pill neutral" }, String(f.category || "evidence"), doc),
            f.draft_line ? el("span", { className: "wings-sub mono" }, `L${f.draft_line}`, doc) : null,
          ],
          doc
        ),
        f.excerpt ? el("blockquote", { className: "wings-rt-excerpt" }, String(f.excerpt), doc) : null,
        el("p", { className: "wings-rt-challenge" }, String(f.challenge || ""), doc),
        f.evidence_ref ? el("div", { className: "wings-sub mono" }, `关联证据：${f.evidence_ref}`, doc) : null,
        patch && patch.target_text
          ? el(
              "div",
              { className: "wings-rt-actions" },
              [
                el(
                  "button",
                  {
                    type: "button",
                    className: "wings-btn primary small",
                    dataset: { applyFinding: String(f.finding_id || "") },
                    listeners: {
                      click: () => {
                        if (typeof onApplyPatch === "function") onApplyPatch(f, report);
                      },
                    },
                  },
                  "应用可回滚局部修订",
                  doc
                ),
              ],
              doc
            )
          : null,
      ],
      doc
    );
  });

  return el("div", { className: "wings-rt-box" }, [head, ...list], doc);
}

/**
 * Controller for the interactive Dual-Pane Evidence & Revision Studio view.
 */
export function createEvidenceStudioView({
  rootEl,
  api,
  store,
  toast,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!rootEl || !doc) {
    return { refresh: async () => {}, runRedteam: async () => {} };
  }

  const draftSelect = rootEl.querySelector("#wings-studio-draft-select");
  const sealBox = rootEl.querySelector("#wings-studio-seal-box");
  const draftPane = rootEl.querySelector("#wings-studio-draft-pane");
  const sourcePane = rootEl.querySelector("#wings-studio-source-pane");
  const redteamBox = rootEl.querySelector("#wings-studio-redteam-box");
  const snapshotsBox = rootEl.querySelector("#wings-studio-snapshots");
  const exportFormatSel = rootEl.querySelector("#wings-studio-export-format");
  const stripCiteChk = rootEl.querySelector("#wings-studio-strip-citations");
  const verifyBtn = rootEl.querySelector("#wings-studio-verify-btn");
  const redteamBtn = rootEl.querySelector("#wings-studio-redteam-btn");
  const exportBtn = rootEl.querySelector("#wings-studio-export-btn");
  const mobileTabBtns = Array.from(rootEl.querySelectorAll("[data-studio-pane-tab]"));

  let currentMissionId = "";
  let currentDraftPath = "";
  let currentDraftText = "";
  let currentDraftSha = "";
  let currentSeal = null;
  let currentRedteam = null;
  let activeCiteKey = "";

  if (exportFormatSel) {
    replaceChildren(
      exportFormatSel,
      EXPORT_FORMATS.map((fmt) => el("option", { value: fmt.id }, fmt.label, doc)),
      doc
    );
  }

  mobileTabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetPane = btn.dataset.studioPaneTab || "draft";
      rootEl.setAttribute("data-mobile-pane", targetPane);
      mobileTabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
    });
  });

  function renderCurrentDraft() {
    if (!draftPane) return;
    if (!currentDraftPath) {
      replaceChildren(
        draftPane,
        el("div", { className: "dots-empty" }, "当前任务暂无草稿，请先在对话页生成草稿或运行 30 秒免 Key 沙盒。", doc),
        doc
      );
      return;
    }
    const node = renderDraftWithCitations(currentDraftText, currentSeal, {
      activeCiteKey,
      onSelectCitation: (cite) => selectCitation(cite),
      doc,
    });
    replaceChildren(draftPane, node, doc);
  }

  async function selectCitation(cite) {
    activeCiteKey = cite.key;
    renderCurrentDraft();
    rootEl.setAttribute("data-mobile-pane", "evidence");
    mobileTabBtns.forEach((b) => {
      const active = b.dataset.studioPaneTab === "evidence";
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    if (!sourcePane) return;
    replaceChildren(sourcePane, el("div", { className: "dots-empty" }, "正在加载冻结原文锚点...", doc), doc);
    try {
      const snip = await api.fetchSourceSnippet(currentMissionId, {
        path: cite.path,
        heading: cite.heading,
        expectedHash: cite.short_hash,
      });
      replaceChildren(sourcePane, renderSourceAnchorPane(snip, { doc }), doc);
    } catch (err) {
      replaceChildren(
        sourcePane,
        el("div", { className: "dots-pill bad" }, `无法定位冻结原文：${err.message}`, doc),
        doc
      );
    }
  }

  async function loadSnapshots() {
    if (!snapshotsBox || !currentMissionId || !currentDraftPath) return;
    try {
      const res = await api.listFileSnapshots(currentMissionId, currentDraftPath);
      const snaps = Array.isArray(res.snapshots) ? res.snapshots : [];
      if (!snaps.length) {
        replaceChildren(snapshotsBox, el("span", { className: "wings-sub" }, "暂无草稿历史快照", doc), doc);
        return;
      }
      const chips = snaps.slice(0, 6).map((s) =>
        el(
          "button",
          {
            type: "button",
            className: "wings-btn ghost small",
            dataset: { rollbackSnapshot: s.snapshot_id },
            title: `回滚至快照 ${s.snapshot_id}`,
            listeners: {
              click: async () => {
                await api.rollbackSnapshot(currentMissionId, s.snapshot_id);
                if (toast) toast.success(`已回滚草稿至快照 ${s.snapshot_id}`);
                await loadDraft(currentDraftPath);
              },
            },
          },
          [svgIcon("undo", { size: 12 }, doc), ` ${String(s.snapshot_id || "").slice(0, 10)}`],
          doc
        )
      );
      replaceChildren(snapshotsBox, chips, doc);
    } catch (_err) {
      replaceChildren(snapshotsBox, el("span", { className: "wings-sub" }, "快照列表暂不可用", doc), doc);
    }
  }

  async function loadTruthSeal() {
    if (!sealBox || !currentMissionId) return;
    try {
      const res = await api.getTruthSeal(currentMissionId, currentDraftPath);
      currentSeal = res.truth_seal || res;
      if (store) store.setState({ truthSeal: currentSeal });
      replaceChildren(sealBox, renderTruthSealCard(currentSeal, doc), doc);
      renderCurrentDraft();
    } catch (_err) {
      replaceChildren(
        sealBox,
        el("div", { className: "dots-empty" }, "点击「立即验真」生成本草稿的 Truth Seal 量化印章。", doc),
        doc
      );
    }
  }

  async function loadDraft(relPath) {
    currentDraftPath = relPath || "";
    activeCiteKey = "";
    if (!currentMissionId || !currentDraftPath) {
      currentDraftText = "";
      renderCurrentDraft();
      return;
    }
    try {
      const data = await api.readMissionFile(currentMissionId, currentDraftPath);
      currentDraftText = String(data.content || "");
      currentDraftSha = String(data.sha256 || "");
      renderCurrentDraft();
      if (sourcePane) {
        replaceChildren(sourcePane, renderSourceAnchorPane(null, { doc }), doc);
      }
      await Promise.all([loadTruthSeal(), loadSnapshots()]);
    } catch (err) {
      if (toast) toast.error(`读取草稿失败：${err.message}`);
    }
  }

  async function refresh(missionId) {
    currentMissionId = missionId || (store ? store.getState().activeMissionId : "") || "";
    if (!currentMissionId) {
      currentDraftPath = "";
      currentDraftText = "";
      if (draftSelect) replaceChildren(draftSelect, el("option", { value: "" }, "请先选择或创建对话任务", doc), doc);
      renderCurrentDraft();
      return;
    }
    try {
      const res = await api.listMissionFiles(currentMissionId);
      const files = Array.isArray(res.files) ? res.files : [];
      const drafts = files.filter((f) => String(f.path || "").startsWith("drafts/") || f.is_markdown);
      if (draftSelect) {
        if (!drafts.length) {
          replaceChildren(draftSelect, el("option", { value: "" }, "当前任务暂无草稿文件", doc), doc);
        } else {
          replaceChildren(
            draftSelect,
            drafts.map((f) =>
              el("option", { value: f.path, selected: f.path === currentDraftPath }, f.path, doc)
            ),
            doc
          );
        }
      }
      const nextPath =
        drafts.some((f) => f.path === currentDraftPath)
          ? currentDraftPath
          : drafts[0]
            ? drafts[0].path
            : "";
      await loadDraft(nextPath);
    } catch (_err) {
      renderCurrentDraft();
    }
  }

  async function handleApplyPatch(finding, report) {
    if (!currentMissionId || !currentDraftPath || !finding || !finding.suggested_patch) return;
    try {
      const res = await api.applyRedteamPatches(currentMissionId, {
        draft_path: currentDraftPath,
        expected_draft_sha256: report.draft_sha256 || currentDraftSha,
        patches: [
          {
            finding_id: finding.finding_id,
            target_text: finding.suggested_patch.target_text,
            replacement_text: finding.suggested_patch.replacement_text,
          },
        ],
      });
      await loadDraft(currentDraftPath);
      if (toast) {
        toast.success(`已应用局部修订（${res.applied_count || 1} 处）`, {
          durationMs: 8000,
          undo: res.snapshot_id
            ? {
                label: "撤销回滚",
                onUndo: async () => {
                  await api.rollbackSnapshot(currentMissionId, res.snapshot_id);
                  await loadDraft(currentDraftPath);
                  toast.info("已精确回滚至修订前快照");
                },
              }
            : null,
        });
      }
    } catch (err) {
      if (toast) toast.error(`应用修订失败：${err.message}`);
    }
  }

  async function runRedteam() {
    if (!currentMissionId || !currentDraftPath) {
      if (toast) toast.warning("请先选择一份草稿文件再发起只读红队挑刺");
      return;
    }
    if (store) store.dispatchSseEvent({ type: "redteam_started", payload: { draft_path: currentDraftPath } });
    if (redteamBtn) redteamBtn.disabled = true;
    try {
      const report = await api.runRedteam(currentMissionId, {
        draft_path: currentDraftPath,
        focus: "all",
        max_tokens: 8000,
      });
      currentRedteam = report;
      if (store) store.setState({ redteamReport: report });
      if (redteamBox) {
        replaceChildren(
          redteamBox,
          renderRedteamPanel(report, { onApplyPatch: handleApplyPatch, doc }),
          doc
        );
      }
      if (toast) toast.info(report.summary || "只读红队挑刺完成");
    } catch (err) {
      if (toast) toast.error(`红队审校失败：${err.message}`);
    } finally {
      if (redteamBtn) redteamBtn.disabled = false;
    }
  }

  if (draftSelect) {
    draftSelect.addEventListener("change", () => loadDraft(draftSelect.value));
  }

  if (verifyBtn) {
    verifyBtn.addEventListener("click", async () => {
      if (!currentMissionId) return;
      if (store) store.dispatchSseEvent({ type: "verification_started", payload: {} });
      verifyBtn.disabled = true;
      try {
        const res = await api.verifyMission(currentMissionId);
        currentSeal = res.truth_seal || res;
        if (sealBox) replaceChildren(sealBox, renderTruthSealCard(currentSeal, doc), doc);
        renderCurrentDraft();
        if (store) {
          store.dispatchSseEvent({
            type: "delivery_verified",
            payload: { truth_seal: currentSeal, seal_grade: currentSeal.seal_grade },
          });
        }
        if (toast) toast.success(`验真完成：${formatTruthSealSummary(currentSeal).seal_label}`);
      } catch (err) {
        if (toast) toast.error(`验真失败：${err.message}`);
      } finally {
        verifyBtn.disabled = false;
      }
    });
  }

  if (redteamBtn) {
    redteamBtn.addEventListener("click", runRedteam);
  }

  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      if (!currentMissionId || !currentDraftPath) {
        if (toast) toast.warning("请先选择要导出的草稿文件");
        return;
      }
      const fmt = exportFormatSel ? exportFormatSel.value : "html";
      const stripCitations = Boolean(stripCiteChk && stripCiteChk.checked);
      exportBtn.disabled = true;
      try {
        const resp = await api.exportMission(currentMissionId, {
          path: currentDraftPath,
          format: fmt,
          strip_citations: stripCitations,
        });
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = el("a", { href: url, download: `dae-wings-export.${fmt}` }, null, doc);
        doc.body.appendChild(a);
        a.click();
        doc.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 600);
        if (toast) toast.success(`已导出 ${fmt.toUpperCase()} 交付文件`);
      } catch (err) {
        if (toast) toast.error(`导出被拦截或失败：${err.message}`);
      } finally {
        exportBtn.disabled = false;
      }
    });
  }

  return {
    refresh,
    loadDraft,
    runRedteam,
    selectCitation,
  };
}
