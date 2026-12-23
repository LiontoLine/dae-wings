/**
 * Live Owlet SSE-driven deterministic state machine (P1-REQ-17).
 * Zero idle animation-frame loops; respects `prefers-reduced-motion: reduce`.
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

const L0_SEARCH_TOOLS = new Set([
  "fs_read",
  "fs_list",
  "source_search",
  "blob_read",
  "memory_recall",
  "web_fetch",
  "browser_browse",
]);

export const OWLET_STATES = Object.freeze([
  "idle",
  "thinking",
  "searching",
  "shield_taint",
  "verifying",
  "celebrating",
  "error",
]);

export const OWLET_STATE_META = Object.freeze({
  idle: Object.freeze({ label: "待命中", icon: "chat", tone: "neutral" }),
  thinking: Object.freeze({ label: "专注思考", icon: "brain", tone: "accent" }),
  searching: Object.freeze({ label: "检索素材", icon: "search", tone: "accent" }),
  shield_taint: Object.freeze({ label: "举盾防投毒", icon: "shield", tone: "warn" }),
  verifying: Object.freeze({ label: "验真核对", icon: "verified", tone: "accent" }),
  celebrating: Object.freeze({ label: "验真交付", icon: "verified", tone: "ok" }),
  error: Object.freeze({ label: "异常提醒", icon: "warning", tone: "bad" }),
});

/**
 * Pure deterministic SSE event -> Owlet state mapper (Section 5.4).
 * Always prioritizes taint/approval shield protection.
 */
export function resolveOwletState(sseEvent) {
  if (!sseEvent || typeof sseEvent !== "object") {
    return "idle";
  }
  const type = String(sseEvent.type || sseEvent.event || "").trim().toLowerCase();
  const payload =
    sseEvent.payload && typeof sseEvent.payload === "object"
      ? sseEvent.payload
      : sseEvent;

  // 1. Taint / Approval guard / Security block ALWAYS maps to `shield_taint`
  if (
    type === "approval_parked" ||
    type === "taint_detected" ||
    type === "policy_blocked" ||
    type === "egress_blocked" ||
    sseEvent.tainted === true ||
    payload.tainted === true ||
    payload.tainted_context === true ||
    payload.blocked === true
  ) {
    return "shield_taint";
  }

  // 2. Failure / Drift detection
  const status = String(payload.status || "").toUpperCase();
  const verificationStatus = String(
    payload.verification_status || (payload.truth_seal && payload.truth_seal.verification_status) || ""
  ).toUpperCase();
  if (
    type === "session_failed" ||
    type === "drift_detected" ||
    status === "FAILED" ||
    status === "PARTIAL_FAILURE" ||
    verificationStatus === "DRIFT_DETECTED"
  ) {
    return "error";
  }

  // 3. Verification / Red-team review active
  if (type === "verification_started" || type === "redteam_started") {
    return "verifying";
  }

  // 4. Verified delivery celebration
  const sealGrade = String(
    (payload.truth_seal && payload.truth_seal.seal_grade) ||
      payload.seal_grade ||
      payload.grade ||
      ""
  ).toUpperCase();
  if (
    (type === "session_finished" || type === "delivery_verified" || type === "truth_seal_verified") &&
    sealGrade === "VERIFIED"
  ) {
    return "celebrating";
  }

  // 5. L0 Read / Search tool invocation
  if (type === "tool_called") {
    const toolName = String(payload.tool_name || "").trim().toLowerCase();
    const riskLevel = String(payload.risk_level || "").trim().toLowerCase();
    if (riskLevel === "read_only" || L0_SEARCH_TOOLS.has(toolName) || toolName.startsWith("search_")) {
      return "searching";
    }
    return "thinking";
  }

  // 6. Active reasoning / turn start
  if (type === "turn_started" || type === "model_thinking" || type === "session_started") {
    return "thinking";
  }

  // 7. Terminal non-verified completion returns to idle
  if (type === "session_finished" || type === "taint_cleared" || type === "stream_end" || type === "idle") {
    return "idle";
  }

  return "idle";
}

/**
 * Check whether user prefers reduced motion.
 */
export function prefersReducedMotion(win = typeof window !== "undefined" ? window : null) {
  if (!win || typeof win.matchMedia !== "function") return false;
  try {
    return Boolean(win.matchMedia("(prefers-reduced-motion: reduce)").matches);
  } catch (_err) {
    return false;
  }
}

/**
 * Bind Owlet state badge and welcome mascot stage to SSE events (0 idle rAF).
 */
export function createOwletController({ pillEl, stageEl, win = typeof window !== "undefined" ? window : null } = {}) {
  let currentState = "idle";

  function apply(nextState) {
    const safeState = OWLET_STATE_META[nextState] ? nextState : "idle";
    currentState = safeState;
    const meta = OWLET_STATE_META[safeState];
    const reduced = prefersReducedMotion(win);

    if (stageEl) {
      stageEl.setAttribute("data-owlet-state", safeState);
      stageEl.setAttribute("data-reduced-motion", reduced ? "true" : "false");
    }
    if (pillEl) {
      pillEl.setAttribute("data-owlet-state", safeState);
      pillEl.setAttribute("data-reduced-motion", reduced ? "true" : "false");
      pillEl.setAttribute("aria-label", `小鸮状态：${meta.label}`);
      const doc = pillEl.ownerDocument || (typeof document !== "undefined" ? document : null);
      replaceChildren(
        pillEl,
        [
          el("span", { className: `wings-owlet-dot tone-${meta.tone}`, "aria-hidden": "true" }, null, doc),
          svgIcon(meta.icon, { size: 14, className: "wings-owlet-ico" }, doc),
          el("span", { className: "wings-owlet-label" }, meta.label, doc),
        ],
        doc
      );
    }
    return currentState;
  }

  function handleSseEvent(sseEvent) {
    const next = resolveOwletState(sseEvent);
    return apply(next);
  }

  apply("idle");

  return {
    getState: () => currentState,
    setState: apply,
    handleSseEvent,
  };
}
