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

const TAINT_EVENT_TYPES = new Set([
  "approval_parked",
  "approval_required",
  "taint_detected",
  "taint_latched",
  "taint",
  "policy_blocked",
  "policy_denied",
  "egress_blocked",
  "security_alert",
  "redteam_tool_denied",
  "memory_poisoning_blocked",
]);

const ERROR_EVENT_TYPES = new Set([
  "session_failed",
  "mission_failed",
  "run_failed",
  "drift_detected",
  "verification_failed",
  "error",
]);

const VERIFYING_EVENT_TYPES = new Set([
  "verification_started",
  "verify_started",
  "truth_seal_started",
  "redteam_started",
  "redteam_review_started",
  "verifying",
]);

const ACTIVE_NON_CELEBRATING_TYPES = new Set([
  "turn_started",
  "model_thinking",
  "session_started",
  "thinking",
  "tool_called",
  "tool_started",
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
      : sseEvent.data && typeof sseEvent.data === "object"
        ? sseEvent.data
        : sseEvent;

  const status = String(payload.status || sseEvent.status || "").trim().toUpperCase();
  const truthSeal =
    (payload.truth_seal && typeof payload.truth_seal === "object" && payload.truth_seal) ||
    (sseEvent.truth_seal && typeof sseEvent.truth_seal === "object" && sseEvent.truth_seal) ||
    null;

  // 1. Taint / Approval guard / Security block ALWAYS maps to `shield_taint`
  if (
    TAINT_EVENT_TYPES.has(type) ||
    sseEvent.tainted === true ||
    payload.tainted === true ||
    sseEvent.tainted_context === true ||
    payload.tainted_context === true ||
    (truthSeal && truthSeal.tainted_context === true) ||
    sseEvent.blocked === true ||
    payload.blocked === true ||
    payload.approval_required === true ||
    status === "AWAITING_APPROVAL"
  ) {
    return "shield_taint";
  }

  // 2. Failure / Drift detection
  const verificationStatus = String(
    payload.verification_status ||
      sseEvent.verification_status ||
      (truthSeal && truthSeal.verification_status) ||
      ""
  )
    .trim()
    .toUpperCase();
  const sealGrade = String(
    (truthSeal && truthSeal.seal_grade) ||
      payload.seal_grade ||
      sseEvent.seal_grade ||
      payload.grade ||
      sseEvent.grade ||
      ""
  )
    .trim()
    .toUpperCase();
  if (
    ERROR_EVENT_TYPES.has(type) ||
    status === "FAILED" ||
    status === "PARTIAL_FAILURE" ||
    status === "DRIFT_DETECTED" ||
    status === "ERROR" ||
    verificationStatus === "DRIFT_DETECTED" ||
    payload.error === true
  ) {
    return "error";
  }

  // 3. Verification / Red-team review active
  if (VERIFYING_EVENT_TYPES.has(type)) {
    return "verifying";
  }

  // 4. Verified delivery celebration
  if (sealGrade === "VERIFIED" && !ACTIVE_NON_CELEBRATING_TYPES.has(type)) {
    return "celebrating";
  }

  // 5. L0 Read / Search tool invocation
  if (type === "tool_called" || type === "tool_started") {
    const toolName = String(
      payload.tool_name || payload.tool || payload.name || sseEvent.tool_name || sseEvent.tool || sseEvent.name || ""
    )
      .trim()
      .toLowerCase();
    const riskLevel = String(payload.risk_level || payload.risk || sseEvent.risk_level || sseEvent.risk || "")
      .trim()
      .toLowerCase();
    const isMutatingRisk =
      riskLevel === "l1" ||
      riskLevel === "l2" ||
      riskLevel === "l3" ||
      riskLevel.includes("mutating") ||
      riskLevel.includes("reversible") ||
      riskLevel.includes("privileged") ||
      riskLevel.includes("high");
    if (
      !isMutatingRisk &&
      (riskLevel === "read_only" ||
        riskLevel === "l0" ||
        L0_SEARCH_TOOLS.has(toolName) ||
        toolName.startsWith("search_") ||
        toolName.startsWith("read_") ||
        toolName.startsWith("list_") ||
        toolName.startsWith("get_") ||
        toolName.endsWith("_read") ||
        toolName.endsWith("_list") ||
        toolName.endsWith("_search") ||
        toolName.includes("search") ||
        toolName.includes("lookup") ||
        toolName.includes("grep"))
    ) {
      return "searching";
    }
    return "thinking";
  }

  // 6. Active reasoning / turn start
  if (type === "turn_started" || type === "model_thinking" || type === "session_started" || type === "thinking") {
    return "thinking";
  }

  // 7. Terminal non-verified completion or unknown/idle returns to idle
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
