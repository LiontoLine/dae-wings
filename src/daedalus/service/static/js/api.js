/**
 * Unified HTTP & SSE API client for Dae-Wings (P1-REQ-01).
 * Pure network layer: zero DOM manipulation.
 */

function extractErrorMessage(bodyText, status) {
  if (!bodyText) return `HTTP ${status}`;
  try {
    const parsed = JSON.parse(bodyText);
    if (typeof parsed.detail === "string" && parsed.detail) return parsed.detail;
    if (parsed.error && typeof parsed.error.message === "string") return parsed.error.message;
    if (typeof parsed.message === "string" && parsed.message) return parsed.message;
  } catch (_err) {
    /* non-JSON error body */
  }
  return bodyText.slice(0, 240);
}

export async function apiRequest(path, options = {}) {
  const fetchFn = options.fetchImpl || (typeof fetch === "function" ? fetch : null);
  if (!fetchFn) {
    throw new Error("fetch API unavailable");
  }
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"] && typeof options.body === "string") {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetchFn(path, {
    method: options.method || "GET",
    credentials: "same-origin",
    redirect: "error",
    headers,
    body: options.body,
  });
  if (options.rawResponse) {
    if (!resp.ok) {
      const txt = await resp.text();
      const err = new Error(extractErrorMessage(txt, resp.status));
      err.status = resp.status;
      throw err;
    }
    return resp;
  }
  const bodyText = await resp.text();
  if (!resp.ok) {
    const err = new Error(extractErrorMessage(bodyText, resp.status));
    err.status = resp.status;
    throw err;
  }
  if (!bodyText) return {};
  try {
    return JSON.parse(bodyText);
  } catch (_err) {
    return { raw: bodyText };
  }
}

export function createApiClient(fetchImpl = null) {
  const call = (path, opts = {}) => apiRequest(path, { ...opts, fetchImpl });

  return {
    request: call,

    // C02: 30s Keyless Sandbox & Anti-Poisoning Live Arena
    getSandboxStatus: () => call("/api/dots/sandbox/status"),
    runSandboxAct: (actId) =>
      call(`/api/dots/sandbox/acts/${encodeURIComponent(actId)}/run`, { method: "POST" }),
    runSandboxArena: (scenarioIds = []) =>
      call("/api/dots/sandbox/arena/run", {
        method: "POST",
        body: JSON.stringify(
          Array.isArray(scenarioIds) && scenarioIds.length ? { scenario_ids: scenarioIds } : {}
        ),
      }),
    resetSandbox: () => call("/api/dots/sandbox", { method: "DELETE" }),

    // C04: Custom Personas
    listPersonas: () => call("/api/dots/personas"),
    savePersona: (payload) =>
      call("/api/dots/personas", { method: "POST", body: JSON.stringify(payload) }),
    deletePersona: (personaId) =>
      call(`/api/dots/personas/${encodeURIComponent(personaId)}`, { method: "DELETE" }),

    // C07: Truth Seal, Evidence Studio, Multi-format Export
    getTruthSeal: (missionId, draftPath = "") => {
      const qs = draftPath ? `?draft_path=${encodeURIComponent(draftPath)}` : "";
      return call(`/api/dots/missions/${encodeURIComponent(missionId)}/truth-seal${qs}`);
    },
    verifyMission: (missionId) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/verify`, {
        method: "POST",
        body: JSON.stringify({ auto_pause_on_drift: true, actor: "workbench_verifier" }),
      }),
    exportMission: (missionId, payload) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/export`, {
        method: "POST",
        body: JSON.stringify(payload),
        rawResponse: true,
      }),
    listMissionFiles: (missionId) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/files`),
    readMissionFile: (missionId, filePath) =>
      call(
        `/api/dots/missions/${encodeURIComponent(missionId)}/file?path=${encodeURIComponent(filePath)}`
      ),
    fetchSourceSnippet: (missionId, { path, heading = "", expectedHash = "" }) => {
      const params = new URLSearchParams({ path });
      if (heading) params.set("heading", heading);
      if (expectedHash) params.set("expected_hash", expectedHash);
      return call(`/api/dots/missions/${encodeURIComponent(missionId)}/source-snippet?${params.toString()}`);
    },
    listFileSnapshots: (missionId, filePath) =>
      call(
        `/api/dots/missions/${encodeURIComponent(missionId)}/snapshots?path=${encodeURIComponent(filePath)}`
      ),
    rollbackSnapshot: (missionId, snapshotId) =>
      call(
        `/api/dots/missions/${encodeURIComponent(missionId)}/snapshots/${encodeURIComponent(snapshotId)}/rollback`,
        { method: "POST" }
      ),

    // C08: Read-only Red-Team Challenger & Rollbackable Patch Apply
    runRedteam: (missionId, payload) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/redteam`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    applyRedteamPatches: (missionId, payload) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/redteam/apply`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),

    // C06: Capture & Inbox
    clipCapture: (payload) =>
      call("/api/dots/capture/clip", { method: "POST", body: JSON.stringify(payload) }),
    scanInbox: () => call("/api/dots/capture/inbox/scan", { method: "POST" }),

    // Core Workbench
    listMissions: () => call("/api/dots/missions"),
    listRecipes: () => call("/api/dots/recipes"),
    runRecipe: (recipeId, payload = { mission_id: "auto", wait: false, actor: "owner" }) =>
      call(`/api/dots/recipes/${encodeURIComponent(recipeId)}/run`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    getModelStatus: () => call("/api/model"),

    // Phase 2: 8 previously hidden backend endpoints (P2-REQ-02)
    cancelMission: (missionId) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/cancel`, {
        method: "POST",
        body: JSON.stringify({ actor: "operator", reason: "cancelled_from_console" }),
      }),
    recoverMission: (missionId) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/recover`, {
        method: "POST",
        body: JSON.stringify({ actor: "operator" }),
      }),
    resumeMission: (missionId) =>
      call(`/api/dots/missions/${encodeURIComponent(missionId)}/resume`, {
        method: "POST",
        body: JSON.stringify({ actor: "operator" }),
      }),
    getTriggerRuns: () => call("/api/dots/triggers/runs"),
    rotateMobileDevice: (deviceId) =>
      call(`/api/dots/mobile/devices/${encodeURIComponent(deviceId)}/rotate`, {
        method: "POST",
      }),
    recallMemories: (query = "") =>
      call(`/api/dots/memories/recall?query=${encodeURIComponent(query)}`),
    getDigest: () => call("/api/dots/digest"),
    getWorkBrief: () => call("/api/dots/work-brief"),

    // Phase 2: Batch approvals & 3-state reconcile (P2-REQ-03)
    batchApprove: (payload) =>
      call("/api/dots/approvals/batch/approve", { method: "POST", body: JSON.stringify(payload) }),
    batchReject: (payload) =>
      call("/api/dots/approvals/batch/reject", { method: "POST", body: JSON.stringify(payload) }),
    reconcileOutbox: (outboxId, payload) =>
      call(`/api/dots/approvals/${encodeURIComponent(outboxId)}/reconcile`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),

    // Phase 2: Quiet Hours & Custom Redaction Rules (P2-REQ-04 / P2-REQ-05)
    getQuietHours: (profileId = "default") =>
      call(`/api/dots/security/quiet-hours?profile_id=${encodeURIComponent(profileId)}`),
    putQuietHours: (payload) =>
      call("/api/dots/security/quiet-hours", { method: "PUT", body: JSON.stringify(payload) }),
    listRedactionRules: (profileId = "default") =>
      call(`/api/dots/security/redaction-rules?profile_id=${encodeURIComponent(profileId)}`),
    createRedactionRule: (payload) =>
      call("/api/dots/security/redaction-rules", { method: "POST", body: JSON.stringify(payload) }),
    deleteRedactionRule: (ruleId, profileId = "default") =>
      call(
        `/api/dots/security/redaction-rules/${encodeURIComponent(ruleId)}?profile_id=${encodeURIComponent(profileId)}`,
        { method: "DELETE" }
      ),

    // Phase 2: Standing Grants (P2-REQ-06)
    listStandingGrants: () => call("/api/dots/trust/grants"),
    issueStandingGrant: (payload) =>
      call("/api/dots/trust/grants", { method: "POST", body: JSON.stringify(payload) }),
    revokeStandingGrant: (grantId, payload) =>
      call(`/api/dots/trust/grants/${encodeURIComponent(grantId)}/revoke`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),

    // Phase 2: Channels & Recipes Studio (P2-REQ-08 / P2-REQ-10 / P2-REQ-13)
    getChannelLogs: (channel = "", limit = 50) =>
      call(`/api/dots/channels/logs?channel=${encodeURIComponent(channel)}&limit=${encodeURIComponent(limit)}`),
    createRecipeFromTrace: (payload) =>
      call("/api/dots/recipes/from-trace", { method: "POST", body: JSON.stringify(payload) }),
    getRecipeBaseline: (recipeId) =>
      call(`/api/dots/recipes/${encodeURIComponent(recipeId)}/baseline`),
    exportRecipeCapsule: (recipeId) =>
      call(`/api/dots/recipes/${encodeURIComponent(recipeId)}/capsule`),
    importRecipeCapsule: (payload) =>
      call("/api/dots/recipes/capsules/import", { method: "POST", body: JSON.stringify(payload) }),

    // Phase 2: Edit-Diff Tamer & Nebula 2.0 (P2-REQ-11 / P2-REQ-12)
    listEditDiffs: () => call("/api/dots/memory/edit-diffs"),
    getNebulaDossiers: () => call("/api/dots/memories/nebula/dossiers"),
    getNebulaConflicts: () => call("/api/dots/memories/nebula/conflicts"),
    getNebulaTimeline: (days = 30) =>
      call(`/api/dots/memories/nebula/timeline?days=${encodeURIComponent(days)}`),
    getNebulaCardData: (width = 2048, height = 1152) =>
      call(`/api/dots/memories/nebula/card-data?width=${encodeURIComponent(width)}&height=${encodeURIComponent(height)}`),
  };
}

export const apiClient = createApiClient();
