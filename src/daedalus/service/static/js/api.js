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
  };
}

export const apiClient = createApiClient();
