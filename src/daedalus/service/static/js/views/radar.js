/**
 * Radar & Brief integration helper (Phase 1 ES Module boundary).
 */
export function createRadarView({ store, onOpenEvidence } = {}) {
  function attachQuickLinks(doc = typeof document !== "undefined" ? document : null) {
    if (!doc) return;
    const briefDrafts = doc.getElementById("wings-brief-drafts");
    if (!briefDrafts) return;
    briefDrafts.addEventListener("click", (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest("[data-open-evidence-studio]") : null;
      if (!btn) return;
      const mid = btn.dataset.missionId || (store ? store.getState().activeMissionId : "");
      if (typeof onOpenEvidence === "function") onOpenEvidence(mid);
    });
  }

  return { attachQuickLinks };
}
