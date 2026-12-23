/**
 * Chat main stage modular controller (C04 + C01 mobile compact status strip).
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

export function createChatView({
  mobileStatusStripEl,
  store,
  onOpenApprovals,
  onOpenEvidence,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  function syncMobileStatusStrip(state) {
    if (!mobileStatusStripEl || !doc) return;
    const mission = (state.missions || []).find((m) => m.mission_id === state.activeMissionId);
    const title = mission ? mission.title : "新对话";
    const tainted = Boolean(state.tainted);

    replaceChildren(
      mobileStatusStripEl,
      [
        el(
          "span",
          { className: "wings-mstrip-title", title },
          [svgIcon("chat", { size: 13 }, doc), el("span", null, title, doc)],
          doc
        ),
        el(
          "div",
          { className: "wings-mstrip-badges" },
          [
            tainted
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "wings-mstrip-pill warn",
                    dataset: { mobileTaintBadge: "true" },
                    listeners: {
                      click: () => {
                        if (typeof onOpenApprovals === "function") onOpenApprovals();
                      },
                    },
                  },
                  [svgIcon("shield", { size: 12 }, doc), " 已隔离外部污点"],
                  doc
                )
              : null,
            el(
              "button",
              {
                type: "button",
                className: "wings-mstrip-pill",
                dataset: { mobileEvidenceShortcut: "true" },
                listeners: {
                  click: () => {
                    if (typeof onOpenEvidence === "function") onOpenEvidence();
                  },
                },
              },
              [svgIcon("evidence", { size: 12 }, doc), " 证据工作室"],
              doc
            ),
          ],
          doc
        ),
      ],
      doc
    );
  }

  if (store) {
    store.subscribe(syncMobileStatusStrip);
    syncMobileStatusStrip(store.getState());
  }

  return { syncMobileStatusStrip };
}
