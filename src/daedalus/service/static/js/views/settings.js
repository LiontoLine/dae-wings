/**
 * Mobile & Desktop Settings / Overflow Menu view (P1-REQ-04).
 * Ensures 100% reachability of model config, advanced settings, approvals, sandbox, evidence studio,
 * persona manager and theme switcher at `<= 820px` and `<= 600px`.
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

export function createSettingsOverflowView({
  triggerBtn,
  menuEl,
  actions = [],
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  let open = false;

  function renderMenu() {
    if (!menuEl || !doc) return;
    replaceChildren(
      menuEl,
      actions.map((act) =>
        el(
          "button",
          {
            type: "button",
            className: "wings-mobile-more-item",
            dataset: { mobileMenuAction: act.id },
            listeners: {
              click: () => {
                setOpen(false);
                if (typeof act.run === "function") act.run();
              },
            },
          },
          [
            svgIcon(act.icon || "settings", { size: 16 }, doc),
            el("span", null, act.label, doc),
          ],
          doc
        )
      ),
      doc
    );
  }

  function setOpen(next) {
    open = Boolean(next);
    if (menuEl) menuEl.hidden = !open;
    if (triggerBtn) triggerBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (triggerBtn) {
    triggerBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      renderMenu();
      setOpen(!open);
    });
  }

  if (doc) {
    doc.addEventListener("click", (ev) => {
      if (!open) return;
      if (menuEl && !menuEl.contains(ev.target) && triggerBtn && !triggerBtn.contains(ev.target)) {
        setOpen(false);
      }
    });
  }

  renderMenu();

  return { setOpen, isOpen: () => open };
}
