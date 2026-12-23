/**
 * Non-blocking Toast + Undo notification queue (P1-REQ-15).
 * 100% safe DOM construction via `dom.js`.
 */
import { el, svgIcon } from "../dom.js";

const LEVEL_ICONS = Object.freeze({
  info: "verified",
  success: "verified",
  warning: "warning",
  error: "warning",
});

export function createToastManager(container, opts = {}) {
  const maxVisible = Number(opts.maxVisible || 4);
  const defaultDuration = Number(opts.durationMs || 4200);
  const timers = new Map();
  let seq = 0;

  function dismiss(id, node) {
    const t = timers.get(id);
    if (t) {
      clearTimeout(t);
      timers.delete(id);
    }
    if (node && node.parentNode) {
      node.parentNode.removeChild(node);
    }
  }

  function show({ message, level = "info", durationMs = defaultDuration, undo = null } = {}) {
    if (!container) return null;
    const safeLevel = LEVEL_ICONS[level] ? level : "info";
    const id = `toast-${++seq}`;
    const doc = container.ownerDocument || (typeof document !== "undefined" ? document : null);

    const children = [
      el("span", { className: "wings-toast-ico" }, svgIcon(LEVEL_ICONS[safeLevel], { size: 16 }, doc), doc),
      el("span", { className: "wings-toast-msg" }, String(message || ""), doc),
    ];

    let node = null;
    if (undo && typeof undo.onUndo === "function") {
      let undoBusy = false;
      const undoBtn = el(
        "button",
        {
          type: "button",
          className: "wings-toast-undo",
          listeners: {
            click: async () => {
              if (undoBusy) return;
              undoBusy = true;
              undoBtn.disabled = true;
              try {
                await undo.onUndo();
                dismiss(id, node);
              } catch (err) {
                undoBusy = false;
                undoBtn.disabled = false;
                show({
                  level: "error",
                  message: `撤销失败：${err && err.message ? err.message : "未知错误"}`,
                });
              }
            },
          },
        },
        [svgIcon("undo", { size: 14 }, doc), ` ${undo.label || "撤销"}`],
        doc
      );
      children.push(undoBtn);
    }

    const closeBtn = el(
      "button",
      {
        type: "button",
        className: "wings-toast-close",
        "aria-label": "关闭通知",
        listeners: { click: () => dismiss(id, node) },
      },
      svgIcon("close", { size: 14 }, doc),
      doc
    );
    children.push(closeBtn);

    node = el(
      "div",
      {
        className: `wings-toast wings-toast-${safeLevel}`,
        role: safeLevel === "error" ? "alert" : "status",
        dataset: { toastId: id, toastLevel: safeLevel },
      },
      children,
      doc
    );

    container.appendChild(node);
    while (container.children && container.children.length > maxVisible) {
      const oldest = container.children[0];
      if (!oldest) break;
      const oldId = oldest.dataset && oldest.dataset.toastId;
      if (oldId && timers.has(oldId)) {
        clearTimeout(timers.get(oldId));
        timers.delete(oldId);
      }
      if (oldest.parentNode) oldest.parentNode.removeChild(oldest);
      else break;
    }

    if (durationMs > 0) {
      const timerId = setTimeout(() => dismiss(id, node), durationMs);
      timers.set(id, timerId);
    }

    return {
      id,
      node,
      dismiss: () => dismiss(id, node),
    };
  }

  return {
    show,
    info: (message, extra = {}) => show({ ...extra, message, level: "info" }),
    success: (message, extra = {}) => show({ ...extra, message, level: "success" }),
    warning: (message, extra = {}) => show({ ...extra, message, level: "warning" }),
    error: (message, extra = {}) => show({ ...extra, message, level: "error" }),
  };
}
