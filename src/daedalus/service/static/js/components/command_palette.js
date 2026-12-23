/**
 * Global Cmd/Ctrl+K Command Palette & `/` / `@` Inline Mention/Command Popup (P1-REQ-14).
 * 100% keyboard-accessible and safely constructed with `dom.js`.
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

/**
 * Deterministic fuzzy matcher for Cmd/Ctrl+K and inline `/` `@` lists.
 */
export function fuzzyFilterCommands(items, query) {
  const list = Array.isArray(items) ? items : [];
  const q = String(query || "").trim().toLowerCase();
  if (!q) return list.slice();

  const scored = [];
  for (let idx = 0; idx < list.length; idx += 1) {
    const item = list[idx];
    const hay = `${item.title || ""} ${item.subtitle || ""} ${item.keywords || ""} ${item.id || ""}`.toLowerCase();
    const pos = hay.indexOf(q);
    if (pos !== -1) {
      scored.push({ item, score: 100 - Math.min(pos, 80), idx });
      continue;
    }
    // Subsequence match
    let qi = 0;
    for (let hi = 0; hi < hay.length && qi < q.length; hi += 1) {
      if (hay[hi] === q[qi]) qi += 1;
    }
    if (qi === q.length) {
      scored.push({ item, score: 20, idx });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return scored.map((entry) => entry.item);
}

/**
 * Detect whether the textarea cursor is currently inside a line-start `/` command
 * or an inline `@` source/draft mention.
 */
export function parseInlineTrigger(value, cursorPos) {
  const text = String(value || "");
  const pos = typeof cursorPos === "number" ? Math.max(0, Math.min(text.length, cursorPos)) : text.length;
  const before = text.slice(0, pos);
  const lineStart = before.lastIndexOf("\n") + 1;
  const lineText = before.slice(lineStart);

  // Line-start `/` command trigger
  if (lineText.startsWith("/") && !/\s/.test(lineText.slice(1))) {
    return {
      kind: "slash",
      query: lineText.slice(1),
      start: lineStart,
      end: pos,
    };
  }

  // Inline `@` mention trigger (at start or preceded by whitespace)
  const atMatch = /(^|[\s(（\[【])@([^\s@]*)$/.exec(before);
  if (atMatch) {
    const query = atMatch[2] || "";
    const start = pos - query.length - 1;
    return {
      kind: "at",
      query,
      start,
      end: pos,
    };
  }

  return null;
}

/**
 * Build canonical reference snippet for an `@` selected source/draft item.
 */
export function formatAtReference(item) {
  if (!item) return "";
  const relPath = String(item.path || item.title || "").trim();
  const shortHash = String(item.short_hash || "").trim();
  if (shortHash) {
    return `[来源: ${relPath} @${shortHash}] `;
  }
  return `@${relPath} `;
}

export function createCommandPalette({
  dialogEl,
  searchInputEl,
  listEl,
  composerInputEl,
  inlineMenuEl,
  getCommands,
  getSlashItems,
  getAtItems,
  doc = typeof document !== "undefined" ? document : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  let isOpen = false;
  let activeIndex = 0;
  let currentMatches = [];
  let previousFocus = null;

  let inlineState = null;
  let inlineMatches = [];
  let inlineIndex = 0;

  function renderPaletteList() {
    if (!listEl || !doc) return;
    if (!currentMatches.length) {
      replaceChildren(
        listEl,
        el("div", { className: "wings-cmd-empty" }, "没有匹配的指令或任务，换个关键词试试。", doc),
        doc
      );
      return;
    }
    const rows = currentMatches.map((item, idx) =>
      el(
        "button",
        {
          type: "button",
          className: `wings-cmd-item${idx === activeIndex ? " active" : ""}`,
          role: "option",
          "aria-selected": idx === activeIndex ? "true" : "false",
          dataset: { cmdId: item.id || String(idx) },
          listeners: {
            mouseenter: () => {
              activeIndex = idx;
              renderPaletteList();
            },
            click: () => executePaletteItem(item),
          },
        },
        [
          el("span", { className: "wings-cmd-ico" }, svgIcon(item.icon || "search", { size: 15 }, doc), doc),
          el(
            "span",
            { className: "wings-cmd-body" },
            [
              el("strong", null, String(item.title || ""), doc),
              item.subtitle ? el("span", { className: "wings-cmd-sub" }, String(item.subtitle), doc) : null,
            ],
            doc
          ),
          item.shortcut ? el("kbd", { className: "wings-cmd-kbd" }, String(item.shortcut), doc) : null,
        ],
        doc
      )
    );
    replaceChildren(listEl, rows, doc);
  }

  function refreshPalette(query = "") {
    const all = typeof getCommands === "function" ? getCommands() : [];
    currentMatches = fuzzyFilterCommands(all, query).slice(0, 20);
    activeIndex = 0;
    renderPaletteList();
  }

  function open() {
    if (!dialogEl) return;
    previousFocus = doc ? doc.activeElement : null;
    isOpen = true;
    dialogEl.hidden = false;
    dialogEl.setAttribute("data-open", "true");
    if (searchInputEl) {
      searchInputEl.value = "";
      searchInputEl.focus();
    }
    refreshPalette("");
  }

  function close() {
    if (!dialogEl) return;
    isOpen = false;
    dialogEl.hidden = true;
    dialogEl.setAttribute("data-open", "false");
    if (previousFocus && typeof previousFocus.focus === "function") {
      try {
        previousFocus.focus();
      } catch (_err) {
        /* ignore focus restore error */
      }
    }
    previousFocus = null;
  }

  function executePaletteItem(item) {
    close();
    if (item && typeof item.run === "function") {
      item.run();
    }
  }

  // Inline `/` & `@` popup helpers
  function closeInlineMenu() {
    inlineState = null;
    inlineMatches = [];
    inlineIndex = 0;
    if (inlineMenuEl) {
      inlineMenuEl.hidden = true;
      replaceChildren(inlineMenuEl, [], doc);
    }
  }

  function applyInlineItem(item) {
    if (!composerInputEl || !inlineState || !item) return;
    const val = String(composerInputEl.value || "");
    const before = val.slice(0, inlineState.start);
    const after = val.slice(inlineState.end);
    if (inlineState.kind === "slash") {
      composerInputEl.value = (before + after).trimStart();
      closeInlineMenu();
      if (typeof item.run === "function") {
        item.run();
      } else if (item.prompt) {
        composerInputEl.value = item.prompt;
        composerInputEl.focus();
      }
      return;
    }
    const inserted = formatAtReference(item);
    composerInputEl.value = `${before}${inserted}${after}`;
    const nextPos = before.length + inserted.length;
    if (typeof composerInputEl.setSelectionRange === "function") {
      composerInputEl.setSelectionRange(nextPos, nextPos);
    }
    composerInputEl.focus();
    closeInlineMenu();
  }

  function renderInlineMenu() {
    if (!inlineMenuEl || !doc) return;
    if (!inlineState || !inlineMatches.length) {
      inlineMenuEl.hidden = true;
      return;
    }
    const header = el(
      "div",
      { className: "wings-inline-head" },
      inlineState.kind === "slash" ? "/ 快捷指令与配方（↑↓ 选择，Enter 执行）" : "@ 引用当前任务素材或草稿（Enter 插入）",
      doc
    );
    const items = inlineMatches.map((item, idx) =>
      el(
        "button",
        {
          type: "button",
          className: `wings-inline-item${idx === inlineIndex ? " active" : ""}`,
          role: "option",
          "aria-selected": idx === inlineIndex ? "true" : "false",
          listeners: {
            mousedown: (ev) => {
              ev.preventDefault();
              applyInlineItem(item);
            },
          },
        },
        [
          svgIcon(item.icon || (inlineState.kind === "slash" ? "brief" : "document"), { size: 14 }, doc),
          el("span", { className: "wings-inline-title" }, String(item.title || item.path || ""), doc),
          item.short_hash
            ? el("code", { className: "wings-inline-hash" }, `@${item.short_hash}`, doc)
            : item.subtitle
              ? el("span", { className: "wings-inline-sub" }, String(item.subtitle), doc)
              : null,
        ],
        doc
      )
    );
    replaceChildren(inlineMenuEl, [header, ...items], doc);
    inlineMenuEl.hidden = false;
  }

  function syncInlineFromComposer() {
    if (!composerInputEl) return;
    const trigger = parseInlineTrigger(composerInputEl.value, composerInputEl.selectionStart);
    if (!trigger) {
      closeInlineMenu();
      return;
    }
    const pool =
      trigger.kind === "slash"
        ? typeof getSlashItems === "function"
          ? getSlashItems()
          : []
        : typeof getAtItems === "function"
          ? getAtItems()
          : [];
    const matches = fuzzyFilterCommands(pool, trigger.query).slice(0, 10);
    if (!matches.length) {
      closeInlineMenu();
      return;
    }
    inlineState = trigger;
    inlineMatches = matches;
    inlineIndex = 0;
    renderInlineMenu();
  }

  if (searchInputEl) {
    searchInputEl.addEventListener("input", () => {
      refreshPalette(searchInputEl.value);
    });
    searchInputEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        close();
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (currentMatches.length) {
          activeIndex = (activeIndex + 1) % currentMatches.length;
          renderPaletteList();
        }
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (currentMatches.length) {
          activeIndex = (activeIndex - 1 + currentMatches.length) % currentMatches.length;
          renderPaletteList();
        }
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        if (currentMatches[activeIndex]) {
          executePaletteItem(currentMatches[activeIndex]);
        }
      }
    });
  }

  if (dialogEl) {
    dialogEl.addEventListener("click", (ev) => {
      if (ev.target === dialogEl) close();
    });
  }

  if (composerInputEl) {
    composerInputEl.addEventListener("input", syncInlineFromComposer);
    composerInputEl.addEventListener("keydown", (ev) => {
      if (!inlineState || !inlineMatches.length) return;
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        inlineIndex = (inlineIndex + 1) % inlineMatches.length;
        renderInlineMenu();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        inlineIndex = (inlineIndex - 1 + inlineMatches.length) % inlineMatches.length;
        renderInlineMenu();
      } else if (ev.key === "Enter" || ev.key === "Tab") {
        if (!ev.shiftKey && !ev.isComposing) {
          ev.preventDefault();
          ev.stopPropagation();
          applyInlineItem(inlineMatches[inlineIndex]);
        }
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        closeInlineMenu();
      }
    });
  }

  if (win) {
    win.addEventListener("keydown", (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && String(ev.key || "").toLowerCase() === "k") {
        ev.preventDefault();
        if (isOpen) close();
        else open();
      } else if (ev.key === "Escape" && isOpen) {
        ev.preventDefault();
        close();
      }
    });
  }

  return {
    open,
    close,
    isOpen: () => isOpen,
    refreshPalette,
    syncInlineFromComposer,
  };
}
