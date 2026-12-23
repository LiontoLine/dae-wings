/**
 * Custom Persona Switcher & Manager (P1-REQ-16).
 * Preserves the 4 built-in roles (non-deletable) and manages user custom personas via `/api/dots/personas`.
 */
import { el, replaceChildren, svgIcon } from "../dom.js";

export const BUILTIN_PERSONAS = Object.freeze([
  Object.freeze({
    persona_id: "general",
    name: "主助理",
    description: "日常协作与任务统筹",
    default_effort: "medium",
    icon: "chat",
    builtin: true,
  }),
  Object.freeze({
    persona_id: "report",
    name: "汇报官",
    description: "结论先行的周报/复盘/汇报",
    default_effort: "medium",
    icon: "brief",
    builtin: true,
  }),
  Object.freeze({
    persona_id: "notes",
    name: "纪要官",
    description: "会议纪要、决策与行动项提炼",
    default_effort: "medium",
    icon: "document",
    builtin: true,
  }),
  Object.freeze({
    persona_id: "coder",
    name: "工程官",
    description: "受控代码审查与实现",
    default_effort: "high",
    icon: "settings",
    builtin: true,
  }),
]);

export const BUILTIN_PERSONA_IDS = new Set(BUILTIN_PERSONAS.map((p) => p.persona_id));

export function validateCustomPersona(input) {
  const personaId = String((input && input.persona_id) || "").trim().toLowerCase();
  const name = String((input && input.name) || "").trim();
  const guidance = String((input && input.system_guidance) || "").trim();
  const description = String((input && input.description) || "").trim();
  const effort = String((input && input.default_effort) || "medium").trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(personaId)) {
    return { ok: false, error: "角色 ID 须为 1–48 位小写字母、数字、下划线或连字符，首位须为字母或数字" };
  }
  if (BUILTIN_PERSONA_IDS.has(personaId)) {
    return { ok: false, error: "内置预设角色不可覆盖" };
  }
  if (!name || name.length > 80) {
    return { ok: false, error: "角色名称须为 1–80 字符" };
  }
  if (description.length > 400) {
    return { ok: false, error: "角色简介不能超过 400 字符" };
  }
  if (guidance.length > 2000) {
    return { ok: false, error: "风格指导不能超过 2000 字符" };
  }
  if (!["low", "medium", "high"].includes(effort)) {
    return { ok: false, error: "默认思考强度须为 low / medium / high" };
  }
  return {
    ok: true,
    payload: {
      persona_id: personaId,
      name,
      description,
      system_guidance: guidance,
      default_effort: effort,
      icon: String((input && input.icon) || "persona").trim() || "persona",
    },
  };
}

export function mergePersonas(serverPersonas) {
  const custom = (Array.isArray(serverPersonas) ? serverPersonas : []).filter(
    (p) => p && p.persona_id && !BUILTIN_PERSONA_IDS.has(p.persona_id) && p.builtin !== true
  );
  return [...BUILTIN_PERSONAS, ...custom.map((p) => ({ ...p, builtin: false }))];
}

export function createPersonaBar({
  customSlotsEl,
  dialogEl,
  listEl,
  formEl,
  api,
  toast,
  onSelectPersona,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  let personas = [...BUILTIN_PERSONAS];
  let activeId = "general";

  function renderBar() {
    if (!customSlotsEl || !doc) return;
    const customList = personas.filter((p) => !p.builtin);
    const pills = customList.map((p) =>
      el(
        "button",
        {
          type: "button",
          className: `wings-role-pill wings-custom-persona-pill${activeId === p.persona_id ? " active" : ""}`,
          dataset: { role: p.persona_id, customPersona: "true" },
          "aria-pressed": String(activeId === p.persona_id),
          title: p.description || p.name,
          listeners: {
            click: () => selectPersona(p),
          },
        },
        [
          el("span", { className: "wings-role-dot" }, null, doc),
          svgIcon(p.icon || "persona", { size: 13 }, doc),
          el("span", null, p.name, doc),
        ],
        doc
      )
    );
    replaceChildren(customSlotsEl, pills, doc);
  }

  function renderDialogList() {
    if (!listEl || !doc) return;
    const cards = personas.map((p) =>
      el(
        "div",
        { className: "wings-persona-card", dataset: { personaId: p.persona_id } },
        [
          el(
            "div",
            { className: "wings-persona-meta" },
            [
              el("strong", null, p.name, doc),
              el("span", { className: "dots-pill neutral" }, p.builtin ? "内置预设" : `自定义 · ${p.default_effort || "medium"}`, doc),
              p.description ? el("p", { className: "wings-sub" }, p.description, doc) : null,
            ],
            doc
          ),
          el(
            "div",
            { className: "wings-persona-actions" },
            [
              el(
                "button",
                {
                  type: "button",
                  className: "wings-btn ghost small",
                  listeners: {
                    click: () => {
                      selectPersona(p);
                      closeDialog();
                    },
                  },
                },
                "切换使用",
                doc
              ),
              !p.builtin
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "wings-btn danger-soft small",
                      dataset: { deletePersona: p.persona_id },
                      listeners: { click: () => removePersona(p.persona_id) },
                    },
                    "删除",
                    doc
                  )
                : null,
            ],
            doc
          ),
        ],
        doc
      )
    );
    replaceChildren(listEl, cards, doc);
  }

  function syncActiveRole(roleId) {
    activeId = roleId;
    if (!doc) return;
    doc.querySelectorAll(".wings-role-pill[data-role]").forEach((btn) => {
      const active = btn.dataset.role === activeId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
      if (active) btn.scrollIntoView({ block: "nearest", inline: "nearest" });
    });
  }

  function selectPersona(persona) {
    syncActiveRole(persona.persona_id);
    if (typeof onSelectPersona === "function") onSelectPersona(persona);
  }

  async function refresh() {
    if (!api || typeof api.listPersonas !== "function") {
      renderBar();
      renderDialogList();
      return personas;
    }
    try {
      const data = await api.listPersonas();
      const raw = Array.isArray(data) ? data : data.personas || [];
      personas = mergePersonas(raw);
    } catch (err) {
      if (toast) toast.error(`读取角色失败：${err.message}`);
      return personas;
    }
    if (!personas.some((p) => p.persona_id === activeId)) selectPersona(BUILTIN_PERSONAS[0]);
    renderBar();
    renderDialogList();
    return personas;
  }

  async function removePersona(personaId) {
    if (BUILTIN_PERSONA_IDS.has(personaId)) {
      if (toast) toast.warning("内置预设角色不可删除");
      return;
    }
    try {
      await api.deletePersona(personaId);
      personas = personas.filter((p) => p.persona_id !== personaId);
      if (activeId === personaId) selectPersona(BUILTIN_PERSONAS[0]);
      renderBar();
      renderDialogList();
      if (toast) toast.success("已删除自定义角色");
    } catch (err) {
      if (toast) toast.error(`删除失败：${err.message}`);
    }
  }

  function openDialog() {
    if (!dialogEl) return;
    refresh();
    if (typeof dialogEl.showModal === "function") {
      if (!dialogEl.open) dialogEl.showModal();
    } else {
      dialogEl.hidden = false;
    }
  }

  function closeDialog() {
    if (!dialogEl) return;
    if (typeof dialogEl.close === "function" && dialogEl.open) {
      dialogEl.close();
    } else {
      dialogEl.hidden = true;
    }
  }

  if (formEl) {
    formEl.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(formEl);
      const checked = validateCustomPersona({
        persona_id: fd.get("persona_id"),
        name: fd.get("name"),
        description: fd.get("description"),
        system_guidance: fd.get("system_guidance"),
        default_effort: fd.get("default_effort"),
      });
      if (!checked.ok) {
        if (toast) toast.warning(checked.error);
        return;
      }
      try {
        await api.savePersona(checked.payload);
        formEl.reset();
        await refresh();
        if (toast) toast.success(`已保存自定义角色「${checked.payload.name}」`);
      } catch (err) {
        if (toast) toast.error(`保存角色失败：${err.message}`);
      }
    });
  }

  return {
    refresh,
    openDialog,
    closeDialog,
    getPersonas: () => personas.slice(),
    selectPersona,
    syncActiveRole,
  };
}
