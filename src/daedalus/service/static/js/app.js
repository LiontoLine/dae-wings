/**
 * Dae-Wings Phase 1 native ES Module entrypoint (P1-REQ-01).
 * Unidirectional wiring: app.js -> views/* & components/* -> api.js / state.js / dom.js.
 */
import { apiClient } from "./api.js";
import { appStore } from "./state.js";
import { createToastManager } from "./components/toast.js";
import { createOwletController } from "./components/owlet.js";
import { createCommandPalette } from "./components/command_palette.js";
import { createPersonaBar } from "./components/persona_bar.js";
import { createOnboardingView } from "./views/onboarding.js";
import { createEvidenceStudioView } from "./views/evidence_studio.js";
import { createChatView } from "./views/chat.js";
import { createSettingsOverflowView } from "./views/settings.js";
import { createRadarView } from "./views/radar.js";
import { createSecurityConsoleView } from "./views/security_console.js";
import { createRecipeStudioView } from "./views/recipe_studio.js";
import { createNebulaPanelView } from "./views/nebula_panel.js";

function bootDaeWingsApp() {
  const shell = document.getElementById("dots-shell");
  if (!shell) return;

  const getBridge = () => (typeof window !== "undefined" ? window.DotsBridge : null);

  // 1. Toast + Undo queue
  const toast = createToastManager(document.getElementById("wings-toast-stack"));

  // 2. Live Owlet SSE-driven state machine (0 idle rAF)
  const owlet = createOwletController({
    pillEl: document.getElementById("wings-owlet-live-pill"),
    stageEl: document.getElementById("wings-mascot-stage"),
  });

  // 3. Dual-pane Evidence & Revision Studio (C07 UI + C08 Red-Team UI)
  const evidenceStudio = createEvidenceStudioView({
    rootEl: document.getElementById("wings-evidence-studio"),
    api: apiClient,
    store: appStore,
    toast,
  });

  // 3b. Phase 2 in-document views (SSE stays connected across view switches)
  const securityConsole = createSecurityConsoleView({
    rootEl: document.getElementById("wings-security-console"),
    api: apiClient,
    store: appStore,
    toast,
  });
  const recipeStudio = createRecipeStudioView({
    rootEl: document.getElementById("wings-recipe-studio"),
    api: apiClient,
    toast,
  });
  const nebulaPanel = createNebulaPanelView({
    rootEl: document.getElementById("wings-nebula2-panel"),
    api: apiClient,
    toast,
  });

  function switchToView(viewName) {
    const bridge = getBridge();
    if (bridge && typeof bridge.switchView === "function") {
      bridge.switchView(viewName);
    } else {
      shell.dataset.activeView = viewName;
      document.querySelectorAll("[data-view-panel]").forEach((p) => {
        p.classList.toggle("active", p.dataset.viewPanel === viewName);
      });
    }
    appStore.setState({ activeView: viewName });
    if (viewName === "evidence") {
      const bridgeState = bridge && bridge.getState ? bridge.getState() : appStore.getState();
      evidenceStudio.refresh(bridgeState.activeMissionId);
    } else if (viewName === "security") {
      securityConsole.refresh();
    } else if (viewName === "recipes") {
      recipeStudio.refresh();
    } else if (viewName === "nebula2") {
      nebulaPanel.refresh();
    }
  }

  document.querySelectorAll(".wings-nav-btn[data-view]").forEach((btn) => {
    const v = btn.dataset && btn.dataset.view;
    if (v === "security" || v === "recipes" || v === "nebula2") {
      btn.addEventListener("click", () => switchToView(v));
    }
  });

  // 4. First-run 3-step onboarding strip + 30s Keyless Sandbox & Arena modal (C02 UI)
  const onboarding = createOnboardingView({
    barEl: document.getElementById("wings-onboarding-bar"),
    dialogEl: document.getElementById("wings-sandbox-dialog"),
    api: apiClient,
    store: appStore,
    toast,
    onOpenModelDialog: () => {
      const bridge = getBridge();
      if (bridge) bridge.openModelDialog();
    },
    onTriggerUpload: () => {
      const fileInp = document.getElementById("wings-file-input");
      if (fileInp) fileInp.click();
    },
  });

  const openSandboxBtn = document.getElementById("wings-nav-sandbox");
  if (openSandboxBtn) {
    openSandboxBtn.addEventListener("click", () => onboarding.openSandboxDialog());
  }

  // 5. Custom Persona switcher & manager (C04)
  const personaBar = createPersonaBar({
    customSlotsEl: document.getElementById("wings-custom-personas-slot"),
    dialogEl: document.getElementById("wings-persona-dialog"),
    listEl: document.getElementById("wings-persona-list"),
    formEl: document.getElementById("wings-persona-form"),
    api: apiClient,
    toast,
    onSelectPersona: (persona) => {
      const bridge = getBridge();
      if (bridge && typeof bridge.setRole === "function") {
        bridge.setRole(persona.persona_id);
      }
      appStore.setState({ activeRole: persona.persona_id });
      toast.info(`已切换角色：${persona.name}`);
    },
  });

  const personaOpenBtn = document.getElementById("wings-persona-manage-btn");
  if (personaOpenBtn) {
    personaOpenBtn.addEventListener("click", () => personaBar.openDialog());
  }
  const personaCloseBtn = document.getElementById("wings-persona-close");
  if (personaCloseBtn) {
    personaCloseBtn.addEventListener("click", () => personaBar.closeDialog());
  }

  // 6. Global Cmd/Ctrl+K Command Palette & `/` `@` inline popup (C04)
  const commandPalette = createCommandPalette({
    dialogEl: document.getElementById("wings-cmd-palette"),
    searchInputEl: document.getElementById("wings-cmd-input"),
    listEl: document.getElementById("wings-cmd-list"),
    composerInputEl: document.getElementById("dots-input"),
    inlineMenuEl: document.getElementById("wings-inline-mention-menu"),
    getCommands: () => {
      const bridge = getBridge();
      const bState = bridge && bridge.getState ? bridge.getState() : appStore.getState();
      const base = [
        {
          id: "cmd-new-chat",
          title: "新建对话任务",
          subtitle: "开启一个新的隔离任务会话",
          keywords: "new chat mission",
          icon: "plus",
          shortcut: "N",
          run: () => bridge && bridge.newChat(),
        },
        {
          id: "cmd-evidence-studio",
          title: "打开双栏证据与修订工作室",
          subtitle: "查看 Truth Seal 验真印章、冻结原文联动与导出",
          keywords: "evidence studio truth seal verify export",
          icon: "evidence",
          shortcut: "E",
          run: () => switchToView("evidence"),
        },
        {
          id: "cmd-redteam",
          title: "一键只读红队挑刺",
          subtitle: "零写权限审校当前草稿证据缺口与逻辑冲突",
          keywords: "redteam audit challenge",
          icon: "redteam",
          run: () => {
            switchToView("evidence");
            setTimeout(() => evidenceStudio.runRedteam(), 120);
          },
        },
        {
          id: "cmd-sandbox",
          title: "开启 30 秒免 Key 沙盒与防投毒靶场",
          subtitle: "零外网体验抓谎验真、防投毒拦截与 5 组实弹靶场",
          keywords: "sandbox demo arena poison",
          icon: "sandbox",
          run: () => onboarding.openSandboxDialog(),
        },
        {
          id: "cmd-model",
          title: "打开大模型连接设置",
          subtitle: "配置本地或云端模型 API Key",
          keywords: "model api key settings",
          icon: "settings",
          run: () => bridge && bridge.openModelDialog(),
        },
        {
          id: "cmd-personas",
          title: "管理自定义角色（Persona）",
          subtitle: "切换、创建或删除自定义协作角色",
          keywords: "persona role custom",
          icon: "persona",
          run: () => personaBar.openDialog(),
        },
        {
          id: "cmd-approvals",
          title: "查看待签批动作与文件抽屉",
          subtitle: "审批 L2/L3 外发动作或预览工作区文件",
          keywords: "approvals files drawer",
          icon: "shield",
          run: () => bridge && bridge.openDrawer("approvals"),
        },
      ];
      const missions = (bState.missions || []).slice(0, 8).map((m) => ({
        id: `mission-${m.mission_id}`,
        title: `切换任务：${m.title || m.mission_id}`,
        subtitle: `${m.status || "CREATED"} · ${m.mission_id}`,
        keywords: `mission switch ${m.title || ""}`,
        icon: "chat",
        run: () => bridge && bridge.openMission(m.mission_id),
      }));
      const recipes = (appStore.getState().recipes || []).slice(0, 6).map((r) => ({
        id: `recipe-${r.recipe_id}`,
        title: `运行配方：${r.name}`,
        subtitle: r.description || r.category || "多步骤配方",
        keywords: `recipe ${r.name || ""}`,
        icon: "brief",
        run: async () => {
          try {
            const res = await apiClient.runRecipe(r.recipe_id);
            toast.success(`已触发配方「${r.name}」`);
            if (res && res.mission_id && bridge) bridge.openMission(res.mission_id);
          } catch (err) {
            toast.error(`运行配方失败：${err.message}`);
          }
        },
      }));
      return [...base, ...missions, ...recipes];
    },
    getSlashItems: () => {
      const recipes = (appStore.getState().recipes || []).map((r) => ({
        id: `slash-recipe-${r.recipe_id}`,
        title: `/${r.name}`,
        subtitle: r.description || "运行多步骤配方",
        icon: "brief",
        run: async () => {
          try {
            await apiClient.runRecipe(r.recipe_id);
            toast.success(`已触发配方「${r.name}」`);
          } catch (err) {
            toast.error(`运行配方失败：${err.message}`);
          }
        },
      }));
      return [
        {
          id: "slash-verify",
          title: "/verify",
          subtitle: "打开双栏证据工作室并核验真相印章",
          icon: "verified",
          run: () => switchToView("evidence"),
        },
        {
          id: "slash-redteam",
          title: "/redteam",
          subtitle: "发起一键只读红队挑刺",
          icon: "redteam",
          run: () => {
            switchToView("evidence");
            setTimeout(() => evidenceStudio.runRedteam(), 120);
          },
        },
        {
          id: "slash-sandbox",
          title: "/sandbox",
          subtitle: "打开 30 秒免 Key 沙盒与防投毒靶场",
          icon: "sandbox",
          run: () => onboarding.openSandboxDialog(),
        },
        ...recipes,
      ];
    },
    getAtItems: () => {
      const bridge = getBridge();
      const bState = bridge && bridge.getState ? bridge.getState() : appStore.getState();
      return (bState.workspaceFiles || []).map((f) => ({
        id: `file-${f.path}`,
        title: f.path,
        path: f.path,
        short_hash: f.short_hash || "",
        subtitle: f.is_markdown ? "Markdown 草稿/笔记" : "工作区素材",
        icon: "document",
      }));
    },
  });

  const cmdOpenBtn = document.getElementById("wings-cmd-open-btn");
  if (cmdOpenBtn) {
    cmdOpenBtn.addEventListener("click", () => commandPalette.open());
  }

  // 7. Chat compact mobile status strip (P1-REQ-04)
  createChatView({
    mobileStatusStripEl: document.getElementById("wings-mobile-status-strip"),
    store: appStore,
    onOpenApprovals: () => {
      const bridge = getBridge();
      if (bridge) bridge.openDrawer("approvals");
    },
    onOpenEvidence: () => switchToView("evidence"),
  });

  // 8. Mobile <= 820px overflow menu ensuring 100% entry reachability (P1-REQ-04)
  createSettingsOverflowView({
    triggerBtn: document.getElementById("wings-mobile-more-nav-btn"),
    menuEl: document.getElementById("wings-mobile-more-menu"),
    actions: [
      { id: "evidence", label: "双栏证据工作室", icon: "evidence", run: () => switchToView("evidence") },
      { id: "sandbox", label: "30 秒沙盒与防投毒靶场", icon: "sandbox", run: () => onboarding.openSandboxDialog() },
      { id: "cmd", label: "全局命令面板 (⌘K)", icon: "search", run: () => commandPalette.open() },
      { id: "drawer", label: "文件与待签批抽屉", icon: "folder", run: () => getBridge() && getBridge().openDrawer("files") },
      { id: "model", label: "模型与 API Key 设置", icon: "settings", run: () => getBridge() && getBridge().openModelDialog() },
      { id: "personas", label: "自定义角色 Persona", icon: "persona", run: () => personaBar.openDialog() },
      {
        id: "adv",
        label: "高级权限与守护中心",
        icon: "shield",
        run: () => getBridge() && getBridge().openAdvTab("system"),
      },
      {
        id: "theme",
        label: "切换浅色 / 深色外观",
        icon: "theme-moon",
        run: () => {
          const btn = document.getElementById("wings-theme-toggle");
          if (btn) btn.click();
        },
      },
    ],
  });

  // 9. Radar quick links
  const radarView = createRadarView({
    store: appStore,
    onOpenEvidence: (mid) => {
      if (mid) appStore.setState({ activeMissionId: mid });
      switchToView("evidence");
    },
  });
  radarView.attachQuickLinks();

  // 10. Wire nav tab click for Evidence Studio
  const evidenceNavBtn = document.querySelector('.wings-nav-btn[data-view="evidence"]');
  if (evidenceNavBtn) {
    evidenceNavBtn.addEventListener("click", () => {
      const bridge = getBridge();
      const bState = bridge && bridge.getState ? bridge.getState() : appStore.getState();
      evidenceStudio.refresh(bState.activeMissionId);
    });
  }

  // 11. Bridge SSE / Mission / Model events from dots.js into modular store + live owlet
  function syncOwletFromSse(detail) {
    if (!detail) return;
    const nextOwlet = owlet.handleSseEvent(detail);
    const prevTainted = appStore.getState().tainted;
    const nextTainted =
      detail.type === "taint_cleared"
        ? false
        : prevTainted || nextOwlet === "shield_taint";
    appStore.setState({
      owletState: nextOwlet,
      tainted: nextTainted,
    });
    if (detail.type === "sources_ingested") {
      onboarding.markSourceIngested();
    }
  }

  appStore.on("sse", syncOwletFromSse);

  window.addEventListener("daewings:sse", (ev) => {
    const detail = ev && ev.detail ? ev.detail : null;
    if (!detail) return;
    appStore.dispatchSseEvent(detail);
  });

  document.querySelectorAll(".wings-role-pill[data-role]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset && btn.dataset.role) {
        personaBar.syncActiveRole(btn.dataset.role);
        appStore.setState({ activeRole: btn.dataset.role });
      }
    });
  });

  window.addEventListener("daewings:mission-loaded", (ev) => {
    const detail = ev && ev.detail ? ev.detail : null;
    if (!detail || !detail.mission) return;
    const bridge = getBridge();
    const bState = bridge && bridge.getState ? bridge.getState() : {};
    appStore.setState({
      activeMissionId: detail.mission.mission_id,
      tainted: Boolean(detail.tainted),
      missions: bState.missions || appStore.getState().missions,
    });
    if (detail.tainted) {
      owlet.setState("shield_taint");
    } else if (owlet.getState() === "shield_taint") {
      owlet.setState("idle");
    }
    if (appStore.getState().activeView === "evidence") {
      evidenceStudio.refresh(detail.mission.mission_id);
    }
  });

  window.addEventListener("daewings:model-status", (ev) => {
    const detail = ev && ev.detail ? ev.detail : {};
    appStore.setState({ hasConfiguredModel: Boolean(detail.hasModel) });
    onboarding.setModelConfigured(Boolean(detail.hasModel));
  });

  // Initial lightweight hydration
  personaBar.refresh();
  apiClient
    .listRecipes()
    .then((res) => {
      if (res && Array.isArray(res.recipes)) {
        appStore.setState({ recipes: res.recipes });
      }
    })
    .catch(() => {});

  window.DaeWingsApp = {
    store: appStore,
    api: apiClient,
    toast,
    owlet,
    commandPalette,
    personaBar,
    onboarding,
    evidenceStudio,
    securityConsole,
    recipeStudio,
    nebulaPanel,
    switchToView,
  };
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootDaeWingsApp);
} else {
  bootDaeWingsApp();
}
