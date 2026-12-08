# ruff: noqa: RUF001
"""Phase 5.1 tests: Dae-Wings icon, 4-view UI, workspace files API, trigger toggle, & MD XSS."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import load_settings
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"


def test_wings_routes_svg_icon_and_four_view_shell(tmp_path: Path) -> None:
    """`/`, `/wings`, and `/dots` serve standalone zero-CDN Dae-Wings without legacy Daedalus UI."""
    settings = load_settings(None, workspace_root=str(tmp_path / "ws"))
    app = create_app(settings)
    with TestClient(app) as client:
        for route in ("/", "/wings", "/dots"):
            resp = client.get(route)
            assert resp.status_code == 200
            html = resp.text
            for hook in (
                "<title>Dae-Wings</title>",
                'id="dots-shell"',
                'data-wings-theme="light"',
                'data-view-panel="chat"',
                'data-view-panel="brief"',
                'data-view-panel="followups"',
                'data-view-panel="about"',
                'data-role="general"',
                'data-role="report"',
                'data-role="notes"',
                'data-role="coder"',
                'data-effort="low"',
                'data-effort="medium"',
                'data-effort="high"',
                'data-cap="files_read"',
                'data-cap="files_write"',
                'data-cap="files_delete"',
                'data-cap="memory"',
                'data-cap="web"',
                'data-cap="shell"',
                'data-cap="code"',
                'id="wings-quick-writable"',
                'id="wings-egress-badge"',
                'id="wings-attach-btn"',
                'id="wings-file-input"',
                'id="wings-more-popover"',
                'data-schedule-preset=',
                'id="wings-model-dialog"',
                'id="wings-drawer"',
                'id="wings-kill-card"',
                "/static/wings-icon.svg",
                "/static/wings-md.js",
            ):
                assert hook in html, f"{route} missing expected UI hook {hook!r}"
            assert "Daedalus" not in html
            assert "/static/console.js" not in html
            assert "cdn.jsdelivr.net" not in html
            assert "unpkg.com" not in html

        icon = client.get("/static/wings-icon.svg")
        assert icon.status_code == 200
        assert len(icon.content) < 3072
        assert "<svg" in icon.text and "<script" not in icon.text.lower()

        md_js = client.get("/static/wings-md.js")
        assert md_js.status_code == 200
        assert "renderMarkdown" in md_js.text and "sanitizeUrl" in md_js.text


def test_default_mission_includes_browser_tools(tmp_path: Path) -> None:
    """Default Dae-Wings mission allowlist includes browser_browse and browser_interact."""
    settings = load_settings(None, workspace_root=str(tmp_path / "ws"))
    app = create_app(settings)
    with TestClient(app) as client:
        created = client.post(
            "/api/dots/missions",
            json={"title": "Weekly Digest", "objective": "Summarize weekly updates."},
        )
        assert created.status_code == 201
        tools = created.json()["mission"]["constraints"]["allowed_tools"]
        assert "browser_browse" in tools
        assert "browser_interact" in tools


def test_workspace_files_api_list_read_redaction_and_traversal_defense(tmp_path: Path) -> None:
    """Workspace artifact API lists safe files, scrubs secrets, and blocks traversal/symlinks."""
    settings = load_settings(None, workspace_root=str(tmp_path / "ws"))
    app = create_app(settings)

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("TOP SECRET OUTSIDE WORKSPACE", encoding="utf-8")

    with TestClient(app) as client:
        created = client.post(
            "/api/dots/missions",
            json={"title": "Weekly Report", "objective": "Produce weekly-report.md"},
        )
        assert created.status_code == 201
        mission = created.json()["mission"]
        mid = mission["mission_id"]
        ws_root = Path(mission["workspace_root"])

        (ws_root / "reports").mkdir(parents=True, exist_ok=True)
        (ws_root / "reports" / "weekly.md").write_text(
            "# Weekly Report\n\n- [x] Shipped P5.1\nToken: sk-abcdefghijklmnopqrstuvwxyz012345\n",
            encoding="utf-8",
        )
        (ws_root / ".hidden_note").write_text("hidden", encoding="utf-8")
        (ws_root / "bin.dat").write_bytes(b"\x00\x01\x02binary")
        (ws_root / "escape_link.txt").symlink_to(outside_file)

        listed = client.get(f"/api/dots/missions/{mid}/files")
        assert listed.status_code == 200
        paths = [f["path"] for f in listed.json()["files"]]
        assert "reports/weekly.md" in paths
        assert ".hidden_note" not in paths
        assert "escape_link.txt" not in paths

        md_item = next(f for f in listed.json()["files"] if f["path"] == "reports/weekly.md")
        assert md_item["is_markdown"] is True and md_item["previewable"] is True

        read_ok = client.get(f"/api/dots/missions/{mid}/file", params={"path": "reports/weekly.md"})
        assert read_ok.status_code == 200
        body = read_ok.json()
        assert body["is_markdown"] is True and body["binary"] is False
        assert "# Weekly Report" in body["content"]
        assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in body["content"]

        read_bin = client.get(f"/api/dots/missions/{mid}/file", params={"path": "bin.dat"})
        assert read_bin.status_code == 200
        assert read_bin.json()["binary"] is True and read_bin.json()["content"] == ""

        # Traversal, absolute path, and symlink escapes must all be refused.
        for bad_path in ("../outside_secret.txt", "/etc/hosts", "escape_link.txt", "a/../b"):
            bad = client.get(f"/api/dots/missions/{mid}/file", params={"path": bad_path})
            assert bad.status_code == 422, f"expected 422 for {bad_path!r}, got {bad.status_code}"

        missing = client.get(f"/api/dots/missions/{mid}/file", params={"path": "nope.md"})
        assert missing.status_code == 404


def test_trigger_toggle_endpoint(tmp_path: Path) -> None:
    """Operators can pause and resume standing triggers directly from the Follow-ups view."""
    settings = load_settings(None, workspace_root=str(tmp_path / "ws"))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post(
            "/api/dots/missions",
            json={"title": "Friday Summary", "objective": "Generate Friday weekly summary."},
        ).json()["mission"]["mission_id"]

        created = client.post(
            "/api/dots/triggers",
            json={
                "mission_id": mid,
                "kind": "cron",
                "schedule_or_pattern": "0 18 * * 5",
                "max_fires_per_day": 4,
            },
        )
        assert created.status_code == 201
        tid = created.json()["trigger"]["trigger_id"]
        assert created.json()["trigger"]["enabled"] is True

        paused = client.post(f"/api/dots/triggers/{tid}/toggle", json={"enabled": False})
        assert paused.status_code == 200
        assert paused.json()["trigger"]["enabled"] is False

        resumed = client.post(f"/api/dots/triggers/{tid}/toggle", json={"enabled": True})
        assert resumed.status_code == 200
        assert resumed.json()["trigger"]["enabled"] is True


def test_chat_thinking_effort_role_preset_and_capability_filtering(tmp_path: Path) -> None:
    """Thinking effort, role preset, and capability toggles shape loop prompt and active tools."""
    from daedalus.model.base import Completion, Message

    captured_prompts: list[str] = []

    class _CapturingModel:
        name = "capture"
        model = "fake-wings"

        def complete(
            self,
            messages: list[Message],
            *,
            temperature: float = 0.0,
            max_tokens: int = 4096,
            response_format_json: bool = False,
        ) -> Completion:
            del temperature, max_tokens, response_format_json
            captured_prompts.append(messages[0].content)
            return Completion(
                text=json.dumps({"action": "final", "thought": "ok", "answer": "## 已完成"}),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=15,
            )

    settings = load_settings(None, workspace_root=str(tmp_path / "ws"))
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.daedalus.dots.set_model_factory(lambda: _CapturingModel())
        mid = client.post(
            "/api/dots/missions",
            json={"title": "Weekly Report", "objective": "Summarize weekly work."},
        ).json()["mission"]["mission_id"]

        resp = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "请按深度思考模式整理周报，只使用本地文件。",
                "wait": True,
                "thinking_effort": "high",
                "role_preset": "report",
                "enabled_capabilities": ["files"],
            },
        )
        assert resp.status_code == 200
        assert len(captured_prompts) == 1
        sys_prompt = captured_prompts[0]
        assert "Thinking effort: HIGH" in sys_prompt
        assert "Work Report Specialist" in sys_prompt
        assert "=== REGISTERED TOOLS ===" in sys_prompt
        tools_section = sys_prompt.split("=== REGISTERED TOOLS ===", 1)[1]
        assert "fs_read" in tools_section
        assert "safe_shell" not in tools_section
        assert "web_fetch" not in tools_section
        assert "CORE MEMORY BASELINE" not in sys_prompt

        detail = client.get(f"/api/dots/missions/{mid}").json()
        user_events = [e for e in detail["events"] if e["type"] == "user_message"]
        assert user_events
        assert user_events[-1]["payload"]["thinking_effort"] == "high"
        assert user_events[-1]["payload"]["enabled_capabilities"] == ["files"]


def test_wings_markdown_and_xss_neutralization_in_node() -> None:
    """Verify 15+ Markdown constructs, 6+ XSS vectors, and all Dae-Wings UI renderers in Node."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")

    script = f"""
const assert = require("assert");
const md = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});

// 1. Rich Markdown constructs
const sample = [
  "# 本周汇报",
  "## 核心产出",
  "### 明细",
  "#### 备注",
  "完成了 **P5.1 视觉升级**、*双主题*、~~旧样式~~ 与 `wings-md.js`。",
  "访问 [Dae-Wings](https://github.com/LiontoLine/dae-wings) 或 [内部审计](/audit/run-1)。",
  "> 结论先行，安全零降级。",
  "---",
  "| 模块 | 状态 | 备注 |",
  "| --- | --- | --- |",
  "| 图标 | 完成 | 迷宫回纹飞翼 D |",
  "| Markdown | 完成 | 零依赖防 XSS |",
  "- [x] 完成四板块布局",
  "- [ ] 进入 P5.2 流式升级",
  "- 普通列表项",
  "1. 第一步",
  "2. 第二步",
  "```python",
  "print('<ok>')",
  "```",
].join("\\n");

const rendered = md.renderMarkdown(sample);
assert(rendered.includes('<h1 class="wmd-h wmd-h1">本周汇报</h1>'));
assert(rendered.includes('<h2 class="wmd-h wmd-h2">核心产出</h2>'));
assert(rendered.includes('<h3 class="wmd-h wmd-h3">明细</h3>'));
assert(rendered.includes('<h4 class="wmd-h wmd-h4">备注</h4>'));
assert(rendered.includes("<strong>P5.1 视觉升级</strong>"));
assert(rendered.includes("<em>双主题</em>"));
assert(rendered.includes("<del>旧样式</del>"));
assert(rendered.includes('<code class="wmd-code">wings-md.js</code>'));
assert(rendered.includes('href="https://github.com/LiontoLine/dae-wings"'));
assert(rendered.includes('href="/audit/run-1"'));
assert(rendered.includes('<blockquote class="wmd-quote">'));
assert(rendered.includes('<hr class="wmd-hr" />'));
assert(rendered.includes('<table class="wmd-table">') && rendered.includes("迷宫回纹飞翼 D"));
assert(rendered.includes('class="wmd-task-item done"') && rendered.includes("进入 P5.2 流式升级"));
assert(rendered.includes('<ol class="wmd-list wmd-ol">'));
assert(rendered.includes('class="wmd-copy-btn"') && rendered.includes("&lt;ok&gt;"));

// 2. Six distinct XSS vectors must be 100% neutralized
const xssPayloads = [
  '<script>alert(1)</script>',
  '<img src=x onerror=alert(1)>',
  '[bad](javascript:alert(1))',
  '[bad2](JaVaScRiPt:alert(2))',
  '[bad3](data:text/html,<script>alert(3)</script>)',
  '<svg onload=alert(4)>',
  'text " onmouseover="alert(5)"',
];
for (const vec of xssPayloads) {{
  const out = md.renderMarkdown(vec);
  assert(!/<script/i.test(out), "raw <script> leaked: " + out);
  assert(!/<img/i.test(out), "raw <img> leaked: " + out);
  assert(!/<svg/i.test(out), "raw <svg> leaked: " + out);
  assert(!/href="javascript:/i.test(out), "javascript: href leaked: " + out);
  assert(!/href="data:/i.test(out), "data: href leaked: " + out);
  assert(!/\\sonerror=/i.test(out) || out.includes("&lt;img"), "onerror attr leaked: " + out);
}}

// 3. New & legacy DotsUI pure renderers
const finHtml = ui.renderTimelineEvent({{
  seq: 3,
  type: "session_finished",
  payload: {{ status: "COMPLETED", answer: "## 周报\\n- [x] 交付完成" }},
}});
assert(finHtml.includes("wmd-root") && finHtml.includes("导出 .md") && !finHtml.includes("JSON"));

const stepHtml = ui.renderTimelineEvent({{
  seq: 2,
  type: "tool_called",
  payload: {{ tool_name: "fs_write", arguments: {{ path: "a.md" }} }},
}});
assert(stepHtml.includes("<details") && stepHtml.includes("fs_write"));

const briefHtml = ui.renderBriefKpis({{
  missions_total: 4,
  sessions_today: 7,
  approvals_pending: 1,
  approvals_rejected: 0,
  tokens_used_today: 1200,
  memory_bands: {{ hot: 3, warm: 5, cold: 1 }},
  kill_switch_active: false,
}});
assert(briefHtml.includes("🔥3") && briefHtml.includes("1200"));

const trgHtml = ui.renderTriggersList([{{
  trigger_id: "trg-1",
  mission_id: "m-1",
  kind: "cron",
  schedule_or_pattern: "0 9 * * 1-5",
  enabled: true,
  fires_today: 1,
  max_fires_per_day: 12,
}}]);
assert(trgHtml.includes("每个工作日 09:00") && trgHtml.includes("data-trigger-toggle"));

const fileHtml = ui.renderWorkspaceFiles([{{
  path: "reports/weekly.md",
  size_bytes: 2048,
  is_markdown: true,
}}], "reports/weekly.md");
assert(fileHtml.includes("reports/weekly.md") && fileHtml.includes("2.0 KB"));

const connHtml = ui.renderConnectors({{
  connectors: [{{ name: "notion", allowed_tools: ["mcp.notion.read"], allowed_domains: ["api.notion.com"], credential_present: true }}],
}});
assert(connHtml.includes("notion") && connHtml.includes("api.notion.com"));

const verHtml = ui.renderVerificationReport({{
  status: "VERIFIED",
  checks: [{{ name: "files", ok: true, detail: "exists" }}],
  auto_paused: false,
}});
assert(verHtml.includes("核验通过"));

// 4. Interactive 3D Owlet Mascot reaction, tips & personalized memory/reminder engine
assert(Array.isArray(ui.MASCOT_ACTIONS) && ui.MASCOT_ACTIONS.length >= 6);
assert(Array.isArray(ui.MASCOT_TIPS) && ui.MASCOT_TIPS.length >= 6);
assert(Array.isArray(ui.MASCOT_DIALOGUES) && ui.MASCOT_DIALOGUES.some((d) => d.quickPrompt));

const personalDeck = ui.buildPersonalizedMascotDeck({{
  memories: [
    {{ memory_id: "mem-1", memory_key: "writing_style", content: "喜欢结论先行的三段式结构", temperature: 0.95 }},
    {{ memory_id: "mem-2", memory_key: "weekly_focus", content: "重点推进 Android 同构版本打磨", temperature: 0.6 }},
  ],
  promotionCandidates: [{{ memory_id: "cand-1" }}],
  missions: [
    {{ mission_id: "m-running", title: "季度 OKR 复盘", status: "RUNNING" }},
  ],
  approvals: [
    {{ approval_id: "ap-1", status: "AWAITING_APPROVAL", summary: "同步本周日报到 Obsidian" }},
  ],
  triggers: [
    {{ trigger_id: "tr-1", enabled: true, schedule_or_pattern: "0 9 * * 1-5" }},
  ],
  radarItems: [
    {{ title: "dae-wings/main 新增提交", status: "attention" }},
  ],
  hour: 10,
}});
assert(personalDeck.personal.some((d) => d.category === "memory" && d.speech.includes("喜欢结论先行的三段式结构")));
assert(personalDeck.personal.some((d) => d.action === "drawer-approvals" && d.speech.includes("1 项待签批")));
assert(personalDeck.personal.some((d) => d.action === "open-mission" && d.missionId === "m-running"));
assert(personalDeck.personal.some((d) => d.action === "followups" && d.speech.includes("每个工作日 09:00")));
assert(personalDeck.personal.some((d) => d.action === "brief" && d.speech.includes("dae-wings/main")));
assert(personalDeck.tips.some((d) => d.category === "tip" && d.action === "attach"));

const personalCtx = {{
  memories: [{{ memory_id: "m1", memory_key: "pref", content: "输出要简洁直接", temperature: 0.9 }}],
  approvals: [{{ approval_id: "a1", status: "AWAITING_APPROVAL", summary: "写出周报" }}],
  missions: [{{ mission_id: "m-run", title: "线上联调", status: "RUNNING" }}],
}};
const r1 = ui.pickMascotReaction({{ lastActionId: "", lastDialogueId: "" }}, {{ randFn: () => 0.1, context: personalCtx }});
assert(r1.dialogue.category === "reminder" || r1.dialogue.category === "memory", "first poke should surface personalized item");
const r2 = ui.pickMascotReaction(r1.nextState, {{ randFn: () => 0.62, context: personalCtx }});
assert(r1.action.id !== r2.action.id, "consecutive actions should not repeat");
assert(r1.dialogue.id !== r2.dialogue.id, "consecutive dialogues should not repeat");

const rSuper = ui.pickMascotReaction(r2.nextState, {{ comboCount: 3, randFn: () => 0.5, context: personalCtx }});
assert.strictEqual(rSuper.action.id, "super-star");
assert.strictEqual(rSuper.dialogue.superOnly, true);

console.log("wings_p5_1_node_ok");
"""
    proc = subprocess.run(
        [node, "-e", script],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0 and "wings_p5_1_node_ok" in proc.stdout, (
        f"Node verification failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    )
