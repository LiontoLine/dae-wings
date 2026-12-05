# ruff: noqa: RUF001
"""Behavioral contract tests for Dae-Wings editor-grade workbench UX & Nebula on-demand motion.

Verifies:
1. Smart scroll-pin (`isNearBottom`) & selection protection (never hijacks user scroll).
2. Single-slot Task Progress Card collapsing tool/turn events across starting / read / write /
   approval_parked / failed-with-preserved-draft phases with zero fake percentages.
3. Precision citation highlighting: ONLY exact heading match on unchanged source triggers pulse;
   missing heading shows honest "文件版本一致，未定位到该小节" with zero highlight; race-condition
   sequence guard + Esc focus restore wired in `dots.js`.
4. Quiet inline memory tags (`建议记住` / in-place settled state / evolved undo marker) and
   per-file attachment lifecycle (`待发送` / `已入库 · 只读` / single-file retry).
5. 3D Nebula on-demand rendering loop (`isCameraSettled`, `shouldContinueAnimationLoop`) and
   `prefers-reduced-motion` immediate snap with zero idle rAF drain.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"
TEMPLATES_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "templates"


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_editor_scroll_task_card_citation_highlight_and_memory_contracts() -> None:
    dots_js_path = STATIC_DIR / "dots.js"
    dots_html = (TEMPLATES_DIR / "dots.html").read_text(encoding="utf-8")
    dots_js_src = dots_js_path.read_text(encoding="utf-8")

    # Template & DOM wiring invariants
    assert 'id="wings-scroll-bottom-btn"' in dots_html
    assert "hasActiveSelectionInStream" in dots_js_src
    assert "citeRequestSeq" in dots_js_src
    assert "closeCitationPreview(true)" in dots_js_src
    assert "data-retry-attach" in dots_js_src
    assert "setSubmitting(" in dots_js_src

    _run_node(
        f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(dots_js_path))});

// 1. Smart scroll threshold (near bottom vs scrolled up reading)
assert.strictEqual(ui.isNearBottom({{ scrollTop: 940, clientHeight: 500, scrollHeight: 1460 }}), true);
assert.strictEqual(ui.isNearBottom({{ scrollTop: 320, clientHeight: 500, scrollHeight: 1460 }}), false);

// 2. Single-slot Task Progress Card transitions across all 5 states
const sStart = ui.summarizeTaskRun([{{ seq: 1, type: "session_started", payload: {{}} }}], {{ role: "notes" }});
assert.strictEqual(sStart.phase, "working");
assert(sStart.headline.includes("正在整理会议纪要"), "unexpected start headline: " + sStart.headline);
assert(!sStart.headline.includes("%"), "must never show fake percentage");

const sRead = ui.summarizeTaskRun([
  {{ seq: 1, type: "session_started", payload: {{}} }},
  {{ seq: 2, type: "tool_called", payload: {{ call_id: "c1", tool_name: "fs_read", arguments: {{ path: "sources/meeting.md" }} }} }},
  {{ seq: 3, type: "tool_result", payload: {{ call_id: "c1", tool_name: "fs_read", ok: true, output_preview: '{{"path":"sources/meeting.md"}}' }} }},
  {{ seq: 4, type: "tool_result", payload: {{ call_id: "c2", tool_name: "fs_read", ok: true, output_preview: '{{"path":"sources/notes2.md"}}' }} }},
]);
assert.deepStrictEqual(sRead.readFiles, ["sources/meeting.md", "sources/notes2.md"]);
assert(sRead.headline.includes("已读取 meeting.md") && sRead.headline.includes("2 份资料"));
const readCardHtml = ui.renderTaskCard(sRead);
assert(readCardHtml.includes("wings-task-sources"), "multiple read files should be expandable");

const sWrite = ui.summarizeTaskRun([
  {{ seq: 5, type: "tool_result", payload: {{ tool_name: "fs_write", ok: true, output_preview: '{{"path":"drafts/minutes.md"}}' }} }},
]);
assert(sWrite.headline.includes("草稿已保存") && sWrite.headline.includes("minutes.md"));
const writeHtml = ui.renderTaskCard(sWrite);
assert(writeHtml.includes('data-open-artifact="drafts/minutes.md"'));

const sAppr = ui.summarizeTaskRun([
  {{ seq: 6, type: "approval_parked", payload: {{ tool_name: "browser_interact", outbox_id: "ob_1" }} }},
]);
assert.strictEqual(sAppr.phase, "awaiting_approval");
assert(sAppr.headline.includes("等你确认"));
assert(ui.renderTaskCard(sAppr).includes('data-open-approvals="true"'));

const sFailPreserved = ui.summarizeTaskRun([
  {{ seq: 7, type: "tool_result", payload: {{ tool_name: "fs_write", ok: true, output_preview: '{{"path":"drafts/minutes.md"}}' }} }},
  {{ seq: 8, type: "session_failed", payload: {{ error: "model timeout" }} }},
]);
assert.strictEqual(sFailPreserved.phase, "failed");
assert(sFailPreserved.headline.includes("未完成 · 已保留草稿 minutes.md"));
const failHtml = ui.renderTaskCard(sFailPreserved);
assert(failHtml.includes('data-open-artifact="drafts/minutes.md"') && failHtml.includes("model timeout"));

// Grouping collapses 6 turn/tool events into 1 task card + 1 final answer
const grouped = ui.groupTimelineItems([
  {{ seq: 1, type: "user_message", payload: {{ message: "整理纪要" }} }},
  {{ seq: 2, type: "session_started", payload: {{}} }},
  {{ seq: 3, type: "turn_started", payload: {{ turn: 1 }} }},
  {{ seq: 4, type: "tool_called", payload: {{ call_id: "c1", tool_name: "fs_read", arguments: {{ path: "sources/a.md" }} }} }},
  {{ seq: 5, type: "tool_result", payload: {{ call_id: "c1", tool_name: "fs_read", ok: true }} }},
  {{ seq: 6, type: "tool_result", payload: {{ tool_name: "fs_write", ok: true, output_preview: '{{"path":"drafts/minutes.md"}}' }} }},
  {{ seq: 7, type: "session_finished", payload: {{ status: "COMPLETED", answer: "已生成纪要", artifacts_written: ["drafts/minutes.md"] }} }},
], {{ role: "notes" }});
assert.strictEqual(grouped.length, 3, "expected user + single task card + answer");
assert.strictEqual(grouped[0].kind, "event");
assert.strictEqual(grouped[1].kind, "task");
assert.strictEqual(grouped[1].settled, true);
assert.strictEqual(grouped[1].summary.headline, "草稿已保存 · minutes.md");
assert.strictEqual(grouped[2].kind, "event");

// 3. Precision citation highlighting: ONLY exact match on unchanged source gets highlight pulse!
const exactSnip = {{
  path: "sources/meeting.md",
  heading: "已定决策",
  heading_found: true,
  heading_exact: true,
  line_start: 12,
  line_end: 18,
  short_hash: "a1b2c3d4",
  version_changed: false,
  snippet: "## 已定决策\\n- 周五上线 v0.5.4",
}};
assert(ui.renderSourceSnippetMeta(exactSnip).includes("版本一致"));
assert(ui.renderSourceSnippetBody(exactSnip).includes("is-target-pulse"));

const missingSnip = {{
  path: "sources/meeting.md",
  heading: "不存在的小节",
  heading_found: false,
  heading_exact: false,
  line_start: 1,
  line_end: 10,
  short_hash: "a1b2c3d4",
  version_changed: false,
  snippet: "# 文件开头\\n内容行",
}};
const missingMeta = ui.renderSourceSnippetMeta(missingSnip);
assert(missingMeta.includes("文件版本一致，未定位到该小节"), "must honestly warn missing section: " + missingMeta);
assert(!missingMeta.includes("dots-pill ok"), "missing section must NOT show green ok badge");
assert(!ui.renderSourceSnippetBody(missingSnip).includes("is-target-pulse"), "missing section must NOT highlight");

const fuzzySnip = {{
  path: "sources/meeting.md",
  heading: "决策",
  heading_found: true,
  heading_exact: false,
  line_start: 12,
  line_end: 18,
  short_hash: "a1b2c3d4",
  version_changed: false,
  snippet: "## 已定决策\\n- 内容",
}};
assert(!ui.renderSourceSnippetBody(fuzzySnip).includes("is-target-pulse"), "fuzzy match must NOT trigger exact highlight");

// 4. Quiet memory inline strip keeps evolved undo marker
const memHtml = ui.renderTimelineEvent({{
  seq: 9,
  type: "memory_auto_updated",
  payload: {{
    evolved: [{{ memory_id: "m_ev", memory_key: "role", content: "负责架构" }}],
    proposed: [{{ memory_id: "m_pr", content: "周报结论先行" }}],
  }},
}});
assert(memHtml.includes("wings-mem-quiet"));
assert(memHtml.includes("建议记住"));
assert(memHtml.includes('data-stream-mem-evolved="true"'));
"""
    )


def test_nebula_on_demand_render_and_reduced_motion_contract() -> None:
    nebula_js_path = STATIC_DIR / "nebula.js"
    nebula_src = nebula_js_path.read_text(encoding="utf-8")
    assert "prefers-reduced-motion: reduce" in nebula_src
    assert "shouldContinueAnimationLoop" in nebula_src

    _run_node(
        f"""
const assert = require("assert");
const neb = require({json.dumps(str(nebula_js_path))});

const settledCam = {{
  yaw: 0.42, targetYaw: 0.42,
  pitch: 0.28, targetPitch: 0.28,
  distance: 900, targetDistance: 900,
  tx: 10, targetTx: 10,
  ty: 20, targetTy: 20,
  tz: 30, targetTz: 30,
}};
const movingCam = Object.assign({{}}, settledCam, {{ targetDistance: 280 }});

assert.strictEqual(neb.isCameraSettled(settledCam), true);
assert.strictEqual(neb.isCameraSettled(movingCam), false);

// Orbit off + camera settled -> STOP rAF loop completely!
assert.strictEqual(
  neb.shouldContinueAnimationLoop({{ autoOrbit: false, dragging: false, cam: settledCam, reducedMotion: false }}),
  false
);
// Orbit off + user clicked cluster (camera flying) -> CONTINUE smoothly until settled!
assert.strictEqual(
  neb.shouldContinueAnimationLoop({{ autoOrbit: false, dragging: false, cam: movingCam, reducedMotion: false }}),
  true
);
// Reduced motion enabled -> NO continuous loop even if autoOrbit flag or camera target changed!
assert.strictEqual(
  neb.shouldContinueAnimationLoop({{ autoOrbit: true, dragging: false, cam: movingCam, reducedMotion: true }}),
  false
);
// Active user dragging always renders!
assert.strictEqual(
  neb.shouldContinueAnimationLoop({{ autoOrbit: false, dragging: true, cam: settledCam, reducedMotion: true }}),
  true
);

// Tainted star hides reinforce button; non-/wings mission_url refused
const taintedHtml = neb.renderInspectorHtml(
  {{ id: "m1", kind: "memory", label: "x", content: "c", layer: "episodic", temperature: 0.5, tainted: true, verified: false }},
  [], {{}}, {{}}
);
assert(!taintedHtml.includes("data-neb-reinforce"), "tainted star must not show reinforce button");
const badOriginHtml = neb.renderInspectorHtml(
  {{ id: "o1", kind: "mission", label: "x", title: "x", mission_url: "javascript:alert(1)", spawned_count: 1 }},
  [], {{}}, {{}}
);
assert(!badOriginHtml.includes("javascript:alert(1)"), "mission_url must validate /wings prefix");
"""
    )


def test_wave_a_no_orphan_task_card_protocol_relative_link_and_readonly_brief(
    tmp_path: Path,
) -> None:
    """Wave A regression guards: zero orphan task card, no //evil links, zero DB write on GET brief."""
    from fastapi.testclient import TestClient

    from daedalus.config import Settings, WorkspaceSettings
    from daedalus.harness.contracts import MemoryLayer
    from daedalus.service.app import create_app

    # 1. No orphan task card above user_message + wings-md.js blocks //evil.example
    _run_node(
        f"""
const assert = require("assert");
const wmd = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
global.WingsMD = wmd;
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});

const badLinkHtml = wmd.renderMarkdown("[点击](//evil.example/phish)");
assert(!badLinkHtml.includes('href="//evil.example'), "protocol-relative URL must be rejected: " + badLinkHtml);

const grouped = ui.groupTimelineItems([
  {{ seq: 1, type: "mission_created", payload: {{}} }},
  {{ seq: 2, type: "user_message", payload: {{ message: "第一轮" }} }},
  {{ seq: 3, type: "session_started", payload: {{}} }},
  {{ seq: 4, type: "session_finished", payload: {{ status: "COMPLETED", answer: "回答1" }} }},
  {{ seq: 5, type: "mission_reopened", payload: {{}} }},
  {{ seq: 6, type: "user_message", payload: {{ message: "第二轮" }} }},
  {{ seq: 7, type: "session_started", payload: {{}} }},
  {{ seq: 8, type: "session_finished", payload: {{ status: "COMPLETED", answer: "回答2" }} }},
]);
const taskItems = grouped.filter((it) => it.kind === "task");
assert.strictEqual(taskItems.length, 2, "must have exactly 2 task cards (1 per turn), got " + taskItems.length);
assert(taskItems.every((it) => it.summary.phase === "completed"), "no orphan phase-starting cards allowed");
"""
    )

    # 2. Read-only GET /api/dots/work-brief & /digest MUST NOT mutate memories.temperature in SQLite!
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        rec = dots.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="pref.temp_guard",
            content="温度持久化保护测试记忆",
            importance=0.8,
            confirmed_by="owner",
            actor="owner",
        ).record
        before_temp = float(
            dots.store.connection.execute(
                "SELECT temperature FROM memories WHERE memory_id = ?",
                (rec.memory_id,),
            ).fetchone()[0]
        )
        assert client.get("/api/dots/work-brief", params={"day": "2099-01-01"}).status_code == 200
        assert client.get("/api/dots/digest", params={"day": "2020-01-01"}).status_code == 200
        after_temp = float(
            dots.store.connection.execute(
                "SELECT temperature FROM memories WHERE memory_id = ?",
                (rec.memory_id,),
            ).fetchone()[0]
        )
        assert after_temp == pytest.approx(before_temp, abs=1e-9)

