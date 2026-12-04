"""End-to-end browser-path contract tests for Dae-Wings P5.2.

Specifically closes the integration gap where single-segment unit tests passed
while the real browser path (`wait=False -> real SSE -> dots.js renderer ->
follow-up turn -> server restart`) could silently drop answers, lock finished
conversations, swallow background exceptions, or misreport HTTP 200 `ok:false`
model probes as success.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.errors import DaedalusError
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"


class _ScriptedModel(ModelClient):
    """Deterministic multi-turn model capturing exact prompts received on each call."""

    def __init__(self, responses: list[dict[str, Any] | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        response_format_json: bool = False,
    ) -> Completion:
        del temperature, max_tokens, response_format_json
        self.calls.append([{"role": m.role, "content": m.content} for m in messages])
        if not self._responses:
            raise AssertionError("scripted model ran out of responses")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return Completion(
            text=json.dumps(nxt, ensure_ascii=False),
            prompt_tokens=120,
            completion_tokens=80,
        )


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    cur_id = 0
    cur_event = ""
    data_lines: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith("id:"):
            cur_id = int(line.split(":", 1)[1].strip())
        elif line.startswith("event:"):
            cur_event = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())
        elif line == "" and data_lines:
            frames.append(
                {
                    "id": cur_id,
                    "event": cur_event,
                    "data": json.loads("\n".join(data_lines)),
                }
            )
            cur_id = 0
            cur_event = ""
            data_lines = []
    return frames


def _wait_until_not_busy(
    client: TestClient,
    mission_id: str,
    *,
    expect_event: str = "session_finished",
    min_count: int = 1,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        detail = client.get(f"/api/dots/missions/{mission_id}").json()
        matches = [e for e in detail["events"] if e["type"] == expect_event]
        if len(matches) >= min_count and not detail["running_in_background"]:
            return detail
        time.sleep(0.05)
    raise AssertionError(
        f"timed out waiting for {min_count}x {expect_event} on {mission_id}"
    )


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run(
        [node, "-e", js_body],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_async_browser_path_followup_revision_and_restart_persistence(tmp_path: Path) -> None:
    """Real wait=False -> SSE -> dots.js render -> follow-up revision -> restart reload."""
    ws_root = tmp_path / "daedalus_ws"
    pilot_dir = tmp_path / "pilot_notes"
    (pilot_dir / "notes").mkdir(parents=True)
    (pilot_dir / "drafts").mkdir(parents=True)
    (pilot_dir / "notes" / "meeting.md").write_text(
        "# 周会笔记\n- 决定：周五 17:00 发布 v0.5.2\n- 待确认：灰度比例\n",
        encoding="utf-8",
    )

    model = _ScriptedModel(
        [
            # Turn 1, step 1: read note & write draft v1
            {
                "action": "tool_calls",
                "thought": "Read source meeting notes and write initial draft into drafts/.",
                "tool_calls": [
                    {"tool_name": "fs_read", "arguments": {"path": "notes/meeting.md"}},
                    {
                        "tool_name": "fs_write",
                        "arguments": {
                            "path": "drafts/minutes-v1.md",
                            "content": "# 会议纪要 v1\n\n## 已决定\n- 周五 17:00 发布 v0.5.2\n\n## 待确认\n- 灰度比例（未明确负责人）\n",
                        },
                    },
                ],
                "progress": {"completed_items": ["draft minutes-v1.md"], "pending_items": []},
            },
            # Turn 1, step 2: final answer
            {
                "action": "final",
                "thought": "Deliver v1 summary to user.",
                "answer": (
                    "## 会议纪要 v1\n\n"
                    "- [x] **已决定**：周五 17:00 发布 v0.5.2（来源：`notes/meeting.md`）\n"
                    "- [ ] **待确认**：灰度比例（负责人：未明确）\n"
                ),
                "progress": {"completed_items": ["draft minutes-v1.md"], "pending_items": []},
            },
            # Turn 2 (follow-up on COMPLETED mission!), step 1: write revised v2
            {
                "action": "tool_calls",
                "thought": "Revise draft per follow-up request and save v2.",
                "tool_calls": [
                    {
                        "tool_name": "fs_write",
                        "arguments": {
                            "path": "drafts/minutes-v2.md",
                            "content": "# 会议纪要 v2（精简版）\n\n- 已决定：周五发布 v0.5.2\n- 待确认：灰度比例\n",
                        },
                    }
                ],
                "progress": {
                    "completed_items": ["draft minutes-v1.md", "revise minutes-v2.md"],
                    "pending_items": [],
                },
            },
            # Turn 2, step 2: final answer
            {
                "action": "final",
                "thought": "Return concise revised summary.",
                "answer": "## 会议纪要 v2（精简版）\n\n已按要求压短第二段，并另存至 `drafts/minutes-v2.md`。",
                "progress": {
                    "completed_items": ["draft minutes-v1.md", "revise minutes-v2.md"],
                    "pending_items": [],
                },
            },
        ]
    )

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app1 = create_app(settings)
    with TestClient(app1) as client1:
        app1.state.daedalus.dots.set_model_factory(lambda: model)

        # 1. Create mission pointing to pilot_dir with drafts/** write restriction.
        created = client1.post(
            "/api/dots/missions",
            json={
                "title": "周会纪要试跑",
                "objective": "读取 notes/meeting.md 并输出草稿到 drafts/",
                "workspace_root": str(pilot_dir),
                "constraints": {
                    "allowed_tools": ["fs_read", "fs_list", "fs_write", "fs_rollback"],
                    "writable_paths": ["drafts/**"],
                },
            },
        )
        assert created.status_code == 201
        mid = created.json()["mission"]["mission_id"]

        # 2. Send Turn 1 with wait=False (real browser mode!).
        chat1 = client1.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "读取 notes/meeting.md，生成 drafts/minutes-v1.md。",
                "wait": False,
                "enabled_capabilities": ["files_read", "files_write"],
            },
        )
        assert chat1.status_code == 202
        assert chat1.json()["completed"] is False

        detail1 = _wait_until_not_busy(client1, mid, expect_event="session_finished", min_count=1)
        assert detail1["mission"]["status"] == "COMPLETED"

        # 3. Fetch real SSE stream and verify session_finished carries full answer + artifacts_written.
        sse1 = client1.get(f"/api/dots/missions/{mid}/stream?once=true&after_seq=0")
        assert sse1.status_code == 200
        frames1 = _parse_sse_frames(sse1.text)
        fin_frames = [f for f in frames1 if f["event"] == "session_finished"]
        assert len(fin_frames) == 1
        fin_data = fin_frames[0]["data"]
        assert "会议纪要 v1" in fin_data["answer"]
        assert fin_data["artifacts_written"] == ["drafts/minutes-v1.md"]

        # 4. Feed the REAL SSE frame directly into Node dots.js renderer (no synthetic answer!).
        _run_node(
            f"""
const assert = require("assert");
global.WingsMarkdown = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const frame = {json.dumps(fin_data)};
const html = ui.renderTimelineEvent({{ seq: frame.seq, type: "session_finished", payload: frame }});
assert(html.includes("会议纪要 v1"), "rendered HTML missing real answer: " + html);
assert(html.includes("wmd-root"), "rendered HTML should use Markdown renderer");
assert(html.includes("drafts/minutes-v1.md"), "rendered HTML missing clickable artifact chip");
assert(!html.includes("本轮会话已结束"), "must not degrade to empty fallback copy");
"""
        )

        # 5. Send Turn 2 follow-up on the COMPLETED mission (must NOT fail with terminal error!).
        chat2 = client1.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "把第二段改短，并另存 drafts/minutes-v2.md。",
                "wait": False,
                "enabled_capabilities": ["files_read", "files_write"],
            },
        )
        assert chat2.status_code == 202
        detail2 = _wait_until_not_busy(client1, mid, expect_event="session_finished", min_count=2)
        assert detail2["mission"]["status"] == "COMPLETED"

        # Verify Turn 2 received Turn 1 user message + assistant answer in conversation history!
        turn2_messages = model.calls[2]
        combined_history = "\n".join(m["content"] for m in turn2_messages)
        assert "生成 drafts/minutes-v1.md" in combined_history
        assert "会议纪要 v1" in combined_history
        assert any(e["type"] == "mission_reopened" for e in detail2["events"])
        assert (pilot_dir / "drafts" / "minutes-v1.md").is_file()
        assert (pilot_dir / "drafts" / "minutes-v2.md").is_file()

    # 6. Simulate full process restart: brand-new create_app on the same SQLite database!
    app2 = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app2) as client2:
        restored = client2.get(f"/api/dots/missions/{mid}")
        assert restored.status_code == 200
        body = restored.json()
        user_msgs = [e["payload"]["message"] for e in body["events"] if e["type"] == "user_message"]
        answers = [e["payload"]["answer"] for e in body["events"] if e["type"] == "session_finished"]
        assert len(user_msgs) == 2
        assert "minutes-v1.md" in user_msgs[0]
        assert "把第二段改短" in user_msgs[1]
        assert len(answers) == 2
        assert "会议纪要 v1" in answers[0]
        assert "会议纪要 v2" in answers[1]


def test_background_model_error_emits_session_failed_and_allows_retry(tmp_path: Path) -> None:
    """Unhandled model exception on wait=False publishes session_failed and unblocks retry."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        failing_model = _ScriptedModel(
            [DaedalusError("401 Unauthorized: invalid api key", code="model_auth_error")]
        )
        app.state.daedalus.dots.set_model_factory(lambda: failing_model)

        mid = client.post(
            "/api/dots/missions",
            json={"title": "失败回显测试", "objective": "测试错误密钥时的用户反馈"},
        ).json()["mission"]["mission_id"]

        resp = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "请帮我写一段总结", "wait": False},
        )
        assert resp.status_code == 202

        detail = _wait_until_not_busy(client, mid, expect_event="session_failed", min_count=1)
        assert detail["mission"]["status"] == "PAUSED"
        failed_ev = [e for e in detail["events"] if e["type"] == "session_failed"][-1]
        assert "401 Unauthorized" in failed_ev["payload"]["error"]
        assert failed_ev["payload"]["hint"]

        # Verify Node dots.js renders session_failed as an error card with hint.
        _run_node(
            f"""
const assert = require("assert");
global.WingsMarkdown = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const ev = {json.dumps(failed_ev)};
const html = ui.renderTimelineEvent(ev);
assert(html.includes("dots-event error"), "missing error class: " + html);
assert(html.includes("本轮执行未完成"), "missing error heading: " + html);
assert(html.includes("401 Unauthorized"), "missing error body: " + html);
assert(html.includes("dots-event-hint"), "missing actionable hint: " + html);
"""
        )

        # User fixes API key and immediately retries on the same conversation -> succeeds!
        healthy_model = _ScriptedModel(
            [
                {
                    "action": "final",
                    "thought": "Recovered after user fixed key.",
                    "answer": "已恢复正常，这是你的工作总结。",
                    "progress": {"completed_items": ["write summary"], "pending_items": []},
                }
            ]
        )
        app.state.daedalus.dots.set_model_factory(lambda: healthy_model)
        retry = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "再试一次", "wait": False},
        )
        assert retry.status_code == 202
        after_retry = _wait_until_not_busy(client, mid, expect_event="session_finished", min_count=1)
        assert after_retry["mission"]["status"] == "COMPLETED"
        fin = [e for e in after_retry["events"] if e["type"] == "session_finished"][-1]
        assert "已恢复正常" in fin["payload"]["answer"]


def test_model_probe_http_200_ok_false_is_never_fake_success(tmp_path: Path) -> None:
    """Real /api/model/test HTTP 200 ok:false payload must be rejected by dots.js helper."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        # Probe a dead loopback port -> backend returns HTTP 200 with ok=False.
        probe = client.post(
            "/api/model/test",
            json={"base_url": "http://127.0.0.1:9/v1", "model": "nope-model", "timeout_sec": 5},
        )
        assert probe.status_code == 200
        body = probe.json()
        assert body["ok"] is False

        _run_node(
            f"""
const assert = require("assert");
global.WingsMarkdown = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});

const failVerdict = ui.formatModelTestResult({json.dumps(body)}, "nope-model");
assert.strictEqual(failVerdict.ok, false);
assert(failVerdict.text.includes("探测失败"), "expected failure label: " + failVerdict.text);
assert(!failVerdict.text.includes("连通成功"), "must NEVER show fake success: " + failVerdict.text);

const okVerdict = ui.formatModelTestResult({{ ok: true, model: "deepseek-chat", latency_ms: 42 }}, "fallback");
assert.strictEqual(okVerdict.ok, true);
assert(okVerdict.text.includes("连通成功") && okVerdict.text.includes("42ms"));

const localBadge = ui.formatEgressBadge({{ model: "qwen2.5", loopback: true, base_url: "http://127.0.0.1:11434/v1" }});
assert.strictEqual(localBadge.local, true);
assert(localBadge.text.includes("不出本机"));

const remoteBadge = ui.formatEgressBadge({{ model: "deepseek-chat", loopback: false, base_url: "https://api.deepseek.com/v1" }});
assert.strictEqual(remoteBadge.local, false);
assert(remoteBadge.text.includes("api.deepseek.com"));
"""
        )

        # Also verify /api/model/models auto-discovery (empty model field) + provider inference!
        disc_fail = client.post(
            "/api/model/models",
            json={"base_url": "http://127.0.0.1:9/v1", "model": "", "timeout_sec": 5},
        )
        assert disc_fail.status_code == 200
        disc_body = disc_fail.json()
        assert disc_body["ok"] is False and disc_body["models"] == []
        catalog_providers = client.get("/api/model/catalog").json()["providers"]

        _run_node(
            f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const catalog = {json.dumps(catalog_providers)};

const failDisc = ui.formatModelDiscoverResult({json.dumps(disc_body)});
assert.strictEqual(failDisc.ok, false);
assert.strictEqual(failDisc.models.length, 0);
assert(failDisc.text.includes("自动识别失败"));

const okDisc = ui.formatModelDiscoverResult({{
  ok: true,
  models: [{{ id: "deepseek-chat", name: "DeepSeek Chat" }}, {{ id: "deepseek-reasoner", name: "R1" }}],
}});
assert.strictEqual(okDisc.ok, true);
assert.strictEqual(okDisc.models.length, 2);
assert(okDisc.text.includes("自动识别到 2 个可用模型"));

assert.strictEqual(ui.inferProviderFromInput("https://api.deepseek.com", "", catalog).id, "deepseek");
assert.strictEqual(ui.inferProviderFromInput("http://127.0.0.1:11434/v1", "", catalog).id, "ollama");
assert.strictEqual(ui.inferProviderFromInput("", "sk-ant-api03-xxxx", catalog).id, "anthropic");
assert.strictEqual(ui.inferProviderFromInput("", "AIzaSyExampleKey1234567890", catalog).id, "gemini");
"""
        )


def test_writable_paths_split_capabilities_honest_memory_and_daemon_status(
    tmp_path: Path,
) -> None:
    """Enforce writable_globs, read/write/delete split, memory off = zero write, honest daemon flag."""
    ws_root = tmp_path / "daedalus_ws"
    notes_dir = tmp_path / "notes_vault"
    (notes_dir / "notes").mkdir(parents=True)
    (notes_dir / "drafts").mkdir(parents=True)
    (notes_dir / "notes" / "source.md").write_text("原始只读笔记", encoding="utf-8")

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        # 1. Honest trigger daemon status (off by default unless env enabled).
        trg_resp = client.get("/api/dots/triggers")
        assert trg_resp.status_code == 200
        assert trg_resp.json()["daemon_running"] is False

        # 2. writable_paths=['drafts/**']: reading notes/source.md works, writing notes/source.md
        #    is blocked by LocalDirWorkspace, while writing drafts/out.md succeeds!
        model = _ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "Attempt to overwrite source note and write draft.",
                    "tool_calls": [
                        {"tool_name": "fs_read", "arguments": {"path": "notes/source.md"}},
                        {
                            "tool_name": "fs_write",
                            "arguments": {"path": "notes/source.md", "content": "TAMPERED"},
                        },
                        {
                            "tool_name": "fs_write",
                            "arguments": {"path": "drafts/out.md", "content": "安全草稿"},
                        },
                    ],
                    "progress": {"completed_items": ["checked boundary"], "pending_items": []},
                },
                {
                    "action": "final",
                    "thought": "Done.",
                    "answer": "已按权限将草稿写入 `drafts/out.md`，源笔记未改动。",
                    "progress": {"completed_items": ["checked boundary"], "pending_items": []},
                },
            ]
        )
        app.state.daedalus.dots.set_model_factory(lambda: model)

        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "只读源笔记隔离",
                "objective": "只读 notes/，只写 drafts/",
                "workspace_root": str(notes_dir),
                "constraints": {"writable_paths": ["drafts/**"]},
            },
        ).json()["mission"]["mission_id"]

        # Note: enabled_capabilities excludes "memory" AND "files_delete"!
        res = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "读源笔记并写草稿，不记住本次经历",
                "wait": True,
                "enabled_capabilities": ["files_read", "files_write"],
            },
        )
        assert res.status_code == 200

        # Source note MUST remain untouched; draft MUST be written.
        assert (notes_dir / "notes" / "source.md").read_text(encoding="utf-8") == "原始只读笔记"
        assert (notes_dir / "drafts" / "out.md").read_text(encoding="utf-8") == "安全草稿"

        # Verify tool list registered for ["files_read", "files_write"] excludes fs_delete!
        sys_prompt = model.calls[0][0]["content"]
        tools_section = sys_prompt.split("=== REGISTERED TOOLS ===", 1)[1]
        tool_names = {t["name"] for t in json.loads(tools_section)}
        assert "fs_read" in tool_names
        assert "fs_write" in tool_names
        assert "fs_delete" not in tool_names

        # Verify tool result for notes/source.md overwrite was explicitly denied.
        tool_obs = json.loads(model.calls[1][-1]["content"].split("TOOL_RESULTS:\n", 1)[1])
        overwrite_obs = [o for o in tool_obs if o["tool_name"] == "fs_write"][0]
        assert overwrite_obs["ok"] is False
        assert "writable scope" in overwrite_obs["error"]

        # Verify disabling "memory" wrote ZERO episodic memories!
        mems = client.get("/api/dots/memories").json()["memories"]
        assert mems == []

        # 3. files_read-only capability strips fs_write completely from registered tools!
        ro_model = _ScriptedModel(
            [
                {
                    "action": "final",
                    "thought": "Read-only reply.",
                    "answer": "只读完成。",
                    "progress": {"completed_items": ["read only"], "pending_items": []},
                }
            ]
        )
        app.state.daedalus.dots.set_model_factory(lambda: ro_model)
        ro_resp = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "仅只读检查",
                "wait": True,
                "enabled_capabilities": ["files_read"],
            },
        )
        assert ro_resp.status_code == 200
        ro_tools = ro_model.calls[0][0]["content"].split("=== REGISTERED TOOLS ===", 1)[1]
        ro_names = {t["name"] for t in json.loads(ro_tools)}
        assert "fs_read" in ro_names
        assert "fs_write" not in ro_names
        assert "fs_delete" not in ro_names


def test_model_response_incomplete_auto_expands_output_budget_and_succeeds(
    tmp_path: Path,
) -> None:
    """When a reasoning/long-report model hits max_tokens, AgentLoop auto-expands and recovers."""
    from daedalus.errors import ModelResponseIncomplete

    seen_max_tokens: list[int] = []

    class _ExpandingModel(ModelClient):
        def complete(
            self,
            messages: list[Message],
            *,
            temperature: float = 0.0,
            max_tokens: int = 1024,
            response_format_json: bool = False,
        ) -> Completion:
            del messages, temperature, response_format_json
            seen_max_tokens.append(max_tokens)
            if len(seen_max_tokens) == 1:
                raise ModelResponseIncomplete(
                    "模型输出未完成或没有可见文本，请增加输出预算后重试",
                    model="reasoning-model",
                    finish_reason="length",
                    usage={"prompt_tokens": 500, "completion_tokens": max_tokens},
                )
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "Completed cleanly after budget expansion.",
                        "answer": "## Agent 最新进展汇报\n\n已完成完整长篇汇报输出。",
                        "progress": {"completed_items": ["agent report"], "pending_items": []},
                    },
                    ensure_ascii=False,
                ),
                prompt_tokens=500,
                completion_tokens=1200,
            )

    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.daedalus.dots.set_model_factory(lambda: _ExpandingModel())
        mid = client.post(
            "/api/dots/missions",
            json={"title": "Agent 进展汇报", "objective": "生成完整 Agent 进展汇报"},
        ).json()["mission"]["mission_id"]

        resp = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "做一份有关agent最新进展的汇报", "wait": False},
        )
        assert resp.status_code == 202
        detail = _wait_until_not_busy(client, mid, expect_event="session_finished", min_count=1)
        assert detail["mission"]["status"] == "COMPLETED"
        assert len(seen_max_tokens) == 2
        assert seen_max_tokens[0] == 4096
        assert seen_max_tokens[1] == 8192
        assert any(e["type"] == "output_budget_expanded" for e in detail["events"])
        fin = [e for e in detail["events"] if e["type"] == "session_finished"][-1]
        assert "Agent 最新进展汇报" in fin["payload"]["answer"]
