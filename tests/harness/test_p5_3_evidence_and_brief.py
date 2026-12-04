"""End-to-end tests for Phase 5.3: read-only source ingestion, provenance citations,
Obsidian URI linking, revision preference split, and business-oriented Work Brief.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"


class _ScriptedModel(ModelClient):
    def __init__(self, responses: list[dict[str, Any]]) -> None:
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
        assert self._responses, "scripted model ran out of responses"
        return Completion(
            text=json.dumps(self._responses.pop(0), ensure_ascii=False),
            prompt_tokens=150,
            completion_tokens=90,
        )


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_source_ingestion_readonly_guard_secret_blocking_and_obsidian_uri(tmp_path: Path) -> None:
    """Ingest large sources into immutable sources/, block secrets/writes, resolve Obsidian URI."""
    ws_root = tmp_path / "daedalus_ws"
    vault_dir = tmp_path / "MyObsidianVault"
    (vault_dir / ".obsidian").mkdir(parents=True)
    mission_dir = vault_dir / "WorkPilot"
    mission_dir.mkdir(parents=True)

    # Large 16KB source (>8,000-char chat limit!) to prove attachments bypass chat concatenation.
    long_meeting = (
        "---\ndate: 2026-12-04\ntags: weekly\n---\n"
        "# 周会纪要原文\n\n"
        "## 决策事项\n"
        "- 确认周五 17:00 发布 Dae-Wings v0.5.3 #release\n"
        "- [ ] 确认灰度名单（待产品补充）\n\n"
        "## 背景补充\n"
        + ("- 详细记录段落用于验证大文件免拼接直存 sources/ 目录。\n" * 450)
    )
    assert len(long_meeting) > 12_000

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "Obsidian 试点纪要",
                "objective": "从 sources/ 只读素材整理纪要到 drafts/",
                "workspace_root": str(mission_dir),
            },
        ).json()["mission"]["mission_id"]

        # 1. Secret scanning refuses raw API key uploads (422).
        secret_up = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {
                        "name": "leaked.md",
                        "content": "prod key is sk-abcdefghijklmnopqrstuvwxyz123456",
                    }
                ]
            },
        )
        assert secret_up.status_code == 422

        # 2. Traversal / dotfile uploads refused (422).
        bad_name = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": ".env", "content": "A=1"}]},
        )
        assert bad_name.status_code == 422

        # 3. Valid large Markdown source succeeds and returns hash, headings, tasks & Obsidian URI!
        ok_up = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": "meeting.md", "content": long_meeting}]},
        )
        assert ok_up.status_code == 201
        src = ok_up.json()["sources"][0]
        assert ok_up.json()["obsidian_vault"] == "MyObsidianVault"
        assert src["path"] == "sources/meeting.md"
        assert src["readonly_protected"] is True
        assert len(src["short_hash"]) == 8
        assert any(h["text"] == "决策事项" for h in src["headings"])
        assert src["open_tasks_count"] == 1
        assert src["obsidian_uri"].startswith("obsidian://open?vault=MyObsidianVault&file=")

        # 4. Agent uses source_search and attempts to tamper with sources/meeting.md -> BLOCKED!
        #    Even though writable_paths was left default (**), sources/** is strictly read-only!
        model = _ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "Search sources, try modifying sources/ (must fail), write drafts/.",
                    "tool_calls": [
                        {"tool_name": "source_search", "arguments": {"action": "list"}},
                        {
                            "tool_name": "source_search",
                            "arguments": {"action": "search", "query": "v0.5.3"},
                        },
                        {"tool_name": "source_search", "arguments": {"action": "tasks"}},
                        {
                            "tool_name": "fs_write",
                            "arguments": {"path": "sources/meeting.md", "content": "OVERWRITTEN"},
                        },
                        {
                            "tool_name": "fs_delete",
                            "arguments": {"path": "sources/meeting.md"},
                        },
                        {
                            "tool_name": "fs_write",
                            "arguments": {
                                "path": "drafts/minutes-v1.md",
                                "content": (
                                    "# 会议纪要\n\n## 已决定\n"
                                    f"- 周五 17:00 发布 Dae-Wings v0.5.3 [来源: sources/meeting.md#决策事项 @{src['short_hash']}]\n"
                                ),
                            },
                        },
                    ],
                    "progress": {"completed_items": ["draft minutes-v1.md"], "pending_items": []},
                },
                {
                    "action": "final",
                    "thought": "Done.",
                    "answer": f"草稿已写入 `drafts/minutes-v1.md` [来源: sources/meeting.md#决策事项 @{src['short_hash']}]。",
                    "progress": {"completed_items": ["draft minutes-v1.md"], "pending_items": []},
                },
            ]
        )
        app.state.daedalus.dots.set_model_factory(lambda: model)

        chat = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "请梳理刚上传的只读会议笔记，写到 drafts/minutes-v1.md",
                "wait": True,
                "role_preset": "notes",
                "enabled_capabilities": ["files_read", "files_write", "files_delete"],
            },
        )
        assert chat.status_code == 200
        # System prompt includes Evidence & Citation Contract
        assert "EVIDENCE & CITATION CONTRACT" in model.calls[0][0]["content"]

        # Verify tool observations: source_search worked, sources/ write & delete BLOCKED, drafts/ OK!
        obs = json.loads(model.calls[1][-1]["content"].split("TOOL_RESULTS:\n", 1)[1])
        search_hits = json.loads(obs[1]["output"])["hits"]
        assert search_hits and f"@{src['short_hash']}" in search_hits[0]["cite_tag"]
        tasks_out = json.loads(obs[2]["output"])["open_tasks"]
        assert len(tasks_out) == 1 and "灰度名单" in tasks_out[0]["text"]
        assert obs[3]["ok"] is False and "read-only source" in obs[3]["error"]
        assert obs[4]["ok"] is False and "read-only source" in obs[4]["error"]
        assert obs[5]["ok"] is True

        # Source file on disk is 100% untouched!
        assert (mission_dir / "sources" / "meeting.md").read_text(encoding="utf-8") == long_meeting
        assert (mission_dir / "drafts" / "minutes-v1.md").is_file()


def test_source_snippet_version_drift_and_markdown_citation_xss(tmp_path: Path) -> None:
    """Verify exact heading snippet resolution, version drift detection, and XSS-safe cite pills."""
    ws_root = tmp_path / "ws"
    vault = tmp_path / "VaultOne"
    (vault / ".obsidian").mkdir(parents=True)
    (vault / "sources").mkdir(parents=True)

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post(
            "/api/dots/missions",
            json={"title": "溯源测试", "objective": "测试出处定位", "workspace_root": str(vault)},
        ).json()["mission"]["mission_id"]

        up = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {
                        "name": "plan.md",
                        "content": "# Q4 计划\n\n## 交付节点\n- 12 月 5 日完成内测\n\n## 风险\n- 外部接口延迟\n",
                    }
                ]
            },
        ).json()["sources"][0]

        # 1. Exact heading snippet with matching hash -> version_changed is False.
        snip = client.get(
            f"/api/dots/missions/{mid}/source-snippet",
            params={
                "path": "sources/plan.md",
                "heading": "交付节点",
                "expected_hash": up["short_hash"],
            },
        )
        assert snip.status_code == 200
        sdata = snip.json()
        assert sdata["heading"] == "交付节点"
        assert sdata["line_start"] == 3
        assert "12 月 5 日完成内测" in sdata["snippet"]
        assert "外部接口延迟" not in sdata["snippet"]
        assert sdata["version_changed"] is False
        assert "obsidian://open?vault=VaultOne" in sdata["obsidian_uri"]
        assert "%23" in sdata["obsidian_uri"]  # encoded #heading

        # 2. Mutate source externally on disk -> version_changed becomes True!
        (vault / "sources" / "plan.md").write_text(
            "# Q4 计划\n\n## 交付节点\n- 12 月 8 日延期内测\n",
            encoding="utf-8",
        )
        drifted = client.get(
            f"/api/dots/missions/{mid}/source-snippet",
            params={
                "path": "sources/plan.md",
                "heading": "交付节点",
                "expected_hash": up["short_hash"],
            },
        ).json()
        assert drifted["version_changed"] is True
        assert drifted["short_hash"] != up["short_hash"]

        # 3. Verify wings-md.js renders clickable citation pills AND neutralizes XSS inside citations.
        _run_node(
            f"""
const assert = require("assert");
const md = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});

const okHtml = md.renderMarkdown("- 12月5日内测 [来源: sources/plan.md#交付节点 @{up['short_hash']}]");
assert(okHtml.includes('class="wmd-cite"'), "missing wmd-cite button: " + okHtml);
assert(okHtml.includes('data-cite-path="sources/plan.md"'));
assert(okHtml.includes('data-cite-heading="交付节点"'));
assert(okHtml.includes('data-cite-hash="{up['short_hash']}"'));
assert(okHtml.includes("plan.md#交付节点"));

const xss1 = md.renderMarkdown("[来源: <script>alert(1)</script>]");
assert(!/<script/i.test(xss1), "raw script leaked in citation: " + xss1);

const xss2 = md.renderMarkdown('[来源: notes/a.md#" onmouseover="alert(1)]');
assert(!/"\\s*onmouseover="/i.test(xss2), "unescaped attribute injection leaked: " + xss2);
assert(xss2.includes("&quot; onmouseover=&quot;"), "expected HTML-escaped quotes: " + xss2);
"""
        )


def test_revision_preference_split_and_business_work_brief(tmp_path: Path) -> None:
    """Revision toggle separates one-off edits from saved preferences; Work Brief audits drafts."""
    ws_root = tmp_path / "ws"
    work_dir = tmp_path / "work"
    work_dir.mkdir(parents=True)

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        model = _ScriptedModel(
            [
                {
                    "action": "final",
                    "thought": "One-off draft edit only.",
                    "answer": "仅修改了本次草稿中的计划口径。",
                    "progress": {"completed_items": ["edit once"], "pending_items": []},
                },
                {
                    "action": "final",
                    "thought": "Applied permanent style rule.",
                    "answer": "已按新口径修订，后续周报都会结论先行。",
                    "progress": {
                        "completed_items": ["edit once", "apply style rule"],
                        "pending_items": [],
                    },
                },
            ]
        )
        app.state.daedalus.dots.set_model_factory(lambda: model)

        mid = client.post(
            "/api/dots/missions",
            json={"title": "周五周报", "objective": "整理本周周报", "workspace_root": str(work_dir)},
        ).json()["mission"]["mission_id"]

        up = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {
                        "name": "updates.md",
                        "content": "# 进展记录\n\n## 本周交付\n- 完成 P5.3 只读素材区\n",
                    }
                ]
            },
        ).json()["sources"][0]

        # 1. One-off revision (save_preference=False) creates ZERO preference memories.
        r1 = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "把“客户上线”改成计划，只改这次",
                "wait": True,
                "enabled_capabilities": ["files_read", "files_write"],
                "save_preference": False,
            },
        )
        assert r1.status_code == 200
        assert "saved_preference" not in r1.json()
        assert client.get("/api/dots/memories").json()["memories"] == []

        # 2. Explicit preference save (save_preference=True) persists revocable SEMANTIC rule!
        r2 = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "以后周报一律结论先行，绝不把计划写成已交付",
                "wait": True,
                "enabled_capabilities": ["files_read", "files_write"],
                "save_preference": True,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["saved_preference"]["layer"] == "semantic"
        mems = client.get("/api/dots/memories").json()["memories"]
        assert len(mems) == 1
        assert "结论先行" in mems[0]["content"]
        assert mems[0]["verified"] is True
        assert mems[0]["source_ref"].startswith("revision_rule:")

        # 3. Write a realistic draft with 1 cited claim, 1 uncited claim, 1 conflict,
        #    1 missing-owner item, and 1 broken citation -> verify /api/dots/work-brief!
        (work_dir / "drafts").mkdir(parents=True, exist_ok=True)
        (work_dir / "drafts" / "weekly-2026-W49.md").write_text(
            "# 本周工作周报\n\n"
            "## 核心产出\n"
            f"- 完成 P5.3 只读素材区 [来源: sources/updates.md#本周交付 @{up['short_hash']}]\n"
            "- 额外完成客户演示材料（此处刻意忘写来源）\n\n"
            "## 风险与待确认\n"
            "- ⚠️ 冲突待确认：两份纪要中的上线日期不一致 [来源: sources/ghost.md]\n"
            "- [ ] 确认发布负责人（负责人：未明确）\n",
            encoding="utf-8",
        )

        brief_resp = client.get("/api/dots/work-brief")
        assert brief_resp.status_code == 200
        brief = brief_resp.json()["brief"]
        assert brief["summary"]["changed_sources_count"] >= 1
        assert brief["summary"]["recent_drafts_count"] == 1
        assert brief["summary"]["pending_decisions_count"] >= 1
        assert brief["summary"]["evidence_gaps_count"] >= 3

        draft_row = brief["recent_drafts"][0]
        assert draft_row["path"] == "drafts/weekly-2026-W49.md"
        assert draft_row["cited_claims"] == 1
        assert draft_row["uncited_claims_count"] >= 1
        assert draft_row["broken_citations_count"] == 1
        assert draft_row["conflicts_count"] == 1
        assert 0.0 < draft_row["coverage_ratio"] <= 0.5
        assert isinstance(brief["diagnostics"], dict)

        # Verify Node dots.js work-brief renderers consume the real API JSON cleanly!
        _run_node(
            f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const brief = {json.dumps(brief)};

const kpis = ui.renderWorkBriefKpis(brief);
assert(kpis.includes("最新生成草稿") && kpis.includes("缺证据"));

const draftsHtml = ui.renderWorkBriefDrafts(brief.recent_drafts);
assert(draftsHtml.includes("drafts/weekly-2026-W49.md") && draftsHtml.includes("出处覆盖"));

const decHtml = ui.renderWorkBriefDecisions(brief.pending_decisions);
assert(decHtml.includes("信息冲突"));

const gapsHtml = ui.renderWorkBriefGaps(brief.evidence_gaps);
assert(gapsHtml.includes("缺少 [来源: ...] 出处标注") && gapsHtml.includes("源文件不存在"));

const srcHtml = ui.renderWorkBriefSources(brief.changed_sources);
assert(srcHtml.includes("sources/updates.md"));

const metaHtml = ui.renderSourceSnippetMeta({{
  path: "sources/updates.md",
  heading: "本周交付",
  line_start: 3,
  line_end: 5,
  short_hash: "11223344",
  expected_hash: "99887766",
  version_changed: true,
}});
assert(metaHtml.includes("源文件在引用后已更新"));
"""
        )
