# ruff: noqa: RUF001
"""Adversarial regression suite for Audit v2 trust, boundary, integrity, and governance fixes.

Explicitly locks down every counterexample and invariant identified in the static audit:
1. Demo nebula memories strictly isolated in `scope="demo_nebula"` (never entering real chat/panel).
2. Approval resume inherits execution `auth_snapshot` (capabilities/memory/role/effort) and keeps
   pending call intact if resume cannot start.
3. Honest citation coverage: stale hashes and missing headings NEVER inflate coverage; uncited
   Markdown tables are audited; empty/zero-claim drafts report `coverage_ratio=None` ("未评估").
4. Unified read boundary (`ALWAYS_DENIED_PATHS`) in `extract_source_snippet`, 512KB source search
   without truncation/false drift, and immutable blob-archived historical version lookup.
5. First-person headings inside attached source metadata never pollute user profile; deleting an
   evolved memory via `forget()` restores its predecessor (`superseded_by == ""`).
6. `blob_read` 8–64 hex prefix resolution, `openai_responses` `status="incomplete"` adaptive retry,
   session budget clamp during adaptive expansion, and >32K full-answer blob archival.
7. Atomic concurrent double-submit slot reservation, `FAILED` mission reopen, honest business
   work-brief export/push receipts, model role/env preservation, and version/manifest sync.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import daedalus
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.errors import BoundaryViolation, ModelResponseIncomplete
from daedalus.harness.channels import MemoryChannel
from daedalus.harness.contracts import MemoryLayer, MissionConstraints, ToolCall
from daedalus.harness.evidence import audit_draft_evidence, extract_source_snippet
from daedalus.harness.loop import LoopConfig
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.harness.memory_auto import classify_and_extract_candidates
from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntimeError
from daedalus.harness.tools.blobs import register_blob_read_tool
from daedalus.harness.tools.browser import BrowserSnapshot
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.sources import register_source_tools
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.model.multi_provider import MultiProviderClient
from daedalus.service.app import create_app
from daedalus.service.startup_manifest import (
    CORE_SOURCE_FILES,
    collect_startup_source_sha256,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"


class _ScriptedModel(ModelClient):
    def __init__(self, responses: list[dict[str, Any] | Exception | Completion]) -> None:
        self._responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []
        self.max_tokens_seen: list[int] = []

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        del temperature, response_format_json
        self.calls.append([{"role": m.role, "content": m.content} for m in messages])
        self.max_tokens_seen.append(max_tokens)
        nxt = self._responses.pop(0) if self._responses else {
            "action": "final",
            "thought": "done",
            "answer": "ok",
            "progress": {"completed_items": ["done"], "pending_items": []},
        }
        if isinstance(nxt, Exception):
            raise nxt
        if isinstance(nxt, Completion):
            return nxt
        return Completion(
            text=json.dumps(nxt, ensure_ascii=False),
            model="audit-v2-fake",
            prompt_tokens=60,
            completion_tokens=40,
        )


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_demo_nebula_strictly_isolated_from_real_chat_and_memory_panel(tmp_path: Path) -> None:
    """Demo star clusters live in `scope="demo_nebula"` and NEVER enter real chat or user profile."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        # Also seed a legacy global-scoped demo_nebula row to verify automatic migration!
        dots.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="legacy.demo.item",
            content="旧版演示记忆：绝不应进入真实聊天",
            confirmed_by="owner",
            pinned=True,
            source_ref="demo_nebula:legacy",
            actor="owner",
        )

        # First verify automatic migration of legacy global-scoped demo rows even without reset!
        mig = client.post("/api/dots/memories/nebula/seed-demo")
        assert mig.status_code == 200
        assert client.get("/api/dots/memories").json()["memories"] == []

        # Now seed the full showcase nebula with reset=true!
        seeded = client.post("/api/dots/memories/nebula/seed-demo", params={"reset": "true"})
        assert seeded.status_code == 200
        body = seeded.json()
        assert body["created_count"] > 0
        assert body["demo_count"] > 0
        assert any(n["is_demo"] for n in body["nebula"]["nodes"])
        assert (
            dots.memory.list_memories(
                scopes=("global",),
                include_unverified=True,
                include_superseded=True,
            )
            == []
        )
        demo_rows = dots.memory.list_memories(
            scopes=(DEMO_MEMORY_SCOPE,),
            include_unverified=True,
            include_superseded=True,
        )
        assert len(demo_rows) == body["demo_count"]
        assert all(r.scope == DEMO_MEMORY_SCOPE for r in demo_rows)

        # User profile endpoint excludes demo_nebula by default.
        mem_resp = client.get("/api/dots/memories").json()
        assert mem_resp["memories"] == []
        assert mem_resp["core_count"] == 0

        # Real chat model prompt MUST NOT contain any demo memory text.
        model = _ScriptedModel(
            [
                {
                    "action": "final",
                    "thought": "clean prompt",
                    "answer": "好的，这是干净的真实回答。",
                    "progress": {"completed_items": ["reply"], "pending_items": []},
                }
            ]
        )
        dots.set_model_factory(lambda: model)
        mid = client.post(
            "/api/dots/missions",
            json={"title": "真实周报", "objective": "帮我总结本周进展"},
        ).json()["mission"]["mission_id"]

        chat_res = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "请基于真实内容给出结论", "wait": True},
        )
        assert chat_res.status_code == 200
        sys_prompt = model.calls[0][0]["content"]
        assert "旧版演示记忆" not in sys_prompt
        assert "AI 平台" not in sys_prompt
        assert "=== CORE PERSONAL MEMORIES ===" not in sys_prompt
        assert "=== RELEVANT PERSONAL MEMORIES ===" not in sys_prompt


def test_approval_resume_inherits_auth_snapshot_and_guards_pending_call(tmp_path: Path) -> None:
    """Approving an action preserves the original turn's disabled memory/capabilities."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        # Seed a real global pinned memory that MUST NOT leak when memory capability is OFF.
        dots.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            scope="global",
            memory_key="pref.secret_style",
            content="敏感私有偏好：INTERNAL_PRIVATE_MARKER_991",
            confirmed_by="owner",
            pinned=True,
            importance=0.95,
            actor="owner",
        )

        class _FakeBrowser:
            def browse(self, url, *, headers=None, timeout_sec=20.0, max_chars=12_000):
                del headers, timeout_sec, max_chars
                return BrowserSnapshot(url=url, title="Doc", text="ok", status_code=200, final_url=url)

            def interact(self, url, actions, *, headers=None, timeout_sec=20.0, max_chars=12_000):
                del actions, headers, timeout_sec, max_chars
                return BrowserSnapshot(
                    url=url,
                    title="Submitted",
                    text="form submitted cleanly",
                    status_code=200,
                    final_url=url,
                )

        dots._browser_backend = _FakeBrowser()
        dots._dns_resolver = lambda _host: ["93.184.216.34"]

        model = _ScriptedModel(
            [
                # Turn 1: calls L3 browser_interact -> parked for approval
                {
                    "action": "tool_calls",
                    "thought": "Need L3 approval to submit form",
                    "tool_calls": [
                        {
                            "tool_name": "browser_interact",
                            "arguments": {
                                "url": "https://docs.example.com/submit",
                                "actions": [{"type": "click", "selector": "#send"}],
                            },
                        }
                    ],
                },
                # Turn 2 (after approval resume): completes cleanly
                {
                    "action": "final",
                    "thought": "Form submission completed after approval",
                    "answer": "已完成审批动作执行。",
                    "progress": {"completed_items": ["submitted form"], "pending_items": []},
                },
            ]
        )
        dots.set_model_factory(lambda: model)

        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "无痕审批验证",
                "objective": "提交受控外部表单",
                "constraints": {
                    "allowed_egress_domains": ["docs.example.com"],
                    "allowed_egress_methods": ["GET", "POST"],
                },
            },
        ).json()["mission"]["mission_id"]

        # Disable memory explicitly!
        r1 = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "message": "请提交受控表单",
                "wait": True,
                "enabled_capabilities": ["files_read", "web"],
                "role_preset": "coder",
                "thinking_effort": "high",
            },
        )
        assert r1.status_code == 200
        assert r1.json()["result"]["status"] == "AWAITING_APPROVAL"
        outbox_id = r1.json()["result"]["pending_outbox_ids"][0]

        # Inspect persisted auth_snapshot on outbox record.
        approvals = client.get(f"/api/dots/approvals?mission_id={mid}").json()["approvals"]
        assert len(approvals) == 1
        snap = approvals[0]["auth_snapshot"]
        assert snap["enabled_capabilities"] == ["files_read", "web"]
        assert snap["record_memory"] is False
        assert snap["role_preset"] == "coder"
        assert snap["thinking_effort"] == "high"

        # First call prompt had NO private memory.
        assert "INTERNAL_PRIVATE_MARKER_991" not in model.calls[0][0]["content"]

        # Approve and resume -> resumed session MUST STILL have memory OFF!
        appr_res = client.post(
            f"/api/dots/approvals/{outbox_id}/approve",
            json={"approved_by": "owner", "auto_resume": True, "wait": True},
        )
        assert appr_res.status_code == 200
        assert appr_res.json()["resumed"]["result"]["status"] == "COMPLETED"
        resumed_sys_prompt = model.calls[1][0]["content"]
        assert "INTERNAL_PRIVATE_MARKER_991" not in resumed_sys_prompt
        assert "memory_recall" not in resumed_sys_prompt
        assert "memory_save" not in resumed_sys_prompt
        # And zero mission episodic memories were recorded since memory was OFF.
        mission_mems = dots.memory.list_memories(scopes=(f"mission:{mid}",), include_unverified=True)
        assert mission_mems == []


def test_honest_citation_audit_counterexamples_and_node_ui(tmp_path: Path) -> None:
    """Stale hashes, missing headings, uncited tables, and zero-claim drafts never inflate scores."""
    ws = tmp_path / "vault"
    (ws / "sources").mkdir(parents=True)
    src_text = "# 项目方案\n\n## 架构设计\n- 采用本地事件账本\n"
    (ws / "sources" / "plan.md").write_text(src_text, encoding="utf-8")
    from daedalus.harness.evidence import sha256_text, short_hash

    cur_hash = short_hash(sha256_text(src_text))

    # A. Stale citation MUST NOT count toward cited_claims!
    stale_draft = (
        "# 周报\n\n## 结论\n"
        "- 采用本地事件账本 [来源: sources/plan.md#架构设计 @deadbeef]\n"
    )
    a_res = audit_draft_evidence(ws, "drafts/a.md", stale_draft)
    assert len(a_res["stale_citations"]) == 1
    assert a_res["cited_claims"] == 0
    assert a_res["uncited_claims_count"] == 1
    assert a_res["coverage_ratio"] == 0.0
    assert a_res["version_verified_count"] == 0

    # B. Missing heading citation MUST NOT count toward cited_claims!
    missing_h_draft = (
        "# 周报\n\n## 结论\n"
        f"- 采用本地事件账本 [来源: sources/plan.md#根本不存在的小节 @{cur_hash}]\n"
    )
    b_res = audit_draft_evidence(ws, "drafts/b.md", missing_h_draft)
    assert len(b_res["missing_heading_citations"]) == 1
    assert b_res["cited_claims"] == 0
    assert b_res["uncited_claims_count"] == 1
    assert b_res["coverage_ratio"] == 0.0
    assert b_res["heading_verified_count"] == 0

    # C. Pure Markdown table draft with zero citations MUST report 0% (not 100%)!
    table_draft = (
        "# 本周进度表\n\n"
        "| 模块 | 状态 | 负责人 |\n"
        "| --- | --- | --- |\n"
        "| 认证服务 | 已上线生产环境 | 张三 |\n"
        "| 审计报表 | 延迟两周交付 | 李四 |\n"
    )
    c_res = audit_draft_evidence(ws, "drafts/c.md", table_draft)
    assert c_res["evaluated"] is True
    assert c_res["cited_claims"] == 0
    assert c_res["uncited_claims_count"] == 2
    assert c_res["coverage_ratio"] == 0.0

    # D. Draft with zero checkable claims reports coverage_ratio=None, evaluated=False!
    empty_draft = "# 空草稿标题\n\n## 占位章节\n"
    d_res = audit_draft_evidence(ws, "drafts/d.md", empty_draft)
    assert d_res["evaluated"] is False
    assert d_res["coverage_ratio"] is None
    assert d_res["human_verified"] is False

    # Node dots.js renders `未评估` + `待人核对` and NEVER `100%`!
    _run_node(
        f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const html = ui.renderWorkBriefDrafts([{{
  mission_id: "m1",
  mission_title: "空草稿",
  path: "drafts/d.md",
  modified_at: "2026-12-05T00:00:00Z",
  coverage_ratio: null,
  evaluated: false,
  cited_claims: 0,
  citations_count: 0,
  broken_citations_count: 0,
  stale_citations_count: 0,
  missing_heading_citations_count: 0,
}}]);
assert(html.includes("未评估"), "expected 未评估 in " + html);
assert(html.includes("待人核对"), "expected 待人核对 in " + html);
assert(!html.includes("100%"), "must never display fake 100%");
"""
    )


def test_source_boundary_512kb_search_and_historical_version_recovery(tmp_path: Path) -> None:
    """Unified ALWAYS_DENIED_PATHS on snippet, full 512KB search, and immutable v1 history lookup."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / ".env").write_text("SECRET_TOKEN=sk-topsecret1234567890\n", encoding="utf-8")

    # Direct extract_source_snippet refuses .env via unified ALWAYS_DENIED_PATHS.
    with pytest.raises(BoundaryViolation, match="denied"):
        extract_source_snippet(work_dir, ".env")

    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post(
            "/api/dots/missions",
            json={"title": "长素材与版本存证", "objective": "核查长文档", "workspace_root": str(work_dir)},
        ).json()["mission"]["mission_id"]

        # HTTP endpoint also refuses .env.
        denied = client.get(f"/api/dots/missions/{mid}/source-snippet", params={"path": ".env"})
        assert denied.status_code == 422

        # Upload a 320KB file (> 256KB default read cap, <= 512KB upload limit) with back-half needle.
        padding = ("# 历史记录\n" + ("这是常规会议背景材料内容。\n" * 40)) * 300
        long_doc = (
            padding[:290_000]
            + "\n\n## 尾段行动项\n- [ ] 确认尾段上线窗口（负责人：王五）\n"
        )
        assert 260_000 < len(long_doc.encode("utf-8")) <= 512_000

        up_long = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": "big_notes.md", "content": long_doc}]},
        )
        assert up_long.status_code == 201
        long_hash = up_long.json()["sources"][0]["short_hash"]

        # Run source_search tool directly against workspace: finds back-half needle with EXACT full hash!
        ws = LocalDirWorkspace(work_dir, blob_store=app.state.daedalus.dots.blob_store)
        reg = ToolRegistry()
        register_source_tools(reg, ws)
        executor = ToolExecutor(reg, ActionPolicyEngine())
        constraints = MissionConstraints(allowed_tools=("source_search",))

        sr = executor.execute(
            ToolCall(
                call_id="s1",
                tool_name="source_search",
                arguments={"action": "search", "query": "尾段上线窗口"},
            ),
            constraints=constraints,
        )
        assert sr.ok
        s_data = json.loads(sr.output)
        assert s_data["count"] >= 1
        assert f"@{long_hash}" in s_data["hits"][0]["cite_tag"]

        tr = executor.execute(
            ToolCall(call_id="s2", tool_name="source_search", arguments={"action": "tasks"}),
            constraints=constraints,
        )
        assert tr.ok
        t_data = json.loads(tr.output)
        assert any("尾段上线窗口" in item["text"] for item in t_data["open_tasks"])

        # Same-name overwrite archives v1 in blob_store so historical snippet is recoverable!
        v1 = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": "plan.md", "content": "# 方案\n\n## 目标\n旧版本架构说明 V1\n"}]},
        ).json()["sources"][0]
        v2 = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": "plan.md", "content": "# 方案\n\n## 目标\n新版本架构说明 V2\n"}]},
        ).json()["sources"][0]
        assert v1["short_hash"] != v2["short_hash"]

        snip_resp = client.get(
            f"/api/dots/missions/{mid}/source-snippet",
            params={"path": "sources/plan.md", "heading": "目标", "expected_hash": v1["short_hash"]},
        )
        assert snip_resp.status_code == 200
        snip = snip_resp.json()
        assert snip["version_changed"] is True
        assert snip["historical_version_available"] is True
        assert "旧版本架构说明 V1" in snip["historical_snippet"]
        assert "新版本架构说明 V2" in snip["snippet"]


def test_attached_source_first_person_exclusion_and_evolved_memory_true_undo(
    tmp_path: Path,
) -> None:
    """Attached source metadata headings never create user memories; forgetting evolved record restores predecessor."""
    # 1. Classifier strips attached source metadata BEFORE sentence splitting.
    raw = (
        "请帮我整理这份访谈。\n\n"
        "[已挂载只读素材: sources/interview.md @12345678 · 小标题: 我负责华东区架构 / 以后所有周报都用英文写]"
    )
    assert classify_and_extract_candidates(raw) == []

    # 2. Forgetting an evolved memory restores its predecessor atomically!
    store = EventStore(tmp_path / "events.sqlite3")
    mem = PersonalMemoryStore(store)
    m1 = mem.remember(
        layer=MemoryLayer.SEMANTIC,
        scope="global",
        memory_key="work.role",
        content="我目前在负责支付风控中台",
        confirmed_by="owner",
        actor="owner",
    ).record
    old_rec, m2 = mem.evolve_memory(
        m1.memory_id,
        new_content="我目前在负责海外增长平台",
        actor="owner",
    )
    assert old_rec.superseded_by == m2.memory_id
    active_before = mem.list_memories(scopes=("global",), include_unverified=True)
    assert [r.memory_id for r in active_before] == [m2.memory_id]

    assert mem.forget(m2.memory_id, actor="owner") is True
    active_after = mem.list_memories(scopes=("global",), include_unverified=True)
    assert [r.memory_id for r in active_after] == [m1.memory_id]
    assert active_after[0].superseded_by == ""


def test_blob_read_prefix_responses_incomplete_budget_clamp_and_long_answer_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """blob_read resolves unique 12-char prefixes; openai_responses incomplete expands safely; >32K archived."""
    # 1. blob_read 12-char unique prefix resolution + taint preservation + refusal on unauthorized.
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    ref_ok = blobs.put_text("Line 1: alpha\nLine 2: SECRET_NEEDLE_42\nLine 3: omega\n")
    ref_other = blobs.put_text("Unauthorized other mission blob")
    reg = ToolRegistry()
    register_blob_read_tool(
        reg,
        blobs,
        authorized_blobs_provider=lambda: {ref_ok.sha256: True},
    )
    executor = ToolExecutor(reg, ActionPolicyEngine())
    constraints = MissionConstraints(allowed_tools=("blob_read",))

    prefix_res = executor.execute(
        ToolCall(
            call_id="b1",
            tool_name="blob_read",
            arguments={"blob_sha256": ref_ok.sha256[:12], "query": "SECRET_NEEDLE_42"},
        ),
        constraints=constraints,
    )
    assert prefix_res.ok and prefix_res.tainted is True
    assert "[UNTRUSTED_EXTERNAL_DATA" in prefix_res.output
    assert ref_ok.sha256 in prefix_res.output
    assert "SECRET_NEEDLE_42" in prefix_res.output

    denied_res = executor.execute(
        ToolCall(
            call_id="b2",
            tool_name="blob_read",
            arguments={"blob_sha256": ref_other.sha256[:12]},
        ),
        constraints=constraints,
    )
    assert not denied_res.ok and "not authorized" in denied_res.error

    # 2. MultiProviderClient(api_format="openai_responses") raises ModelResponseIncomplete on status=incomplete!
    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self, _n: int = -1) -> bytes:
            return self._raw

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(
        MultiProviderClient,
        "_open",
        staticmethod(
            lambda *args, **kwargs: _FakeResp(
                {
                    "status": "incomplete",
                    "incomplete_details": {"reason": "max_output_tokens"},
                    "output": [],
                    "usage": {"input_tokens": 120, "output_tokens": 2048},
                }
            )
        ),
    )
    with pytest.raises(ModelResponseIncomplete) as caught:
        MultiProviderClient(
            api_format="openai_responses",
            api_key_resolver=lambda: "sk-test-key-0000000000000000",
        ).complete([Message("user", "hello")])
    assert caught.value.context["finish_reason"] == "length"
    assert caught.value.context["usage"]["completion_tokens"] == 2048

    # 3. Adaptive expansion respects remaining session token budget (does NOT blow past max_tokens)!
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_budget")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        low_budget_model = _ScriptedModel(
            [
                ModelResponseIncomplete(
                    "truncated",
                    finish_reason="length",
                    usage={"prompt_tokens": 1200, "completion_tokens": 2800},
                )
            ]
        )
        dots.set_model_factory(lambda: low_budget_model)
        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "预算护栏",
                "objective": "测试低预算不盲目扩容",
                "constraints": {"max_tokens_per_session": 4500},
            },
        ).json()["mission"]["mission_id"]

        res = dots.run_chat(
            mid,
            message="请输出长报告",
            wait=True,
            config=LoopConfig(
                max_tokens=4500,
                max_completion_tokens=4096,
                max_adaptive_completion_tokens=16384,
            ),
        )
        assert res["result"]["status"] == "PAUSED"
        assert res["result"]["stop_reason"] == "token_budget_exceeded"
        assert len(low_budget_model.calls) == 1  # Never fired a second oversized call!

        # 4. >32K final answer is archived to blob_store and readable via mission blob API!
        long_answer = "长文段首。\n" + ("这是完整周报正文数据行。\n" * 3000) + "TAIL_END_MARKER_888"
        assert len(long_answer) > 35_000
        long_model = _ScriptedModel(
            [
                {
                    "action": "final",
                    "thought": "long final answer",
                    "answer": long_answer,
                    "progress": {"completed_items": ["wrote long report"], "pending_items": []},
                }
            ]
        )
        dots.set_model_factory(lambda: long_model)
        mid2 = client.post(
            "/api/dots/missions",
            json={"title": "超长正文归档", "objective": "测试超32K归档"},
        ).json()["mission"]["mission_id"]
        r_long = client.post(
            f"/api/dots/missions/{mid2}/chat",
            json={"message": "输出完整长文", "wait": True},
        )
        assert r_long.status_code == 200
        detail = client.get(f"/api/dots/missions/{mid2}").json()
        fin = [e for e in detail["events"] if e["type"] == "session_finished"][-1]["payload"]
        assert fin["answer_truncated"] is True
        assert fin["answer_total_chars"] == len(long_answer)
        blob_sha = fin["answer_blob_sha256"]
        assert len(blob_sha) == 64

        blob_resp = client.get(f"/api/dots/missions/{mid2}/blobs/{blob_sha[:12]}")
        assert blob_resp.status_code == 200
        assert blob_resp.json()["content"].endswith("TAIL_END_MARKER_888")


def test_double_submit_slot_failed_reopen_brief_push_model_roles_and_manifest(
    tmp_path: Path,
) -> None:
    """Covers atomic slot lock, FAILED reopen, honest work-brief push, role preservation & manifest."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots

        # 1. Atomic concurrent double-submit MUST reject Request 2 without pausing Request 1!
        entered = threading.Event()
        release = threading.Event()

        class _BlockingModel(ModelClient):
            def complete(self, messages, *, temperature=0.0, max_tokens=4096, response_format_json=False):
                del messages, temperature, max_tokens, response_format_json
                entered.set()
                release.wait(timeout=5.0)
                return Completion(
                    text=json.dumps(
                        {
                            "action": "final",
                            "thought": "completed safely",
                            "answer": "请求1安全完成。",
                            "progress": {"completed_items": ["r1"], "pending_items": []},
                        },
                        ensure_ascii=False,
                    ),
                    model="blocking-fake",
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        dots.set_model_factory(lambda: _BlockingModel())
        mid = client.post(
            "/api/dots/missions",
            json={"title": "并发测试", "objective": "测试双提交互斥"},
        ).json()["mission"]["mission_id"]

        r1 = client.post(f"/api/dots/missions/{mid}/chat", json={"message": "第一条", "wait": False})
        assert r1.status_code == 202
        assert entered.wait(timeout=3.0)

        # Second concurrent submit MUST fail cleanly (422) and NEVER pause Request 1!
        r2 = client.post(f"/api/dots/missions/{mid}/chat", json={"message": "第二条重复提交", "wait": True})
        assert r2.status_code == 422
        assert "already has a running session" in r2.json()["detail"]
        assert dots.missions.get_mission(mid).status is RunState.RUNNING

        release.set()
        dots._active_futures[mid].result(timeout=5.0)
        assert dots.missions.get_mission(mid).status is RunState.COMPLETED

        # 2. FAILED mission can be legally reopened & retried (while CANCELLED stays terminal)!
        bad_model = _ScriptedModel(
            [{"action": f"bogus_protocol_{i}"} for i in range(6)]
        )
        dots.set_model_factory(lambda: bad_model)
        mid_fail = client.post(
            "/api/dots/missions",
            json={"title": "失败重试", "objective": "验证 FAILED 可重开"},
        ).json()["mission"]["mission_id"]
        rf = client.post(f"/api/dots/missions/{mid_fail}/chat", json={"message": "触发协议失败", "wait": True})
        assert rf.status_code == 200
        assert rf.json()["result"]["status"] == "FAILED"

        dots.set_model_factory(
            lambda: _ScriptedModel(
                [
                    {
                        "action": "final",
                        "thought": "recovered after retry",
                        "answer": "重试成功完成！",
                        "progress": {"completed_items": ["retried"], "pending_items": []},
                    }
                ]
            )
        )
        retry = client.post(f"/api/dots/missions/{mid_fail}/chat", json={"message": "请重试一次", "wait": True})
        assert retry.status_code == 200
        assert retry.json()["result"]["status"] == "COMPLETED"

        # CANCELLED stays terminal.
        mid_cancel = client.post(
            "/api/dots/missions",
            json={"title": "取消终态", "objective": "验证 CANCELLED 不可重开"},
        ).json()["mission"]["mission_id"]
        client.post(f"/api/dots/missions/{mid_cancel}/cancel", json={"actor": "owner", "reason": "done"})
        with pytest.raises(DotsRuntimeError, match="terminal"):
            dots.run_chat(mid_cancel, message="试图继续", wait=True)

        # 3. Business work-brief export & honest push receipts!
        brief_no_ch = client.get("/api/dots/work-brief", params={"push": "true"}).json()["brief"]
        assert "Dae-Wings 工作简报" in brief_no_ch["rendered_markdown"]
        assert brief_no_ch["push_ok"] is False
        assert brief_no_ch["push_status"] == "no_enabled_channel"

        mem_ch = MemoryChannel(name="test_brief_channel", enabled=True)
        dots.channels.register(mem_ch)
        brief_sent = client.get("/api/dots/work-brief", params={"push": "true"}).json()["brief"]
        assert brief_sent["push_ok"] is True
        assert brief_sent["push_status"] == "sent"
        assert len(mem_ch.messages) == 1
        assert "工作简报" in mem_ch.messages[0].title

        # 4. Version & startup manifest sync!
        pyproject_ver = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
        assert pyproject_ver == daedalus.__version__ == "0.5.5"
        for expected_file in (
            "harness/context_engine.py",
            "harness/evidence.py",
            "harness/memory_auto.py",
            "harness/memory_nebula.py",
            "harness/tools/blobs.py",
            "harness/tools/sources.py",
            "service/static/nebula.js",
            "service/templates/nebula.html",
        ):
            assert expected_file in CORE_SOURCE_FILES
        hashes = collect_startup_source_sha256(REPO_ROOT / "src" / "daedalus", ())
        assert len(hashes["harness/evidence.py"]) == 64
        assert len(hashes["service/static/nebula.js"]) == 64

        # 5. Model per-role override preservation + Node FAILED session_finished rendering!
        p_res = client.post(
            "/api/model",
            json={
                "role": "planner",
                "provider": "ollama",
                "api_format": "openai_chat",
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "qwen2.5:14b",
                "acknowledge_remote": False,
                "persist": False,
            },
        )
        assert p_res.status_code == 200
        c_res = client.post(
            "/api/model",
            json={
                "role": "coder",
                "provider": "ollama",
                "api_format": "openai_chat",
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "qwen2.5-coder:7b",
                "acknowledge_remote": False,
                "persist": False,
            },
        )
        assert c_res.status_code == 200
        m_rep = client.get("/api/model").json()
        assert "planner" in m_rep["overrides"]
        assert "coder" in m_rep["overrides"]

        _run_node(
            f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});
const failedCard = ui.renderTimelineEvent({{
  seq: 9,
  type: "session_finished",
  payload: {{
    status: "FAILED",
    stop_reason: "model_protocol_error",
    answer: "",
  }},
}});
assert(failedCard.includes("dots-event error"), "FAILED session must render error class");
assert(failedCard.includes("model_protocol_error"), "FAILED session must display stop_reason");
const truncCard = ui.renderTimelineEvent({{
  seq: 10,
  type: "session_finished",
  payload: {{
    status: "COMPLETED",
    answer: "truncated preview",
    answer_truncated: true,
    answer_total_chars: 40000,
    answer_blob_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  }},
}});
assert(truncCard.includes("data-download-blob="), "truncated answer must expose full blob download");
"""
        )
