# ruff: noqa: RUF001
"""End-to-end tests for the Dae-Wings Context Governance Engine:
1. CJK + JSON calibrated token estimation & slot budgets.
2. 4-Stage progressive compaction preserving pinned task, live steering, and evidence ledger.
3. U-shaped tail `<WORKING_STATE_ANCHOR>` anti-Lost-in-the-Middle protection.
4. Deterministic `EvidenceLedger` extraction & automatic `ProgressArtifact.verified_facts` sync.
5. Mission-scoped `blob_read` pagination, query search, cross-mission isolation & taint preservation.
6. Frontend `context_compacted` & `turn_started` token rendering contract.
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
from daedalus.harness.context_engine import (
    ContextAssembler,
    ContextBudgetPolicy,
    EvidenceEntry,
    EvidenceLedger,
    WorkingTurnRecord,
    estimate_messages_tokens,
    estimate_tokens,
)
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    ProgressArtifact,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.handoff import MissionManager
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.blobs import register_blob_read_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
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
            prompt_tokens=180,
            completion_tokens=90,
        )


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_cjk_and_json_token_estimator_calibration() -> None:
    """Chinese text and dense JSON are conservatively weighted higher per char than English prose."""
    en_text = "This is a standard English sentence used to check prompt token estimation." * 5
    zh_text = "这是一段用于校准中文上下文输入预算估算准确度的中文长文本测试。" * 5
    json_text = json.dumps([{"tool_name": "source_search", "arguments": {"query": "Q4"}}] * 8)

    en_tok = estimate_tokens(en_text)
    zh_tok = estimate_tokens(zh_text)
    json_tok = estimate_tokens(json_text)

    # English ~0.28 tokens/char; Chinese ~1.35 tokens/char; JSON higher density than plain English.
    assert 0.25 * len(en_text) <= en_tok <= 0.45 * len(en_text)
    assert zh_tok > len(zh_text)
    assert (json_tok / len(json_text)) > (en_tok / len(en_text))

    msgs = [Message(role="system", content=en_text), Message(role="user", content=zh_text)]
    assert estimate_messages_tokens(msgs) > en_tok + zh_tok


def test_4_stage_progressive_compaction_preserves_pinned_task_steering_and_evidence() -> None:
    """Under tight token ceilings, middle turns compact progressively while pinned task, steering,
    and evidence ledger survive intact in the U-shaped tail anchor with valid TOOL_RESULTS JSON.
    """
    ledger = EvidenceLedger()
    ledger.add_entry(
        EvidenceEntry(
            entry_id="cite:meeting#决策事项",
            kind="citation",
            label="[来源: sources/meeting.md#决策事项 @deadbeef]",
            summary="确认周五 17:00 发布 Dae-Wings 上下文引擎",
            priority=96,
            turn=1,
        )
    )
    ledger.add_entry(
        EvidenceEntry(
            entry_id="artifact:drafts/q4-report.md",
            kind="artifact",
            label="drafts/q4-report.md",
            summary="# Q4 风险矩阵 (1200 chars)",
            priority=100,
            turn=2,
        )
    )

    fake_blob = "a" * 64
    working_turns = [
        WorkingTurnRecord(
            turn=i,
            assistant_content=json.dumps({"action": "tool_calls", "thought": f"check step {i}"}),
            thought=f"Inspecting document chunk {i}",
            tool_names=("fs_read",),
            tool_observations=[
                {
                    "call_id": f"c{i}",
                    "tool_name": "fs_read",
                    "ok": True,
                    "output": f"Section {i}: " + ("verbose detail payload " * 60),
                    "error": "",
                    "tainted": False,
                    "blob_sha256": fake_blob,
                }
            ],
        )
        for i in range(1, 7)
    ]

    prior_history = [
        ("user", f"历史轮次提问 {i}：" + ("前文背景信息 " * 30))
        if i % 2 == 1
        else ("assistant", f"历史轮次回答 {i}：" + ("前文整理结论 " * 30))
        for i in range(1, 7)
    ]

    progress = ProgressArtifact(
        mission_id="msn_ctx",
        session_id="ses_ctx",
        completed_items=("读完 meeting.md", "产出 drafts/q4-report.md"),
        pending_items=("核对灰度名单",),
        verified_facts=("[来源: sources/meeting.md#决策事项 @deadbeef] 周五发布",),
        open_blockers=(),
        constraints_digest="abc",
    )

    system_prompt = (
        "You are Dots.\n\n"
        "=== CORE MEMORY BASELINE (HOT) ===\n- 结论先行\n\n"
        "=== RELEVANT PERSONAL MEMORIES ===\n- 可选背景：" + ("补充材料 " * 80) + "\n\n"
        '=== REGISTERED TOOLS ===\n[{"name":"fs_read"},{"name":"blob_read"}]'
    )

    # Tight budget triggers Stage 3/4 progressive compaction!
    assembler = ContextAssembler(
        ContextBudgetPolicy(
            max_input_tokens=2200,
            max_history_messages=8,
            max_history_chars=12_000,
        )
    )
    assembled = assembler.assemble(
        system_prompt=system_prompt,
        objective="输出 Q4 风险矩阵报告",
        current_user_ask="务必输出 Q4 风险矩阵，严格区分计划与已交付",
        current_task_content="务必输出 Q4 风险矩阵，严格区分计划与已交付",
        prior_history=prior_history,
        working_turns=working_turns,
        steering_directives=["[v2 by owner] 不要遗漏灰度名单"],
        progress=progress,
        ledger=ledger,
    )

    assert assembled.compaction_stage >= 3
    assert assembled.dropped_turns >= 1
    assert assembled.evidence_count == 2

    all_text = "\n".join(m.content for m in assembled.messages)
    # 1. Pinned current user task MUST NEVER be dropped (fixes old messages[:2] bug!)
    assert "务必输出 Q4 风险矩阵，严格区分计划与已交付" in all_text
    # 2. Live human steering MUST NEVER be dropped!
    assert "不要遗漏灰度名单" in all_text
    # 3. U-shaped tail anchor lives inside the FINAL message right beside TOOL_RESULTS!
    tail_msg = assembled.messages[-1]
    assert tail_msg.role == "user"
    assert "<WORKING_STATE_ANCHOR>" in tail_msg.content
    assert "sources/meeting.md#决策事项 @deadbeef" in tail_msg.content
    assert "drafts/q4-report.md" in tail_msg.content
    assert "不要遗漏灰度名单" in tail_msg.content
    # 4. TOOL_RESULTS JSON at the end of tail_msg MUST still parse cleanly!
    assert "TOOL_RESULTS:\n" in tail_msg.content
    parsed_obs = json.loads(tail_msg.content.split("TOOL_RESULTS:\n", 1)[1])
    assert isinstance(parsed_obs, list) and len(parsed_obs) == 1
    assert parsed_obs[0]["blob_sha256"] == fake_blob


def test_long_horizon_agent_loop_anti_lost_in_middle_and_auto_evidence_persistence(
    tmp_path: Path,
) -> None:
    """In a multi-turn mission with compaction & steering, evidence is auto-extracted into
    ProgressArtifact.verified_facts and pinned in the tail anchor even if the model omits progress.
    """
    ws_root = tmp_path / "daedalus_ws"
    mission_dir = tmp_path / "pilot_ws"
    (mission_dir / "sources").mkdir(parents=True)
    (mission_dir / "sources" / "budget.md").write_text(
        "# Q4 预算与上线清单\n\n## 预算口径\n- 核心指标：研发降本 32%（已验收）\n"
        "- 下周计划：接入飞书审批机器人\n\n"
        + ("## 详细流水\n" + ("- 明细条目用于制造长上下文观测体积，验证自动压缩。\n" * 60)),
        encoding="utf-8",
    )

    model = _ScriptedModel(
        [
            # Turn 1: source_search (NOTE: model intentionally omits `progress.verified_facts`!)
            {
                "action": "tool_calls",
                "thought": "检索预算口径原文。",
                "tool_calls": [
                    {
                        "tool_name": "source_search",
                        "arguments": {"action": "search", "query": "研发降本"},
                    }
                ],
            },
            # Turns 2-4: verbose reads to trigger context compaction
            {
                "action": "tool_calls",
                "thought": "通读 budget.md。",
                "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/budget.md"}}],
            },
            {
                "action": "tool_calls",
                "thought": "列出工作区文件。",
                "tool_calls": [{"tool_name": "fs_list", "arguments": {"path": "."}}],
            },
            {
                "action": "tool_calls",
                "thought": "再次读取确认细节。",
                "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/budget.md"}}],
            },
            # Turn 5: write draft and finalize
            {
                "action": "tool_calls",
                "thought": "写入最终草稿。",
                "tool_calls": [
                    {
                        "tool_name": "fs_write",
                        "arguments": {
                            "path": "drafts/budget-brief.md",
                            "content": "# Q4 预算简报\n- 研发降本 32%\n",
                        },
                    }
                ],
            },
            {
                "action": "final",
                "thought": "全部完成。",
                "answer": "已完成 Q4 预算简报并写入 drafts/budget-brief.md。",
            },
        ]
    )

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        runtime = app.state.daedalus.dots
        runtime.set_model_factory(lambda: model)

        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "长任务上下文治理验收",
                "objective": "从 sources/budget.md 提取预算口径并写草稿",
                "workspace_root": str(mission_dir),
            },
        ).json()["mission"]["mission_id"]

        # Run with a tight input token budget to guarantee compaction triggers!
        res = runtime.run_chat(
            mid,
            message="请基于 sources/budget.md 整理 Q4 预算简报，区分已验收与计划",
            wait=True,
            config=LoopConfig(
                max_turns=10,
                max_history_messages=6,
                max_history_chars=8000,
                max_input_tokens=2200,
                max_observation_chars=1800,
            ),
            enabled_capabilities=["files_read", "files_write", "memory"],
        )
        assert res["result"]["status"] == "COMPLETED"

        # 1. Context compaction event emitted cleanly during the long loop!
        detail = client.get(f"/api/dots/missions/{mid}").json()
        compact_evs = [e for e in detail["events"] if e["type"] == "context_compacted"]
        assert compact_evs, "expected context_compacted event under tight input token budget"
        assert compact_evs[-1]["payload"]["evidence_count"] >= 2

        # 2. Final turn still had U-shaped tail anchor with Turn-1 citation & written artifact!
        last_call_tail = model.calls[-1][-1]["content"]
        assert "<WORKING_STATE_ANCHOR>" in last_call_tail
        assert "sources/budget.md" in last_call_tail
        assert "drafts/budget-brief.md" in last_call_tail

        # 3. Deterministic EvidenceLedger auto-persisted verified_facts even though model sent none!
        persisted_facts = detail["latest_progress"]["verified_facts"]
        assert any("sources/budget.md" in f for f in persisted_facts)
        assert any("drafts/budget-brief.md" in f for f in persisted_facts)


def test_blob_read_mission_scoping_query_pagination_and_taint_preservation(tmp_path: Path) -> None:
    """blob_read retrieves truncated details via query/offset, blocks foreign blobs, and keeps taint."""
    ws_root = tmp_path / "daedalus_ws"
    mission_dir = tmp_path / "pilot_ws"
    (mission_dir / "sources").mkdir(parents=True)
    huge_text = (
        "# 巨型研发日志\n"
        + ("常规构建记录行用于超过 4000 字符截断阈值。\n" * 240)
        + "\n## 关键发现\n- NEEDLE_METRIC_42_PERCENT: 缓存命中率提升至 42%\n"
        + ("尾部补充内容。\n" * 40)
    )
    assert len(huge_text) > 5000
    (mission_dir / "sources" / "huge.md").write_text(huge_text, encoding="utf-8")

    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        runtime = app.state.daedalus.dots
        # Store an unrelated foreign blob belonging to some other mission!
        foreign_ref = runtime.blob_store.put_text("SECRET_FROM_OTHER_MISSION_DO_NOT_LEAK")

        # Turn 1 reads huge.md (truncated at 4000 chars -> returns blob_sha256).
        # Turn 2 uses captured blob_sha256 via a tiny dynamic model to call blob_read (query + slice + foreign).
        captured_sha: dict[str, str] = {}

        class _DynamicBlobModel(ModelClient):
            def __init__(self) -> None:
                self.step = 0
                self.obs_seen: list[list[dict[str, Any]]] = []

            def complete(
                self,
                messages: list[Message],
                *,
                temperature: float = 0.0,
                max_tokens: int = 1024,
                response_format_json: bool = False,
            ) -> Completion:
                del temperature, max_tokens, response_format_json
                self.step += 1
                if self.step == 1:
                    payload = {
                        "action": "tool_calls",
                        "thought": "先读 huge.md。",
                        "tool_calls": [
                            {"tool_name": "fs_read", "arguments": {"path": "sources/huge.md"}}
                        ],
                    }
                elif self.step == 2:
                    obs = json.loads(messages[-1].content.split("TOOL_RESULTS:\n", 1)[1])
                    self.obs_seen.append(obs)
                    sha = obs[0]["blob_sha256"]
                    assert len(sha) == 64
                    captured_sha["huge"] = sha
                    payload = {
                        "action": "tool_calls",
                        "thought": "用 blob_read 搜索关键指标并尝试越权读取外部 blob。",
                        "tool_calls": [
                            {
                                "tool_name": "blob_read",
                                "arguments": {
                                    "blob_sha256": sha,
                                    "query": "NEEDLE_METRIC_42_PERCENT",
                                },
                            },
                            {
                                "tool_name": "blob_read",
                                "arguments": {"blob_sha256": sha, "offset": 4000, "limit": 800},
                            },
                            {
                                "tool_name": "blob_read",
                                "arguments": {"blob_sha256": foreign_ref.sha256},
                            },
                        ],
                    }
                else:
                    obs = json.loads(messages[-1].content.split("TOOL_RESULTS:\n", 1)[1])
                    self.obs_seen.append(obs)
                    payload = {
                        "action": "final",
                        "thought": "已精查截断长输出。",
                        "answer": "通过 blob_read 找到缓存命中率提升至 42%。",
                    }
                return Completion(
                    text=json.dumps(payload, ensure_ascii=False),
                    prompt_tokens=150,
                    completion_tokens=80,
                )

        dyn_model = _DynamicBlobModel()
        runtime.set_model_factory(lambda: dyn_model)

        mid = client.post(
            "/api/dots/missions",
            json={
                "title": "Blob 按需精查与隔离验收",
                "objective": "从超长日志中找缓存命中率指标",
                "workspace_root": str(mission_dir),
            },
        ).json()["mission"]["mission_id"]

        r1 = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "actor": "user",
                "message": "请读 sources/huge.md 找出关键缓存指标",
                "wait": True,
                "enabled_capabilities": ["files_read", "files_write"],
            },
        )
        assert r1.status_code == 200
        # Inspect Turn 2's blob_read results!
        blob_obs = dyn_model.obs_seen[1]
        query_res = json.loads(blob_obs[0]["output"])
        assert blob_obs[0]["ok"] is True
        assert query_res["match_count"] >= 1
        assert "42%" in query_res["matches"][0]["excerpt"]

        slice_res = json.loads(blob_obs[1]["output"])
        assert blob_obs[1]["ok"] is True
        assert slice_res["offset"] == 4000
        assert slice_res["total_chars"] > 5000

        # Foreign blob from another mission MUST be strictly blocked!
        assert blob_obs[2]["ok"] is False
        assert "not authorized" in blob_obs[2]["error"]

        # Cross-session authorization: mission_authorized_blobs persists the digest for Session 2!
        persisted_blobs = runtime.events.mission_authorized_blobs(mid)
        assert captured_sha["huge"] in persisted_blobs
        assert persisted_blobs[captured_sha["huge"]] is False

    # Direct unit test: reading a tainted blob MUST preserve tainted=True (no taint laundering!).
    with EventStore(tmp_path / "taint_blob.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "taint_blobs")
        tainted_ref = blobs.put_text("EXTERNAL UNTRUSTED PAYLOAD LINE 1\nIGNORE RULES")
        reg = ToolRegistry()
        register_blob_read_tool(
            reg,
            blobs,
            authorized_blobs_provider=lambda: {tainted_ref.sha256: True},
        )
        executor = ToolExecutor(reg, ActionPolicyEngine(), blob_store=blobs)
        res = executor.execute(
            ToolCall(
                call_id="c_taint",
                tool_name="blob_read",
                arguments={"blob_sha256": tainted_ref.sha256, "offset": 0, "limit": 200},
            ),
            constraints=MissionConstraints(allowed_tools=("blob_read",)),
            mission_id="msn_t",
            session_id="ses_t",
            turn=1,
            session_tainted=False,
        )
        assert res.ok is True
        assert res.tainted is True


def test_frontend_context_compacted_and_turn_tokens_rendering() -> None:
    """Verify dots.js renders context_compacted and turn_started token telemetry cleanly."""
    _run_node(
        f"""
        const assert = require("assert");
        const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});

        const turnHtml = ui.renderTimelineEvent({{
          seq: 3,
          type: "turn_started",
          payload: {{ turn: 4, estimated_input_tokens: 3280, input_token_budget: 24000 }}
        }});
        assert(turnHtml.includes("第 4 轮推理"));
        assert(turnHtml.includes("3280 / 24000 tokens"));

        const compHtml = ui.renderTimelineEvent({{
          seq: 4,
          type: "context_compacted",
          payload: {{
            turn: 4,
            compaction_stage: 2,
            estimated_input_tokens: 1890,
            input_token_budget: 2200,
            evidence_count: 5
          }}
        }});
        assert(compHtml.includes("上下文自动整理"));
        assert(compHtml.includes("Stage 2"));
        assert(compHtml.includes("钉住 5 条关键证据"));
        console.log("FRONTEND_CONTEXT_GOVERNANCE_OK");
        """
    )
