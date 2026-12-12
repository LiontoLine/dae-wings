# ruff: noqa: RUF001
"""Independent regression suite for Dae-Wings v0.7.0 Wave 1 (P0 + P1 reliability fixes).

Verifies all 7 high-priority audit defects against real SQLite stores, AgentLoop,
ToolExecutor, OutboxStore, MissionStore, PersonalMemoryStore, and MobileBridge:
  P0.1: Android cross-app action atomic claim, device binding, lease->RECONCILE_REQUIRED, idempotent report
  P0.2: Mid-turn cancellation (during model inference & mid-tool-batch) + session ownership enforcement
  P0.3: Proactive 32KB checkpoint compaction + archive blob + last-valid-checkpoint recovery
  P0.4: Explicit approval execution_phase + async pre-execution rollback vs in-flight OUTCOME_UNKNOWN
  P1.1: Chinese/English question guard (with or without '？') never overwrites profile memories
  P1.2: Memory revert (A -> B -> A) clears superseded_by cleanly with zero mutual cycle
  P1.3: Memory capacity exhaustion evicts cold/superseded inline and never breaks completed chat turns
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    OutboxStatus,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.handoff import (
    MAX_ARTIFACT_JSON_BYTES,
    HandoffDriftError,
    MissionManager,
    ProgressArtifact,
)
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.memory import MemoryCapacityError, PersonalMemoryStore
from daedalus.harness.memory_auto import classify_and_extract_candidates, run_auto_memory_maintenance
from daedalus.harness.mobile_bridge import MobileBridge, MobileBridgeError
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app


# --------------------------------------------------------------------------- P0.1
def test_p0_1_mobile_action_atomic_claim_lease_reconcile_and_idempotent_retry(tmp_path: Path) -> None:
    ws = tmp_path / "ws_mobile"
    mobile_dir = ws / "mobile"
    mobile_dir.mkdir(parents=True)

    # 1. Seed a legacy pre-v0.7.0 mobile.db (old 5-status CHECK, no claim_token column) to test migration!
    legacy_db = mobile_dir / "mobile.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """
        CREATE TABLE mobile_actions (
            action_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL DEFAULT 'android-default',
            target_app TEXT NOT NULL,
            action_kind TEXT NOT NULL
                CHECK (action_kind IN ('open_app','share_text','tap_text','input_text','scroll','global_back','read_screen_summary')),
            payload_json TEXT NOT NULL DEFAULT '{}',
            reason TEXT NOT NULL DEFAULT '',
            risk_level TEXT NOT NULL DEFAULT 'external_mutating',
            status TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL'
                CHECK (status IN ('AWAITING_APPROVAL','APPROVED','EXECUTED','REJECTED','FAILED')),
            approved_by TEXT NOT NULL DEFAULT '',
            result_summary TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO mobile_actions
        VALUES ('mact_legacy', 'android-default', 'com.example.app', 'tap_text', '{"text":"发送"}',
                'legacy', 'external_mutating', 'APPROVED', 'owner', '', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')
        """
    )
    conn.commit()
    conn.close()

    bridge = MobileBridge(ws)
    try:
        # Migrated row is preserved and atomically claimed by ONLY one device
        claimed_a = bridge.claim_next_actions(device_id="dev_A", lease_sec=60)
        assert len(claimed_a) == 1
        assert claimed_a[0]["action_id"] == "mact_legacy"
        assert claimed_a[0]["status"] == "CLAIMED"
        assert claimed_a[0]["claimed_by_device_id"] == "dev_A"
        token_a = claimed_a[0]["claim_token"]
        assert token_a.startswith("mclaim_")

        # Second device racing immediately gets nothing (zero duplicate execution!)
        assert bridge.claim_next_actions(device_id="dev_B", lease_sec=60) == []

        # Wrong token / wrong device rejected
        with pytest.raises(MobileBridgeError):
            bridge.report_action_result("mact_legacy", ok=True, claim_token="wrong_tok", device_id="dev_A")
        with pytest.raises(MobileBridgeError):
            bridge.report_action_result("mact_legacy", ok=True, claim_token=token_a, device_id="dev_B")

        # Report succeeds & duplicate retry with same claim_token is idempotent
        done1 = bridge.report_action_result(
            "mact_legacy", ok=True, result_summary="已点击发送", claim_token=token_a, device_id="dev_A"
        )
        assert done1["status"] == "EXECUTED"
        done2 = bridge.report_action_result(
            "mact_legacy", ok=True, result_summary="已点击发送", claim_token=token_a, device_id="dev_A"
        )
        assert done2["status"] == "EXECUTED"

        # 2. Lease expiry moves action to RECONCILE_REQUIRED (NEVER silently re-queues as APPROVED!)
        queued = bridge.queue_action(
            target_app="com.example.chat",
            action_kind="input_text",
            payload={"text": "hello"},
            reason="reply",
        )
        bridge.approve_action(queued["action_id"], approved_by="owner")
        c2 = bridge.claim_next_actions(
            device_id="dev_A", lease_sec=30, now_iso="2026-12-12T10:00:00Z"
        )
        assert len(c2) == 1
        tok2 = c2[0]["claim_token"]

        # 5 minutes later, another device polls -> expired lease becomes RECONCILE_REQUIRED, NOT handed to dev_B!
        c_other = bridge.claim_next_actions(
            device_id="dev_B", lease_sec=30, now_iso="2026-12-12T10:05:00Z"
        )
        assert c_other == []
        mid_state = bridge.get_action(queued["action_id"])
        assert mid_state is not None and mid_state["status"] == "RECONCILE_REQUIRED"

        # Late result delivery from dev_A with matching claim_token still cleanly reconciles!
        reconciled = bridge.report_action_result(
            queued["action_id"],
            ok=True,
            result_summary="弱网恢复后补报成功",
            claim_token=tok2,
            device_id="dev_A",
        )
        assert reconciled["status"] == "EXECUTED"

        # 3. Explicit owner reconcile (REAPPROVE) on another expired action
        q3 = bridge.queue_action(target_app="com.example.mail", action_kind="tap_text", payload={"text": "OK"})
        bridge.approve_action(q3["action_id"], approved_by="owner")
        bridge.claim_next_actions(device_id="dev_A", lease_sec=20, now_iso="2026-12-12T11:00:00Z")
        bridge.claim_next_actions(device_id="dev_B", lease_sec=20, now_iso="2026-12-12T11:05:00Z")
        assert bridge.get_action(q3["action_id"])["status"] == "RECONCILE_REQUIRED"
        reapproved = bridge.resolve_reconcile_action(q3["action_id"], outcome="REAPPROVE", actor="owner")
        assert reapproved["status"] == "APPROVED"
        assert reapproved["claim_token"] == ""
    finally:
        bridge.close()

    # 4. End-to-end FastAPI route check for /claim & /reconcile
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_api"))))
    with TestClient(app) as client:
        created = client.post(
            "/api/dots/mobile/actions",
            json={"target_app": "com.demo", "action_kind": "tap_text", "payload": {"text": "Go"}},
        )
        assert created.status_code == 201
        aid = created.json()["action"]["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": "and_phone1"}).json()["actions"]
        assert len(claimed) == 1 and claimed[0]["status"] == "CLAIMED"
        assert client.post("/api/dots/mobile/actions/claim", json={"device_id": "and_phone2"}).json()["actions"] == []
        res = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={
                "ok": True,
                "result_summary": "done",
                "claim_token": claimed[0]["claim_token"],
                "device_id": "and_phone1",
            },
        )
        assert res.status_code == 200 and res.json()["action"]["status"] == "EXECUTED"


# --------------------------------------------------------------------------- P0.2
def test_p0_2_cancel_during_model_call_and_mid_tool_batch_dispatches_zero_new_tools(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    outbox = ToolOutbox(store, blobs)
    missions = MissionManager(store, blobs, outbox=outbox)

    executed_tools: list[str] = []
    registry = ToolRegistry()

    def _tool_one(_args: dict[str, object]) -> ToolResult:
        executed_tools.append("tool_one")
        # User clicks Cancel while tool_one is executing
        missions.cancel_mission(mission_id_holder[0], actor="owner", reason="cancel_mid_batch")
        return ToolResult(call_id="", tool_name="tool_one", ok=True, output="one_done")

    def _tool_two(_args: dict[str, object]) -> ToolResult:
        executed_tools.append("tool_two")
        return ToolResult(call_id="", tool_name="tool_two", ok=True, output="two_done")

    registry.register(ToolSpec(name="tool_one", description="t1", risk_level=ActionRiskLevel.READ_ONLY), _tool_one)
    registry.register(ToolSpec(name="tool_two", description="t2", risk_level=ActionRiskLevel.READ_ONLY), _tool_two)
    executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

    # Case A: Cancel happens INSIDE model.complete() -> ZERO tools executed!
    m1 = missions.create_mission(title="CancelInModel", objective="Run tool_two")
    mission_id_holder = [m1.mission_id]

    class _CancelDuringCompleteModel:
        model = "fake-cancel"

        def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
            del messages
            missions.cancel_mission(m1.mission_id, actor="owner", reason="user_cancelled_while_thinking")
            return Completion(
                text=json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "call tool_two",
                        "tool_calls": [{"tool_name": "tool_two", "arguments": {}}],
                    }
                ),
                model=self.model,
                prompt_tokens=10,
                completion_tokens=10,
            )

    loop1 = AgentLoop(
        model=_CancelDuringCompleteModel(),
        missions=missions,
        executor=executor,
        config=LoopConfig(max_turns=3, max_tool_calls_per_turn=4),
    )
    res1 = loop1.run_mission_session(m1.mission_id, user_message="go")
    assert executed_tools == [], "no tool may execute after cancel during model inference"
    assert res1.status is RunState.CANCELLED
    assert missions.get_mission(m1.mission_id).status is RunState.CANCELLED

    # Case B: Multi-tool turn where tool_one triggers cancel -> tool_two must NOT execute!
    m2 = missions.create_mission(title="CancelMidBatch", objective="Run two tools")
    mission_id_holder[0] = m2.mission_id

    class _TwoToolModel:
        model = "fake-batch"

        def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
            del messages
            return Completion(
                text=json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "call both",
                        "tool_calls": [
                            {"tool_name": "tool_one", "arguments": {}},
                            {"tool_name": "tool_two", "arguments": {}},
                        ],
                    }
                ),
                model=self.model,
                prompt_tokens=10,
                completion_tokens=10,
            )

    loop2 = AgentLoop(
        model=_TwoToolModel(),
        missions=missions,
        executor=executor,
        config=LoopConfig(max_turns=3, max_tool_calls_per_turn=4),
    )
    res2 = loop2.run_mission_session(m2.mission_id, user_message="run batch")
    assert executed_tools == ["tool_one"], f"tool_two should not run after cancel: {executed_tools}"
    assert res2.status is RunState.CANCELLED
    assert missions.get_mission(m2.mission_id).status is RunState.CANCELLED


# --------------------------------------------------------------------------- P0.3
def test_p0_3_oversized_progress_compacts_below_32kb_and_recovers_last_valid_checkpoint(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    missions = MissionManager(store, blobs)

    mission = missions.create_mission(title="LongChineseTask", objective="Accumulate large progress")
    session, _bundle = missions.start_session(mission.mission_id)

    # First save a normal valid checkpoint
    valid_art = ProgressArtifact(
        mission_id=mission.mission_id,
        session_id=session.session_id,
        completed_items=("阶段一已完成",),
        pending_items=("阶段二待推进",),
        verified_facts=("已核实基线数据",),
        constraints_digest=mission.constraints.digest(),
    )
    missions.checkpoint_turn(
        session.session_id,
        turn_count=1,
        tokens_delta=100,
        tainted=False,
        progress=valid_art,
        summary="turn1",
    )

    # Now build a >55KB ProgressArtifact (30 items * 480 Chinese chars in UTF-8)
    huge_completed = tuple(f"已完成交付项{i:02d}：" + ("中文详细进展摘要说明" * 45) for i in range(30))
    huge_facts = tuple(f"事实证据{i:02d}：" + ("独立核验出处记录内容" * 45) for i in range(30))
    oversized_art = ProgressArtifact(
        mission_id=mission.mission_id,
        session_id=session.session_id,
        completed_items=huge_completed,
        pending_items=("收尾验证",),
        verified_facts=huge_facts,
        constraints_digest=mission.constraints.digest(),
    )
    raw_bytes = len(json.dumps(oversized_art.to_dict(), ensure_ascii=False).encode("utf-8"))
    assert raw_bytes > MAX_ARTIFACT_JSON_BYTES * 2

    # 1. checkpoint_turn compacts proactively instead of saving a poisoned >32KB blob
    ckpt = missions.checkpoint_turn(
        session.session_id,
        turn_count=2,
        tokens_delta=100,
        tainted=False,
        progress=oversized_art,
        summary="turn2_huge",
    )
    loaded_ckpt = missions.load_progress(ckpt)
    assert loaded_ckpt is not None
    assert len(json.dumps(loaded_ckpt.to_dict(), ensure_ascii=False).encode("utf-8")) <= MAX_ARTIFACT_JSON_BYTES
    assert any(f.startswith("archive_blob:") for f in loaded_ckpt.verified_facts)

    # 2. record_handoff succeeds cleanly and next start_session resumes with 100% recovery!
    _sess, _m, handoff_sha = missions.record_handoff(
        session.session_id,
        oversized_art,
        target_status=RunState.PAUSED,
        turn_count=2,
        tokens_used_total=200,
        tainted=False,
        reason="paused_for_resume",
    )
    assert handoff_sha
    sess2, bundle2 = missions.start_session(mission.mission_id)
    assert bundle2.previous_progress is not None
    assert sess2.parent_session_id == session.session_id

    # 3. Even if a legacy pre-v0.7.0 session had a corrupted/oversized blob pointer directly in SQLite,
    # start_session falls back cleanly to the last valid checkpoint instead of hard-locking!
    missions.checkpoint_turn(
        sess2.session_id,
        turn_count=1,
        tokens_delta=50,
        tainted=False,
        progress=ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=sess2.session_id,
            completed_items=("安全检查点",),
            constraints_digest=mission.constraints.digest(),
        ),
        summary="good_ckpt",
    )
    bad_ref = blobs.put_json({"mission_id": "WRONG_MISSION", "session_id": "WRONG_SESS"})
    with store.transaction() as conn:
        conn.execute(
            "UPDATE sessions SET progress_blob_sha256 = ?, status = 'PAUSED' WHERE session_id = ?",
            (bad_ref.sha256, sess2.session_id),
        )
        conn.execute(
            "UPDATE missions SET status = 'PAUSED' WHERE mission_id = ?",
            (mission.mission_id,),
        )
    _sess3, bundle3 = missions.start_session(mission.mission_id)
    assert bundle3.previous_progress is not None
    assert "安全检查点" in bundle3.previous_progress.completed_items

    # 4. Stale session ownership check still blocks old session from overwriting active mission
    with pytest.raises(HandoffDriftError, match="lost ownership"):
        missions.checkpoint_turn(
            sess2.session_id,
            turn_count=9,
            tokens_delta=10,
            tainted=False,
            summary="stale",
        )


# --------------------------------------------------------------------------- P0.4
def test_p0_4_async_approval_pre_execution_failure_releases_to_awaiting_and_in_flight_marks_unknown(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws_appr"
    ws.mkdir()
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))
    with TestClient(app):
        runtime = app.state.daedalus.dots
        # Step 1: Register an explicit L2 EXTERNAL_MUTATING tool requiring human approval
        ext_calls: list[dict[str, object]] = []
        runtime.register_tool_plugin(
            lambda reg, _mission: reg.register(
                ToolSpec(
                    name="ext_notify",
                    description="Send external notification",
                    risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                    input_schema={
                        "type": "object",
                        "properties": {"text": {"type": "string"}},
                        "required": ["text"],
                    },
                ),
                lambda args: (
                    ext_calls.append(dict(args))
                    or ToolResult(call_id="", tool_name="ext_notify", ok=True, output="sent")
                ),
            )
        )
        call_counter = {"n": 0}

        class _ApproveFlowModel:
            model = "fake-appr"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                call_counter["n"] += 1
                if call_counter["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "notify externally",
                                "tool_calls": [
                                    {"tool_name": "ext_notify", "arguments": {"text": "hello"}}
                                ],
                            }
                        ),
                        model=self.model,
                        prompt_tokens=10,
                        completion_tokens=10,
                    )
                return Completion(
                    text=json.dumps({"action": "final", "thought": "done", "answer": "all set"}),
                    model=self.model,
                    prompt_tokens=10,
                    completion_tokens=10,
                )

        runtime.set_model_factory(lambda: _ApproveFlowModel())
        m = runtime.create_mission(
            title="AsyncApprovalTest",
            objective="Run gated tool",
            constraints=MissionConstraints(allowed_tools=("ext_notify",)),
        )
        first = runtime.run_chat(
            m.mission_id,
            message="请发送外部通知",
            wait=True,
        )
        assert first["result"]["status"] == "AWAITING_APPROVAL"
        outbox_id = first["result"]["pending_outbox_ids"][0]
        rec0 = runtime.outbox.get(outbox_id)
        assert rec0 is not None
        assert runtime.outbox.execution_phase(rec0) == "AWAITING_APPROVAL"

        # Step 2: Simulate quota/auth error in model factory during async auto_resume (wait=False)
        def _failing_factory() -> object:
            raise RuntimeError("model_quota_exhausted_429")

        runtime.set_model_factory(_failing_factory)
        approved = runtime.approve_outbox(outbox_id, approved_by="owner", auto_resume=True, wait=False)
        assert approved["resumed"]["accepted"] is True

        # Wait briefly for background _execute_bg failure handler to finish rollback
        deadline = time.monotonic() + 5.0
        rec_after = runtime.outbox.get(outbox_id)
        while time.monotonic() < deadline and rec_after is not None and rec_after.status is OutboxStatus.PENDING:
            time.sleep(0.05)
            rec_after = runtime.outbox.get(outbox_id)

        assert rec_after is not None
        assert rec_after.status is OutboxStatus.AWAITING_APPROVAL, (
            f"unexecuted async approval must release back to AWAITING_APPROVAL, got {rec_after.status}"
        )
        assert runtime.outbox.execution_phase(rec_after) == "AWAITING_APPROVAL"

        # Step 3: Verify execution_phase transitions when execution DOES start before crash -> OUTCOME_UNKNOWN
        claimed = runtime.outbox.approve_and_claim(
            outbox_id, approval_id="appr_manual_1", expected_args_digest=rec_after.args_digest
        )
        assert runtime.outbox.execution_phase(claimed) == "APPROVED_DISPATCHING"

        runtime.outbox.mark_execution_started(outbox_id, session_id="sess_test")
        assert runtime.outbox.execution_phase(claimed) == "EXECUTING"

        # Calling release_to_awaiting AFTER execution started must NOT reopen for duplicate execution!
        unknown = runtime.outbox.release_to_awaiting(outbox_id, reason="worker_died_mid_tool")
        assert unknown.status is OutboxStatus.FAILED
        assert runtime.outbox.execution_phase(unknown) == "OUTCOME_UNKNOWN"


# --------------------------------------------------------------------------- P1.1
def test_p1_1_chinese_questions_with_or_without_question_mark_never_overwrite_profile(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    memory = PersonalMemoryStore(store)

    # 1. Statement is learned cleanly
    s1 = run_auto_memory_maintenance(
        memory,
        user_message="我负责支付平台。",
        mission_id="m_1",
        session_tainted=False,
    )
    assert len(s1["learned"]) == 1
    assert s1["learned"][0]["memory_key"] == "profile.role"
    assert s1["learned"][0]["content"] == "我负责支付平台"

    # 2. Follow-up questions (with '？', with '?', or even WITHOUT any question mark!) produce ZERO candidates
    for q in (
        "我负责哪个项目？",
        "我负责哪个项目?",
        "我负责哪个项目",
        "我在什么部门？",
        "我平时用什么工具呢",
        "我以后应该怎么写周报？",
    ):
        assert classify_and_extract_candidates(q) == [], f"question misclassified as memory: {q!r}"
        res = run_auto_memory_maintenance(memory, user_message=q, mission_id="m_2", session_tainted=False)
        assert res["learned"] == [] and res["evolved"] == [] and res["proposed"] == []

    # Original profile fact remains intact and active!
    active = memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
    assert len(active) == 1
    assert active[0].content == "我负责支付平台"


# --------------------------------------------------------------------------- P1.2
def test_p1_2_memory_revert_a_to_b_to_a_preserves_acyclic_active_recall(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    memory = PersonalMemoryStore(store)

    r_a = memory.remember(
        layer=MemoryLayer.SEMANTIC,
        scope="global",
        memory_key="profile.org",
        content="我在研发组",
    ).record
    old_a, r_b = memory.evolve_memory(r_a.memory_id, new_content="我在产品组")
    assert old_a.superseded_by == r_b.memory_id
    assert r_b.superseded_by == ""

    # Revert back to "我在研发组" (A -> B -> A)
    old_b, revived_a = memory.evolve_memory(r_b.memory_id, new_content="我在研发组")
    assert revived_a.memory_id == r_a.memory_id
    assert revived_a.superseded_by == "", "reactivated memory must clear superseded_by"
    assert old_b.superseded_by == revived_a.memory_id

    active = memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
    assert [m.content for m in active] == ["我在研发组"]

    recalled = memory.recall("我在哪个组工作", scopes=("global",), limit=5)
    assert any(hit.record.content == "我在研发组" for hit in recalled)


# --------------------------------------------------------------------------- P1.3
def test_p1_3_memory_capacity_exhaustion_never_breaks_completed_chat_turn(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    memory = PersonalMemoryStore(store, max_records_per_scope=10)

    # 1. Verify inline reclamation of superseded rows when capacity (10) is hit
    m1 = memory.remember(layer=MemoryLayer.SEMANTIC, scope="global", memory_key="k1", content="事实一").record
    memory.evolve_memory(m1.memory_id, new_content="事实二")  # m1 is superseded (2 rows total)
    for idx in range(3, 11):
        memory.remember(layer=MemoryLayer.SEMANTIC, scope="global", memory_key=f"k{idx}", content=f"事实{idx}")
    # 11th write should automatically evict superseded m1 instead of crashing!
    m11 = memory.remember(layer=MemoryLayer.SEMANTIC, scope="global", memory_key="k11", content="事实十一").record
    assert m11.content == "事实十一"

    # 2. Fill mission scope with 10 PINNED records so inline eviction cannot free any slot
    missions = MissionManager(store, blobs)
    mission = missions.create_mission(title="FullMemMission", objective="Answer cleanly")
    m_scope = f"mission:{mission.mission_id}"
    for idx in range(10):
        memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope=m_scope,
            memory_key=f"pin.{idx}",
            content=f"永久钉选记录 {idx}",
            pinned=True,
            confirmed_by="owner",
        )
    with pytest.raises(MemoryCapacityError):
        memory.remember(layer=MemoryLayer.EPISODIC, scope=m_scope, content="溢出记录")

    # 3. Chat turn completes cleanly despite memory scope at hard pinned capacity!
    emitted: list[str] = []

    class _DoneModel:
        model = "fake-done"

        def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
            del messages
            return Completion(
                text=json.dumps({"action": "final", "thought": "ok", "answer": "任务已顺利完成！"}),
                model=self.model,
                prompt_tokens=10,
                completion_tokens=10,
            )

    executor = ToolExecutor(ToolRegistry(), ActionPolicyEngine(), blob_store=blobs)
    loop = AgentLoop(
        model=_DoneModel(),
        missions=missions,
        executor=executor,
        memory=memory,
        on_event=lambda ev: emitted.append(str(ev.get("type") or "")),
    )
    result = loop.run_mission_session(mission.mission_id, user_message="帮我总结一下")
    assert result.status is RunState.COMPLETED
    assert result.answer == "任务已顺利完成！"
    assert "memory_write_skipped" in emitted
