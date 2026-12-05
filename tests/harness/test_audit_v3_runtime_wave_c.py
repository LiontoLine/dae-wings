"""Audit v3 Wave C runtime, trigger, approval, evidence, memory, and context regression suite."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from daedalus.application.identity import OwnerNotRegistered, OwnerRegistry, Role
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel, NotificationSeverity
from daedalus.harness.context_engine import (
    ContextAssembler,
    ContextBudgetPolicy,
    EvidenceLedger,
    WorkingTurnRecord,
)
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    OutboxStatus,
    ToolCall,
    ToolResult,
    ToolSpec,
    TriggerKind,
)
from daedalus.harness.evidence import audit_draft_evidence
from daedalus.harness.handoff import HandoffError, MissionManager, ProgressArtifact
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.harness.memory_auto import classify_and_extract_candidates
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError
from daedalus.harness.triggers import TriggerDaemon, TriggerRecord, cron_matches
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, ModelClient


class _ScriptedModel(ModelClient):
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.model = "scripted-wave-c"
        self.base_url = "http://127.0.0.1:11434/v1"
        self._responses = list(responses)

    def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
        payload = self._responses.pop(0) if self._responses else {"action": "final", "answer": "done"}
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=10,
            completion_tokens=10,
        )


def test_triggers_reopen_completed_missions_stop_blocked_storm_prevent_race_and_support_tz(
    tmp_path: Path,
) -> None:
    # 1. IANA timezone cron matching (Asia/Shanghai = UTC+8: 09:00 CST == 01:00 UTC)
    from zoneinfo import ZoneInfo

    dt_utc_01 = datetime(2026, 12, 7, 1, 0, tzinfo=UTC)
    dt_utc_09 = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)
    sh_tz = ZoneInfo("Asia/Shanghai")
    assert cron_matches("0 9 * * *", dt_utc_01, tz=sh_tz) is True
    assert cron_matches("0 9 * * *", dt_utc_09, tz=sh_tz) is False

    with EventStore(tmp_path / "events.db") as store:
        alerts = MemoryChannel(name="alerts")
        model = _ScriptedModel(
            [
                {"action": "final", "answer": "run 1 completed"},
                {"action": "final", "answer": "run 2 scheduled completed"},
            ]
        )
        runtime = DotsRuntime(
            store=store,
            workspace_root=tmp_path / "ws",
            identity=OwnerRegistry(store),
            model_factory=lambda: model,
            channels=ChannelDispatcher(channels=(alerts,)),
        )
        try:
            # 2. Complete a mission, then fire a trigger against it -> MUST reopen COMPLETED!
            mission = runtime.create_mission(
                objective="Daily check",
                constraints=MissionConstraints(max_daily_tokens=10_000),
            )
            r1 = runtime.run_chat(mission.mission_id, message="initial run", wait=True)
            assert r1["result"]["status"] == "COMPLETED"
            assert runtime.missions.get_mission(mission.mission_id).status is RunState.COMPLETED

            trg = runtime.triggers.register_trigger(
                mission_id=mission.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="60s",
                min_interval_sec=0,
                max_fires_per_day=5,
            )
            # Trigger fire via runtime callback must succeed on COMPLETED mission!
            res = runtime.triggers.tick(now_iso="2026-12-07T09:00:00Z")
            assert len(res) == 1 and res[0].fired is True
            # Wait for background triggered chat to complete
            with runtime._lock:
                fut = runtime._active_futures.get(mission.mission_id)
            if fut is not None:
                fut.result(timeout=10)
            assert len(runtime.missions.list_sessions(mission.mission_id)) == 2

            # Cancelled mission MUST still be blocked by TriggerDaemon.
            cancelled = runtime.create_mission(objective="Do not run")
            runtime.cancel_mission(cancelled.mission_id, actor="user", reason="stop")
            c_trg = runtime.triggers.register_trigger(
                mission_id=cancelled.mission_id,
                kind=TriggerKind.WEBHOOK,
                schedule_or_pattern="/hooks/c",
            )
            c_dec = runtime.triggers.fire_webhook(
                c_trg.trigger_id,
                payload={"x": 1},
                dedup_key="c1",
                now_iso="2026-12-07T09:05:00Z",
            )
            assert not c_dec.fired and c_dec.reason == "mission_terminal_or_missing"

            # 3. Anti-storm blocked cooldown: 10 ticks over max_fires_per_day emit ONLY 1 event & 1 alert!
            limited = runtime.create_mission(objective="Budget limited")
            fired_count = {"n": 0}
            daemon = TriggerDaemon(
                store=store,
                missions=runtime.missions,
                workspace_root=tmp_path / "ws",
                on_fire=lambda _t, _d, _p: fired_count.__setitem__("n", fired_count["n"] + 1),
                channels=ChannelDispatcher(channels=(alerts,)),
                blocked_cooldown_sec=300.0,
            )
            lim_trg = daemon.register_trigger(
                mission_id=limited.mission_id,
                kind=TriggerKind.WEBHOOK,
                schedule_or_pattern="/hooks/lim",
                min_interval_sec=0,
                max_fires_per_day=1,
            )
            alerts.messages.clear()
            # Concurrent burst of 8 threads racing on max_fires_per_day=1 -> strictly 1 fire!
            barrier = threading.Barrier(8)
            decisions: list[Any] = []
            d_lock = threading.Lock()

            def _worker(i: int) -> None:
                barrier.wait()
                dec = daemon.fire_webhook(
                    lim_trg.trigger_id,
                    payload={"seq": i},
                    dedup_key=f"race-{i}",
                    now_iso="2026-12-07T10:00:00Z",
                )
                with d_lock:
                    decisions.append(dec)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            assert sum(1 for d in decisions if d.fired) == 1
            assert fired_count["n"] == 1

            # 10 rapid tick() polls over max_fires_per_day emit ONLY 1 TriggerBlocked event & 1 ALERT!
            poll_trg = daemon.register_trigger(
                mission_id=limited.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="1s",
                min_interval_sec=0,
                max_fires_per_day=1,
            )
            daemon.tick(now_iso="2026-12-07T11:00:00Z")  # 1st allowed fire
            alerts.messages.clear()
            for s in range(5, 55, 5):
                decs = daemon.tick(now_iso=f"2026-12-07T11:00:{s:02d}Z")
                poll_decs = [d for d in decs if d.trigger_id == poll_trg.trigger_id]
                assert len(poll_decs) == 1
                assert not poll_decs[0].fired and poll_decs[0].reason == "max_fires_per_day_exceeded"
            blocked_events = [
                e
                for e in store.events_for(f"trigger:{poll_trg.trigger_id}", after_sequence=0)
                if e.event_type == "TriggerBlocked"
            ]
            assert len(blocked_events) == 1
            assert sum(1 for m in alerts.messages if m.severity is NotificationSeverity.ALERT) == 1
        finally:
            runtime.close()


def test_approval_pre_run_failure_rolls_back_outbox_and_preserves_pending_payload(
    tmp_path: Path,
) -> None:
    executed: list[dict[str, Any]] = []
    with EventStore(tmp_path / "events.db") as store:
        model = _ScriptedModel(
            [
                {
                    "thought": "send mail now",
                    "action": "tool_calls",
                    "tool_calls": [
                        {"tool_name": "send_mail", "arguments": {"to": "boss@example.com"}}
                    ],
                },
                {"thought": "done", "action": "final", "answer": "sent after retry"},
            ]
        )
        runtime = DotsRuntime(
            store=store,
            workspace_root=tmp_path / "ws",
            identity=OwnerRegistry(store),
            model_factory=lambda: model,
        )
        try:
            def _register_mail(registry, _mission):
                registry.register(
                    ToolSpec(
                        name="send_mail",
                        description="Send external mail",
                        risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                        input_schema={
                            "type": "object",
                            "required": ["to"],
                            "properties": {"to": {"type": "string"}},
                        },
                    ),
                    lambda args: (
                        executed.append(args)
                        or ToolResult(call_id="", tool_name="send_mail", ok=True, output="sent")
                    ),
                )

            runtime.register_tool_plugin(_register_mail)
            mission = runtime.create_mission(
                objective="Send summary email",
                constraints=MissionConstraints(allowed_tools=("send_mail",)),
            )
            r1 = runtime.run_chat(mission.mission_id, message="send it", wait=True)
            assert r1["result"]["status"] == "AWAITING_APPROVAL"
            approvals = runtime.list_approvals(mission_id=mission.mission_id)
            assert len(approvals) == 1
            outbox_id = approvals[0]["outbox_id"]
            assert runtime._pending_call_path(outbox_id).exists()

            # 1. If run_chat fails synchronously during approve_outbox, outbox MUST revert to AWAITING_APPROVAL!
            orig_run_chat = runtime.run_chat

            def _boom(*args, **kwargs):
                raise RuntimeError("transient dispatch boom")

            runtime.run_chat = _boom  # type: ignore[method-assign]
            with pytest.raises(RuntimeError, match="transient dispatch boom"):
                runtime.approve_outbox(
                    outbox_id,
                    approved_by="owner",
                    auto_resume=True,
                    wait=True,
                )
            runtime.run_chat = orig_run_chat  # type: ignore[method-assign]

            rec_after_fail = runtime.outbox.get(outbox_id)
            assert rec_after_fail is not None
            assert rec_after_fail.status is OutboxStatus.AWAITING_APPROVAL
            assert runtime._pending_call_path(outbox_id).exists()

            # 2. If pending payload is missing, approve_outbox fails BEFORE claiming PENDING!
            saved_bytes = runtime._pending_call_path(outbox_id).read_bytes()
            runtime._pending_call_path(outbox_id).unlink()
            with pytest.raises(DotsRuntimeError, match="pending call payload missing"):
                runtime.approve_outbox(
                    outbox_id,
                    approved_by="owner",
                    auto_resume=True,
                    wait=True,
                )
            assert runtime.outbox.get(outbox_id).status is OutboxStatus.AWAITING_APPROVAL
            runtime._pending_call_path(outbox_id).write_bytes(saved_bytes)

            # 3. Retrying approve_outbox now succeeds and deletes pending file only after tool executes!
            ok_res = runtime.approve_outbox(
                outbox_id,
                approved_by="owner",
                auto_resume=True,
                wait=True,
            )
            assert ok_res["resumed"]["result"]["status"] == "COMPLETED"
            assert len(executed) == 1
            assert not runtime._pending_call_path(outbox_id).exists()
        finally:
            runtime.close()


def test_pause_closes_running_session_preserves_progress_and_orders_same_second_sessions(
    tmp_path: Path,
) -> None:
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        mgr = MissionManager(store, blobs)
        mission = mgr.create_mission(objective="Multi-session handoff")

        # Session 1 finishes with ProgressArtifact at exact timestamp T
        ts = "2026-12-07T12:00:00Z"
        s1, _ = mgr.start_session(mission.mission_id, now_override=ts)
        art1 = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            completed_items=("collected requirements",),
            pending_items=("draft architecture",),
            verified_facts=("budget is $50k",),
            constraints_digest=mission.constraints.digest(),
        )
        mgr.record_handoff(
            s1.session_id,
            art1,
            target_status=RunState.PAUSED,
            turn_count=2,
            tokens_used_total=100,
            tainted=False,
            now_override=ts,
        )

        # Session 2 starts (RUNNING, no checkpoint) at SAME timestamp T, then user pauses!
        s2, _ = mgr.start_session(mission.mission_id, now_override=ts)
        mgr.pause_mission(mission.mission_id, actor="user", reason="lunch_break")

        s2_after = mgr.get_session(s2.session_id)
        assert s2_after is not None
        assert s2_after.status is RunState.PAUSED
        assert s2_after.progress_blob_sha256  # carried forward!

        # Session 3 resumes and inherits Session 1's completed items without data loss!
        s3, bundle3 = mgr.start_session(mission.mission_id, now_override=ts)
        assert bundle3.previous_progress is not None
        assert bundle3.previous_progress.completed_items == ("collected requirements",)
        assert bundle3.previous_progress.pending_items == ("draft architecture",)

        # Same-second sessions must always stay in strict insertion order!
        ordered_ids = [s.session_id for s in mgr.list_sessions(mission.mission_id)]
        assert ordered_ids == [s1.session_id, s2.session_id, s3.session_id]


def test_taint_clear_concurrency_display_sync_and_enforced_owner_checks(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setenv("DAEDALUS_ALICE_SECRET", "super-secret-alice-key-123456")
    with EventStore(tmp_path / "events.db") as store:
        identity = OwnerRegistry(store)
        identity.enroll(
            "alice",
            role=Role.OWNER,
            secret_env="DAEDALUS_ALICE_SECRET",
            display_name="Alice",
        )
        assert identity.enforced is True

        runtime = DotsRuntime(
            store=store,
            workspace_root=tmp_path / "ws",
            identity=identity,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            mission = runtime.create_mission(
                objective="Taint & owner checks",
                constraints=MissionConstraints(
                    allowed_tools=("fs_read",),
                    allowed_egress_domains=("docs.example.com",),
                    auto_approve_external_writes=False,
                ),
            )
            s1, _ = runtime.missions.start_session(mission.mission_id)
            runtime.missions.checkpoint_turn(s1.session_id, turn_count=1, tokens_delta=50, tainted=True)

            # Cannot clear taint while RUNNING!
            with pytest.raises(DotsRuntimeError, match="RUNNING"):
                runtime.clear_taint(mission.mission_id, actor="alice", reason="too early")

            runtime.pause_mission(mission.mission_id, actor="alice", reason="review")
            assert runtime.describe_mission(mission.mission_id)["tainted"] is True
            assert runtime.list_missions()[0]["tainted"] is True

            # Unregistered actor refused on clear_taint, loosening steer, confirm_memory, kill-switch off!
            with pytest.raises(OwnerNotRegistered):
                runtime.clear_taint(mission.mission_id, actor="mallory", reason="spoof")
            with pytest.raises(OwnerNotRegistered):
                runtime.steer_mission(
                    mission.mission_id,
                    actor="mallory",
                    instruction="loosen egress",
                    updated_constraints=MissionConstraints(
                        allowed_tools=("fs_read",),
                        allowed_egress_domains=("docs.example.com", "evil.example.com"),
                        auto_approve_external_writes=True,
                    ),
                )
            mem_out = runtime.memory.remember(
                layer=MemoryLayer.PROCEDURAL,
                content="Always verify before send",
                scope="global",
                actor="agent",
                tainted=False,
            )
            with pytest.raises(OwnerNotRegistered):
                runtime.confirm_memory(mem_out.record.memory_id, confirmed_by="mallory")

            runtime.set_kill_switch(active=True, actor="user", reason="panic")
            with pytest.raises(OwnerNotRegistered):
                runtime.set_kill_switch(active=False, actor="mallory", reason="spoof")

            # Registered owner alice succeeds & tainted flag clears cleanly across list + describe!
            runtime.clear_taint(mission.mission_id, actor="alice", reason="reviewed")
            assert runtime.describe_mission(mission.mission_id)["tainted"] is False
            assert runtime.list_missions()[0]["tainted"] is False
            confirmed = runtime.confirm_memory(mem_out.record.memory_id, confirmed_by="alice")
            assert confirmed.verified is True
            ks_off = runtime.set_kill_switch(active=False, actor="alice", reason="safe")
            assert ks_off["active"] is False
        finally:
            runtime.close()


def test_evidence_audit_heading_stack_short_table_separator_and_fences(tmp_path: Path) -> None:
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "m.md").write_text("# 评审\n\n## 支付\n上线完成。\n", encoding="utf-8")

    draft = """# 本周周报

## 核心产出

### 1. 支付网关
- 完成了支付网关灰度切流并验证无告警

| 模块 | 状态 |
| - | - |
| 订单服务 | 本周完成双活容灾切换 |

~~~markdown
## 结论
- 这段在波浪号代码块里，不应算作缺证据结论
~~~

行内代码 ```echo hi``` 不会误开关代码块状态：
- 这里依然在核心产出下，必须检测出缺证据
"""
    audit = audit_draft_evidence(tmp_path, "drafts/weekly.md", draft)
    uncited_texts = [u["text"] for u in audit["uncited_claims"]]
    assert any("支付网关灰度切流" in t for t in uncited_texts)
    assert any("双活容灾切换" in t for t in uncited_texts)
    assert any("必须检测出缺证据" in t for t in uncited_texts)
    assert not any("波浪号代码块" in t for t in uncited_texts)


def test_memory_dedup_no_taint_downgrade_auto_memory_precision_and_stage4_clamp(
    tmp_path: Path,
) -> None:
    # 1. Unconfirmed tainted dedup write must NEVER poison an existing clean memory.
    with EventStore(tmp_path / "mem.db") as store:
        mem = PersonalMemoryStore(store)
        clean = mem.remember(
            layer=MemoryLayer.EPISODIC,
            content="Q4 roadmap locked on Friday",
            scope="global",
            actor="user",
            tainted=False,
        )
        assert clean.record.tainted is False
        dup = mem.remember(
            layer=MemoryLayer.EPISODIC,
            content="Q4 roadmap locked on Friday",
            scope="global",
            actor="agent",
            tainted=True,
        )
        assert dup.deduplicated is True
        assert dup.record.tainted is False

    # 2. Descriptive bug reports must NOT trigger procedural preference extraction.
    assert classify_and_extract_candidates("这个开关默认是关闭的，而且线上接口一直报错") == []
    assert classify_and_extract_candidates("The cache always misses under burst traffic.") == []
    real = classify_and_extract_candidates("以后周报默认用结论先行，请始终保留风险段")
    assert any(c.layer is MemoryLayer.PROCEDURAL for c in real)

    # 3. ContextAssembler Stage 4 emergency-clamps a giant single-turn assistant payload!
    engine = ContextAssembler(
        ContextBudgetPolicy(max_input_tokens=1800, max_history_chars=40_000, max_history_messages=20)
    )
    huge_turn = WorkingTurnRecord(
        turn=1,
        thought="big reasoning",
        assistant_content="长思考内容 " * 3000,  # ~18,000 chars
        tool_observations=({"call_id": "c1", "tool_name": "fs_read", "ok": True, "output": "ok"},),
    )
    assembled = engine.assemble(
        system_prompt="You are Dae-Wings.",
        objective="Summarize",
        current_user_ask="Summarize file",
        current_task_content="Summarize file",
        prior_history=[],
        working_turns=[huge_turn],
        progress=ProgressArtifact(mission_id="m", session_id="s", constraints_digest="abc"),
        steering_directives=(),
        ledger=EvidenceLedger(),
    )
    assert assembled.compaction_stage == 4
    asst_msgs = [m.content for m in assembled.messages if m.role == "assistant"]
    assert len(asst_msgs) == 1
    assert len(asst_msgs[0]) <= 2600
    assert "emergency-clamped" in asst_msgs[0]
