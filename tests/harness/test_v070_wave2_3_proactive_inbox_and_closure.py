# ruff: noqa: RUF001
"""Wave 2.3 closure & C-end proactive product acceptance suite.

Validates every fix & capability requested from the Wave 2.2.1 deep audit:
1. Scheduled mission memory allowlist isolation + approval auto-resume inheritance.
2. Pre-dispatch workspace writer lock enforcement on Triggers (`tick`, `fire_webhook`, daemon).
3. Unified automatic/manual delivery grading + aggregate truncation (2 repos * 18 > 30) + patrol anomalies.
4. Reliable ShareInboxStore (`ShareItem` IDs, idempotent dedup, non-422 queuing & merged batch drain).
5. Zero-LLM `ProactiveActionEngine` (cross-day share recall, group-notice commitments & one-shot reminders,
   silent 0-action filter on pure Q&A, dismiss cooldown, restart continuation, `.ics` export).
6. Single-pass lightweight `get_mobile_status()` without duplicate radar mission aggregation.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    ToolResult,
    ToolSpec,
    TriggerKind,
)
from daedalus.harness.evidence import index_workspace_sources
from daedalus.harness.memory import register_memory_tools
from daedalus.harness.proactive_actions import extract_commitment_candidate
from daedalus.harness.proactive_sources import SourceStatus, harvest_proactive_evidence
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.triggers import TriggerPlan
from daedalus.harness.verifier import DeliveryGrade, VerificationStatus
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app


class _ScriptedModel:
    def __init__(self, responses: list[dict[str, Any]], *, delay_event: threading.Event | None = None) -> None:
        self._responses = list(responses)
        self._delay_event = delay_event
        self.calls = 0
        self.model = "fake-wave23"

    def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
        self.calls += 1
        if self._delay_event is not None and self.calls == 1:
            self._delay_event.wait(timeout=5.0)
        payload = (
            self._responses.pop(0)
            if self._responses
            else {"action": "final", "thought": "done", "answer": "整理完成"}
        )
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=20,
            completion_tokens=20,
        )


def _git_init_with_commits(repo: Path, count: int) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@dae-wings.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Dae Tester"], cwd=repo, check=True, capture_output=True)
    for i in range(count):
        (repo / "log.txt").write_text(f"commit {i}\n", encoding="utf-8")
        subprocess.run(["git", "add", "log.txt"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", f"feat: step {i}"], cwd=repo, check=True, capture_output=True)


def test_p0_1_scheduled_memory_allowlist_and_approval_resume_inheritance(tmp_path: Path) -> None:
    """Scheduled tasks cannot write cross-mission or blank-bypassed scopes, and keep `is_scheduled` after outbox resume."""
    ws = tmp_path / "ws_mem_allow"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            # 1. Tool-level allowlist & canonical whitespace normalization check
            reg = ToolRegistry()
            register_memory_tools(
                reg,
                rt.memory,
                default_scope="mission:m_target",
                allow_global_write=False,
                allowed_write_scopes=("mission:m_target",),
            )
            cross_res = reg.get("memory_save").handler(  # type: ignore[union-attr]
                {"content": "跨任务越权事实", "scope": "mission:m_other", "memory_key": "k1"}
            )
            assert cross_res.ok is False and "scheduled_memory_scope_denied" in cross_res.error

            # Whitespace-only scope normalizes to mission:m_target (NEVER global!)
            blank_res = reg.get("memory_save").handler(  # type: ignore[union-attr]
                {"content": "本任务内部笔记", "scope": "   ", "memory_key": "k2"}
            )
            assert blank_res.ok is True
            assert rt.memory.list_memories(scopes=("global",)) == []
            assert len(rt.memory.list_memories(scopes=("mission:m_target",))) == 1

            # If default_scope is global with allow_global_write=False, blank normalizes to global and is rejected
            reg_g = ToolRegistry()
            register_memory_tools(reg_g, rt.memory, default_scope="global", allow_global_write=False)
            blank_g = reg_g.get("memory_save").handler(  # type: ignore[union-attr]
                {"content": "不应进全局", "scope": "   "}
            )
            assert blank_g.ok is False and "scheduled_global_memory_write_denied" in blank_g.error

            # 2. Approval auto-resume inherits `is_scheduled=True` from auth_snapshot
            rt.register_tool_plugin(
                lambda r, _m: r.register(
                    ToolSpec(
                        name="ext_notify",
                        description="Send external notification.",
                        risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                        input_schema={
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"],
                        },
                    ),
                    lambda args: ToolResult(call_id="", tool_name="ext_notify", ok=True, output="sent"),
                )
            )
            model = _ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "need high-risk external notify",
                        "tool_calls": [
                            {"tool_name": "ext_notify", "arguments": {"text": "scheduled-approved"}}
                        ],
                    },
                    {
                        "action": "tool_calls",
                        "thought": "try cross-scope memory after resume",
                        "tool_calls": [
                            {
                                "tool_name": "memory_save",
                                "arguments": {"content": "恢复后越权写全局", "scope": "global", "memory_key": "p1"},
                            }
                        ],
                    },
                    {"action": "final", "thought": "done", "answer": "已完成审批后步骤"},
                ]
            )
            rt.set_model_factory(lambda: model)
            m = rt.create_mission(
                title="ScheduledResume",
                objective="run scheduled approval resume",
                constraints=MissionConstraints(
                    allowed_tools=("ext_notify", "memory_save", "memory_recall")
                ),
            )
            rt.run_chat(m.mission_id, message="我负责支付网关", actor="trigger:trg_sched", wait=True)
            pending = rt.list_approvals(mission_id=m.mission_id, status="AWAITING_APPROVAL")
            assert len(pending) == 1
            oid = pending[0]["outbox_id"]

            resumed = rt.approve_outbox(oid, approved_by="owner", auto_resume=True, wait=True)
            res_traces = resumed["resumed"]["result"]["traces"]
            # Resumed scheduled run must STILL forbid writing global memory & auto-memory maintenance
            mem_results = [
                tr
                for trace in res_traces
                for tr in trace["tool_results"]
                if tr["tool_name"] == "memory_save"
            ]
            assert mem_results and mem_results[0]["ok"] is False
            assert rt.memory.list_memories(scopes=("global",)) == []
        finally:
            rt.close()


def test_p0_2_standby_instance_pre_dispatch_writer_lock_blocks_tick_webhook_and_env(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Standby runtime without writer lock must never start daemon, consume webhook dedup_key, or insert trigger_runs."""
    ws = tmp_path / "ws_standby"
    ws.mkdir()
    monkeypatch.setenv("DAEDALUS_DOTS_TRIGGERS_ENABLED", "1")
    with EventStore(ws / "events.db") as store1, EventStore(ws / "events.db") as store2:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            model_factory=lambda: _ScriptedModel([]),
        )
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            assert rt1.has_workspace_writer_lock is True
            assert rt2.has_workspace_writer_lock is False
            assert rt2.triggers.is_running is False  # env=1 must NOT bypass writer ownership!

            m = rt1.create_mission(title="OwnedMission", objective="handle hook")
            wh = rt1.create_trigger(
                mission_id=m.mission_id,
                kind=TriggerKind.WEBHOOK,
                schedule_or_pattern="deploy",
                enabled=True,
            )
            cron_t = rt1.create_trigger(
                mission_id=m.mission_id,
                kind=TriggerKind.CRON,
                schedule_or_pattern="* * * * *",
                enabled=True,
            )

            # Standby instance tick() & fire_webhook() must NOT write dedup_key or trigger_runs
            assert rt2.triggers.tick() == []
            wh_dec = rt2.triggers.fire_webhook(wh["trigger_id"], payload={"k": "v"}, dedup_key="dk-1")
            assert wh_dec.fired is False
            assert wh_dec.reason == "workspace_not_owned"

            live_wh = rt1.triggers.get_trigger(wh["trigger_id"])
            assert live_wh is not None and live_wh.last_dedup_key == ""
            assert rt1.triggers.list_runs(trigger_id=wh["trigger_id"]) == []
            assert rt1.triggers.list_runs(trigger_id=cron_t["trigger_id"]) == []

            # Owner instance rt1 can still consume the exact same dedup_key cleanly
            owner_dec = rt1.triggers.fire_webhook(wh["trigger_id"], payload={"k": "v"}, dedup_key="dk-1")
            assert owner_dec.fired is True
            deadline = time.time() + 5.0
            while rt1.is_mission_busy(m.mission_id) and time.time() < deadline:
                time.sleep(0.05)
        finally:
            rt2.close()
            rt1.close()


def test_evidence_unification_aggregate_git_truncation_and_patrol_anomalies(tmp_path: Path) -> None:
    """Two repos * 18 commits (36 > 30) marks TRUNCATED; auto & manual verification share identical grading."""
    ws = tmp_path / "ws_ev_unify"
    ws.mkdir()
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    _git_init_with_commits(repo_a, 18)
    _git_init_with_commits(repo_b, 18)

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            rt.radar.add_source(kind="git_repo", label="RepoA", path=str(repo_a))
            rt.radar.add_source(kind="git_repo", label="RepoB", path=str(repo_b))
            m = rt.create_mission(title="WeeklyGit", objective="汇总 drafts/weekly.md 周报")
            plan = TriggerPlan(
                trigger_id="trg_weekly_git",
                template_id="weekly_report",
                data_sources=("git:week",),
                output_path="drafts/weekly.md",
            )
            pack = harvest_proactive_evidence(rt, mission_id=m.mission_id, plan=plan, local_date="2026-12-16")
            assert "git:week" in pack.truncated_sources
            git_res = next(r for r in pack.source_results if r.source == "git:week")
            assert git_res.status is SourceStatus.TRUNCATED
            assert git_res.collected_count == 36
            assert git_res.retained_count == 30

            # Write valid weekly report via real run_chat `fs_write` (creating real ProgressArtifact & turn write binding)
            m_ws = ws / "dots_missions" / m.mission_id
            idx = index_workspace_sources(m_ws, include_drafts=False)
            snap_entry = next(s for s in idx["sources"] if s["path"] == pack.snapshot_rel_path)
            report_body = (
                f"# 周报\n- 本周合并 RepoA 与 RepoB 共 36 条提交 [来源: {pack.snapshot_rel_path} @{snap_entry['short_hash']}]\n"
            )
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "write weekly draft",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {"path": "drafts/weekly.md", "content": report_body},
                                }
                            ],
                        },
                        {
                            "action": "final",
                            "thought": "done",
                            "answer": "周报已生成 drafts/weekly.md",
                            "completed_items": ["生成周报 drafts/weekly.md"],
                        },
                    ]
                )
            )
            chat_res = rt.run_chat(
                m.mission_id,
                message="整理本周周报到 drafts/weekly.md",
                wait=True,
                trigger_expected_output="drafts/weekly.md",
                trigger_template_id="weekly_report",
                trigger_checked_sources=pack.checked_sources,
                trigger_missing_sources=pack.required_missing_sources,
                trigger_failed_sources=pack.failed_sources,
                trigger_truncated_sources=pack.truncated_sources,
                trigger_detected_anomalies=pack.detected_anomalies,
            )
            assert chat_res["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert chat_res["delivery"]["verification_status"] == VerificationStatus.INCONCLUSIVE.value

            manual_report = rt.verifier.verify_mission(
                m.mission_id,
                expected_files=("drafts/weekly.md",),
            )
            assert manual_report.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert manual_report.status is VerificationStatus.INCONCLUSIVE

            # Hourly patrol with anomaly and NO file deliverable stays NEEDS_CONFIRMATION on manual verify too!
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [{"action": "final", "thought": "done", "answer": "巡检发现待签批异常"}]
                )
            )
            mp = rt.create_mission(title="PatrolAnom", objective="巡检异常")
            patrol_res = rt.run_chat(
                mp.mission_id,
                message="执行巡检",
                wait=True,
                trigger_template_id="hourly_patrol",
                trigger_checked_sources=("approvals:pending",),
                trigger_detected_anomalies=("待签批工具 ext_notify",),
            )
            assert patrol_res["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            manual_patrol = rt.verifier.verify_mission(mp.mission_id)
            assert manual_patrol.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value
        finally:
            rt.close()


def test_stage1_rapid_mobile_shares_queue_dedup_radar_and_merged_drain(tmp_path: Path) -> None:
    """Rapid 3 shares while 1st batch holds lock all return HTTP 201, get distinct radar IDs, dedup retries, and drain cleanly."""
    gate = threading.Event()
    ws = tmp_path / "ws_shares"
    settings = Settings(workspace=WorkspaceSettings(root=str(ws)))
    app = create_app(settings)

    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        model = _ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "read food share",
                    "tool_calls": [
                        {"tool_name": "fs_read", "arguments": {"path": "sources/chengdu_food.md"}}
                    ],
                },
                {"action": "final", "thought": "ok", "answer": "已整理成都美食攻略核心预算。"},
                {
                    "action": "tool_calls",
                    "thought": "read merged hotel & metro shares",
                    "tool_calls": [
                        {"tool_name": "fs_read", "arguments": {"path": "sources/chengdu_hotel.md"}},
                        {"tool_name": "fs_read", "arguments": {"path": "sources/chengdu_metro.md"}},
                    ],
                },
                {"action": "final", "thought": "ok", "answer": "已合并整理成都住宿攻略与成都交通攻略要点。"},
            ],
            delay_event=gate,
        )
        rt.set_model_factory(lambda: model)

        # Share #1 starts processing and pauses at `gate`
        r1 = client.post(
            "/api/dots/mobile/share",
            json={
                "title": "成都美食攻略",
                "text": "宽窄巷子与玉林路串串预算200元。",
                "filename": "chengdu_food.md",
                "source_app": "小红书",
                "client_share_id": "c-1",
            },
        )
        assert r1.status_code == 201
        d1 = r1.json()
        assert d1["saved"] is True and d1["deduplicated"] is False and d1["dispatched"] is True

        # Rapid Share #2 and #3 arrive while inbox mission is busy -> HTTP 201 queued (NO 422!)
        r2 = client.post(
            "/api/dots/mobile/share",
            json={
                "title": "成都住宿攻略",
                "text": "春熙路地铁口民宿对比每晚350元。",
                "filename": "chengdu_hotel.md",
                "source_app": "小红书",
                "client_share_id": "c-2",
            },
        )
        r3 = client.post(
            "/api/dots/mobile/share",
            json={
                "title": "成都交通攻略",
                "text": "天府机场地铁18号线直达市区指南。",
                "filename": "chengdu_metro.md",
                "source_app": "微信",
                "client_share_id": "c-3",
            },
        )
        assert r2.status_code == 201 and r3.status_code == 201
        d2, d3 = r2.json(), r3.json()
        assert d2["saved"] is True and d2["processing_status"] == "queued" and d2["dispatched"] is False
        assert d3["saved"] is True and d3["processing_status"] == "queued" and d3["dispatched"] is False
        assert len({d1["share_id"], d2["share_id"], d3["share_id"]}) == 3

        # Duplicate retry returns idempotent `deduplicated=True` without creating a 4th item
        r_dup = client.post(
            "/api/dots/mobile/share",
            json={"title": "成都住宿攻略", "text": "春熙路地铁口民宿对比每晚350元。", "source_app": "小红书", "client_share_id": "c-2"},
        )
        assert r_dup.status_code == 201
        assert r_dup.json()["deduplicated"] is True and r_dup.json()["share_id"] == d2["share_id"]

        # Radar kept 3 distinct share entries (ref_id = share_id, no collision!)
        radar = client.get("/api/dots/radar").json()["items"]
        share_radar_refs = {it["ref_id"] for it in radar if it["title"].startswith("[手机分享]")}
        assert {d1["share_id"], d2["share_id"], d3["share_id"]}.issubset(share_radar_refs)

        # Unblock gate -> batch 1 finishes and auto-drains batch 2 (#2 + #3 merged into ONE extra model call!)
        gate.set()
        deadline = time.time() + 6.0
        while time.time() < deadline:
            shares_list = client.get("/api/dots/shares").json()["shares"]
            if len(shares_list) == 3 and all(s["processing_status"] == "processed" for s in shares_list):
                break
            time.sleep(0.05)

        final_shares = client.get("/api/dots/shares").json()["shares"]
        assert len(final_shares) == 3
        assert all(s["processing_status"] == "processed" for s in final_shares)
        assert model.calls == 4  # 2 merged batches * (1 fs_read turn + 1 final turn)


def test_stage2_opportunities_cross_day_shares_commitments_cooldown_restart_and_mobile_single_scan(
    tmp_path: Path,
) -> None:
    """Tests zero-LLM opportunities, cross-day recall, quiet Q&A, cooldown, restart reminder, `.ics`, and 1x radar call."""
    ws = tmp_path / "ws_stage2"
    ws.mkdir()
    mem_ch = MemoryChannel()
    channels = ChannelDispatcher([mem_ch])
    ref_now = datetime(2026, 12, 16, 7, 50, 0, tzinfo=UTC)  # 2026-12-16 15:50 Asia/Shanghai (Wednesday)

    with EventStore(ws / "events.db") as store1:
        model1 = _ScriptedModel([])
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            channels=channels,
            model_factory=lambda: model1,
        )
        # Seed yesterday's share item into ShareInboxStore
        share_res = rt1.handle_mobile_share(
            title="成都两日行程与美食推荐",
            text="杜甫草堂、大熊猫基地与玉林路串串预算攻略。",
            source_app="小红书",
            auto_chat=False,
        )
        share_id = share_res["share_id"]

        # 1. Pure Q&A -> 0 opportunities & 0 model calls
        assert extract_commitment_candidate("Python 的列表和元组有什么区别？", now_dt=ref_now) is None
        quiet_ops = rt1.proactive.evaluate_opportunities(
            rt1,
            message="Python 的列表和元组有什么区别？",
            answer="列表可变，元组不可变。",
            now_dt=ref_now,
        )
        assert quiet_ops == []
        assert model1.calls == 0

        # 2. Cross-day topic -> `recall_shares` opportunity (zero LLM calls)
        recall_ops = rt1.proactive.evaluate_opportunities(
            rt1,
            message="帮我按预算排个成都两日行程",
            now_dt=ref_now + timedelta(days=1),
        )
        assert any(op["action_type"] == "recall_shares" for op in recall_ops)
        recall_op = next(op for op in recall_ops if op["action_type"] == "recall_shares")
        rec_out = rt1.proactive.accept_action(
            rt1,
            action_type="recall_shares",
            action_key=recall_op["action_key"],
            payload=recall_op["payload"],
        )
        assert rec_out["accepted"] is True and rec_out["shares"][0]["share_id"] == share_id
        assert rec_out["shares"][0]["used_count"] == 1
        assert model1.calls == 0

        # 3. Group notification -> reminder + checklist opportunity (zero LLM) -> accept & export `.ics`
        notice = "老师通知，周五下午四点前交报名表，需要身份证复印件和一寸照片，别忘了。"
        notice_ops = rt1.proactive.evaluate_opportunities(rt1, message=notice, now_dt=ref_now)
        types = [op["action_type"] for op in notice_ops]
        assert types == ["create_reminder", "create_checklist"]
        chk_op = notice_ops[1]
        assert chk_op["payload"]["checklist"] == ["身份证复印件", "一寸照片"]

        # Dismiss reminder first -> cooldown suppresses `create_reminder` on next evaluation
        rt1.proactive.dismiss_action(action_key=notice_ops[0]["action_key"], action_type="create_reminder", now_dt=ref_now)
        after_dismiss = rt1.proactive.evaluate_opportunities(rt1, message=notice, now_dt=ref_now + timedelta(hours=1))
        assert all(op["action_type"] != "create_reminder" for op in after_dismiss)

        # Accept checklist -> create commitment and schedule one-shot reminder explicitly for tomorrow
        chk_acc = rt1.proactive.accept_action(
            rt1,
            action_type="create_checklist",
            action_key=chk_op["action_key"],
            payload=chk_op["payload"],
        )
        cid = chk_acc["commitment"]["commitment_id"]
        due_rem = (ref_now + timedelta(hours=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        scheduled_cmt = rt1.proactive.schedule_reminder(cid, due_rem)
        assert scheduled_cmt.reminder_status == "scheduled"
        ics_body = rt1.proactive.render_ics(cid)
        assert "BEGIN:VCALENDAR" in ics_body and "BEGIN:VEVENT" in ics_body and scheduled_cmt.title in ics_body

        # 4. get_mobile_status invokes `_live_mission_radar_items` exactly ONCE
        call_count = 0
        orig_live = rt1._live_mission_radar_items

        def _counted_live(*, day_iso: str = "") -> list[dict[str, Any]]:
            nonlocal call_count
            call_count += 1
            return orig_live(day_iso=day_iso)

        rt1._live_mission_radar_items = _counted_live  # type: ignore[method-assign]
        mob = rt1.get_mobile_status()
        assert call_count == 1
        assert mob["pending_commitments_count"] == 1
        rt1.close()

    # 5. Restart runtime -> commitment & scheduled reminder persist, fire ONCE at due time, never refire
    with EventStore(ws / "events.db") as store2:
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            channels=channels,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            persisted = rt2.proactive.get_commitment(cid)
            assert persisted is not None and persisted.reminder_status == "scheduled"

            # Before due -> nothing fires
            before_decs = rt2.triggers.tick(now_iso=(ref_now + timedelta(hours=19)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            assert [d for d in before_decs if d.reason == "commitment_reminder_delivered"] == []

            # At due -> delivers ONCE via MemoryChannel
            at_due_decs = rt2.triggers.tick(now_iso=(ref_now + timedelta(hours=20, minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            fired = [d for d in at_due_decs if d.reason == "commitment_reminder_delivered"]
            assert len(fired) == 1 and fired[0].fired is True
            assert any("事项提醒" in m.title for m in mem_ch.messages)

            # Second tick -> never refires
            repeat_decs = rt2.triggers.tick(now_iso=(ref_now + timedelta(hours=21)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            assert [d for d in repeat_decs if d.reason == "commitment_reminder_delivered"] == []
            assert rt2.proactive.get_commitment(cid).reminder_status == "delivered"  # type: ignore[union-attr]
        finally:
            rt2.close()
