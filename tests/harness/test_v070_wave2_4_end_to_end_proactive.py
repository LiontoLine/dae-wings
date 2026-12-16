# ruff: noqa: RUF001
"""Wave 2.4 End-to-End Proactive Closure & Audit Verification Suite.

Validates every P0/P1 finding from the Wave 2.3 deep audit without mocking away real flows:
1. Auto-start TriggerDaemon on active one-shot reminders (NO manual `tick()` call) & across restart.
2. Delivery receipt FSM (`scheduled -> dispatching -> unavailable | retryable -> delivered | unknown`).
3. Preference confirmation inherits `DotsRuntime.confirm_memory` identity checks.
4. Share queue drain after normal chat, crash `processing -> queued` recovery, PAUSED guard,
   real file-read / title coverage verification (`needs_review` vs `processed`) & radar sync.
5. Same-title distinct-deadline isolation, Chinese time/negation/past/multi-event parser,
   accept idempotency (`idempotent_replay`), `"python"` recall vs quiet pure-QA filter,
   mission-scoped share dedup + `saved -> queued` promotion.
6. End-to-end HTTP Chatbox -> `proactive_opportunities` -> accept reminder -> `.ics` -> complete.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerNotRegistered, OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.identity import Role
from daedalus.harness.channels import ChannelDispatcher, DeliveryReceipt, MemoryChannel, NotificationMessage
from daedalus.harness.commitment_parser import (
    extract_commitment_candidate,
    extract_commitment_candidates,
)
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app


class _ScriptedModel:
    def __init__(self, responses: list[dict[str, Any]], *, gate: threading.Event | None = None) -> None:
        self._responses = list(responses)
        self._gate = gate
        self.calls = 0
        self.model = "fake-wave24"

    def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
        self.calls += 1
        if self._gate is not None and self.calls == 1:
            self._gate.wait(timeout=5.0)
        payload = (
            self._responses.pop(0)
            if self._responses
            else {"action": "final", "thought": "done", "answer": "整理完成"}
        )
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=15,
            completion_tokens=15,
        )


class _FlakyChannel:
    def __init__(self) -> None:
        self.name = "flaky_push"
        self.enabled = True
        self.fail_next = True
        self.delivered_titles: list[str] = []

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        if self.fail_next:
            self.fail_next = False
            return DeliveryReceipt(channel_name=self.name, ok=False, detail="transient_network_error")
        self.delivered_titles.append(message.title)
        return DeliveryReceipt(channel_name=self.name, ok=True, detail="delivered")


def test_p0_1_auto_start_background_reminder_and_restart_without_manual_tick(tmp_path: Path) -> None:
    """Creating a reminder with zero cron triggers auto-starts background scheduler & delivers after restart too."""
    ws = tmp_path / "ws_autostart"
    ws.mkdir()
    mem_ch = MemoryChannel()
    channels = ChannelDispatcher([mem_ch])

    # Part A: immediate auto-start on fresh workspace without any cron triggers
    with EventStore(ws / "events.db") as store1:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            channels=channels,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            assert rt1.triggers.is_running is False
            rt1.triggers.poll_interval_sec = 0.2
            due_soon = (datetime.now(UTC) + timedelta(seconds=0.3)).strftime("%Y-%m-%dT%H:%M:%SZ")
            res = rt1.accept_proactive_action(
                action_type="create_reminder",
                action_key="auto-start-1",
                payload={
                    "title": "自动触发交报名表",
                    "due_at": due_soon,
                    "reminder_at": due_soon,
                },
            )
            cid1 = res["commitment"]["commitment_id"]
            assert rt1.triggers.is_running is True

            deadline = time.time() + 4.0
            while time.time() < deadline:
                live = rt1.proactive.get_commitment(cid1)
                if live is not None and live.reminder_status == "delivered":
                    break
                time.sleep(0.05)

            final1 = rt1.proactive.get_commitment(cid1)
            assert final1 is not None and final1.reminder_status == "delivered"
            assert any("自动触发交报名表" in m.title for m in mem_ch.messages)
        finally:
            rt1.close()

    # Part B: create scheduled reminder, close before due, then restart -> scheduler auto-starts & fires!
    with EventStore(ws / "events.db") as store2:
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            channels=channels,
            model_factory=lambda: _ScriptedModel([]),
        )
        due_future = (datetime.now(UTC) + timedelta(seconds=0.6)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c2 = rt2.create_commitment(title="重启自动送达提醒", due_at=due_future, reminder_at=due_future)
        cid2 = c2["commitment_id"]
        rt2.close()

    with EventStore(ws / "events.db") as store3:
        rt3 = DotsRuntime(
            store=store3,
            workspace_root=ws,
            identity=OwnerRegistry(store3),
            channels=channels,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            assert rt3.triggers.is_running is True
            # Restart with short poll interval to observe real autonomous background delivery within test budget
            rt3.triggers.stop()
            rt3.triggers.poll_interval_sec = 0.2
            rt3.triggers.start()

            deadline = time.time() + 4.0
            while time.time() < deadline:
                live = rt3.proactive.get_commitment(cid2)
                if live is not None and live.reminder_status == "delivered":
                    break
                time.sleep(0.05)

            final2 = rt3.proactive.get_commitment(cid2)
            assert final2 is not None and final2.reminder_status == "delivered"
            assert any("重启自动送达提醒" in m.title for m in mem_ch.messages)
        finally:
            rt3.close()


def test_p0_2_reminder_delivery_fsm_unavailable_retryable_and_crash_unknown(tmp_path: Path) -> None:
    """Tests unavailable (no channel), retryable backoff -> delivered, and crash dispatching -> unknown recovery."""
    ws = tmp_path / "ws_rem_fsm"
    ws.mkdir()
    now_utc = datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC)
    due_iso = "2026-12-16T09:59:00Z"

    # 1. No enabled channels -> `unavailable` (NEVER `delivered`)
    with EventStore(ws / "events.db") as store_empty:
        rt_empty = DotsRuntime(
            store=store_empty,
            workspace_root=ws,
            identity=OwnerRegistry(store_empty),
            channels=ChannelDispatcher([]),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            m = rt_empty.create_mission(title="NoChanM", objective="check unavailable")
            c_unavail = rt_empty.proactive.create_commitment(
                title="无渠道测试提醒",
                due_at=due_iso,
                reminder_at=due_iso,
                mission_id=m.mission_id,
            )
            rt_empty.triggers.tick(now_iso="2026-12-16T10:00:00Z")
            after_unavail = rt_empty.proactive.get_commitment(c_unavail.commitment_id)
            assert after_unavail is not None and after_unavail.reminder_status == "unavailable"
            assert after_unavail.reminder_last_error == "no_enabled_channel"
            ev_types = [e.event_type for e in rt_empty.events.events_after(m.mission_id, after_seq=0)]
            assert "commitment_reminder_unavailable" in ev_types
        finally:
            rt_empty.close()

    # 2. Flaky channel -> retryable -> backoff retry -> delivered, plus crash dispatching -> unknown
    flaky = _FlakyChannel()
    with EventStore(ws / "events2.db") as store_flaky:
        rt_f = DotsRuntime(
            store=store_flaky,
            workspace_root=ws,
            identity=OwnerRegistry(store_flaky),
            channels=ChannelDispatcher([flaky]),  # type: ignore[list-item]
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            c_retry = rt_f.proactive.create_commitment(
                title="重传成功提醒",
                due_at=due_iso,
                reminder_at=due_iso,
            )
            rt_f.triggers.tick(now_iso="2026-12-16T10:00:00Z")
            mid_state = rt_f.proactive.get_commitment(c_retry.commitment_id)
            assert mid_state is not None
            assert mid_state.reminder_status == "retryable"
            assert mid_state.reminder_attempt_count == 1
            assert mid_state.reminder_next_retry_at != ""

            # Before backoff expires -> does not retry yet
            rt_f.triggers.tick(now_iso="2026-12-16T10:00:30Z")
            assert rt_f.proactive.get_commitment(c_retry.commitment_id).reminder_status == "retryable"  # type: ignore[union-attr]

            # Past backoff (60s) -> succeeds and transitions to `delivered`
            rt_f.triggers.tick(now_iso=(now_utc + timedelta(seconds=65)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            done_state = rt_f.proactive.get_commitment(c_retry.commitment_id)
            assert done_state is not None and done_state.reminder_status == "delivered"
            assert any("重传成功提醒" in t for t in flaky.delivered_titles)

            # Simulate crash leaving a commitment in `dispatching`
            c_crash = rt_f.proactive.create_commitment(title="崩溃恢复待核对", due_at=due_iso, reminder_at=due_iso)
            with store_flaky.transaction() as conn:
                conn.execute(
                    "UPDATE commitments SET reminder_status = 'dispatching' WHERE commitment_id = ?",
                    (c_crash.commitment_id,),
                )
        finally:
            rt_f.close()

    with EventStore(ws / "events2.db") as store_rec:
        rt_rec = DotsRuntime(
            store=store_rec,
            workspace_root=ws,
            identity=OwnerRegistry(store_rec),
            channels=ChannelDispatcher([flaky]),  # type: ignore[list-item]
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            recovered = rt_rec.proactive.get_commitment(c_crash.commitment_id)
            assert recovered is not None and recovered.reminder_status == "unknown"
        finally:
            rt_rec.close()


def test_p0_3_preference_confirm_enforces_runtime_owner_identity(tmp_path: Path) -> None:
    """accept_action('confirm_preference') must obey OwnerRegistry enforcement via DotsRuntime.confirm_memory."""
    ws = tmp_path / "ws_perm"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        identity = OwnerRegistry(store)
        identity.enroll("alice", role=Role.OWNER, display_name="Alice")
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=identity,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            prop = rt.memory.propose_preference(
                memory_key="pref.tone",
                content="周报先写结论再列明细",
                scope="global",
            )
            with pytest.raises(OwnerNotRegistered):
                rt.accept_proactive_action(
                    action_type="confirm_preference",
                    action_key="pref-unauth",
                    payload={"memory_id": prop.record.memory_id},
                    actor="unregistered_stranger",
                )
            still_unverified = rt.memory.list_memories(scopes=("global",), include_unverified=True)[0]
            assert still_unverified.verified is False

            ok_res = rt.accept_proactive_action(
                action_type="confirm_preference",
                action_key="pref-auth",
                payload={"memory_id": prop.record.memory_id},
                actor="alice",
            )
            assert ok_res["accepted"] is True and ok_res["memory"]["verified"] is True
        finally:
            rt.close()


def test_p0_4_and_p0_5_share_drain_after_normal_chat_crash_recovery_coverage_and_radar_sync(
    tmp_path: Path,
) -> None:
    """Tests queued share drain after normal chat, crash processing recovery, needs_review vs processed, and radar sync."""
    ws = tmp_path / "ws_share_closure"
    ws.mkdir()
    gate = threading.Event()

    with EventStore(ws / "events.db") as store1:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            model_factory=lambda: _ScriptedModel(
                [
                    {"action": "final", "thought": "chat done", "answer": "普通对话结束"},
                    {"action": "final", "thought": "blank", "answer": "整理完成"},  # No read & no title coverage!
                ],
                gate=gate,
            ),
        )
        try:
            # First create inbox mission & start a NORMAL chat holding it busy at `gate`
            inbox = rt1.create_mission(title="📱 手机分享收件箱", objective="收件箱")
            rt1.run_chat(inbox.mission_id, message="先聊聊普通事情", wait=False, actor="user")

            # Inbound share arrives while normal chat runs -> queued without 422!
            sh = rt1.handle_mobile_share(
                title="Rust 所有权入门指南",
                text="生命周期与借用检查详解。",
                source_app="微信",
                mission_id=inbox.mission_id,
                auto_chat=True,
            )
            sid = sh["share_id"]
            assert sh["saved"] is True and sh["processing_status"] == "queued"

            # Unblock normal chat -> `_on_bg_session_done` auto-drains share queue even though batch 1 was normal chat!
            gate.set()
            deadline = time.time() + 5.0
            while time.time() < deadline:
                cur = rt1.shares.get_shares_by_ids([sid])[0]
                if cur.processing_status != "queued" and cur.processing_status != "processing":
                    break
                time.sleep(0.05)

            # Because model merely replied "整理完成" with 0 file reads -> `needs_review` + radar `attention`!
            cur = rt1.shares.get_shares_by_ids([sid])[0]
            assert cur.processing_status == "needs_review"
            rad = rt1.radar.get_item(f"ingest:{sid}")
            assert rad is not None and rad["status"] == "attention"

            # Simulate crash recovery (`processing` share persisted in DB before shutdown)
            with store1.transaction() as conn:
                conn.execute(
                    "UPDATE share_items SET processing_status = 'processing' WHERE share_id = ?",
                    (sid,),
                )
        finally:
            rt1.close()

    # Restart -> recovers `processing -> queued` -> drains cleanly -> real `fs_read` sets `processed` + radar `completed`!
    with EventStore(ws / "events.db") as store2:
        share_rec = ShareProbeModel = _ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "actually read saved share file",
                    "tool_calls": [
                        {"tool_name": "fs_read", "arguments": {"path": sh["saved_file"]["path"]}}
                    ],
                },
                {
                    "action": "final",
                    "thought": "done",
                    "answer": "已阅读 Rust 所有权入门指南 并提炼重点。",
                },
            ]
        )
        del ShareProbeModel
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            model_factory=lambda: share_rec,
        )
        try:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                live_s = rt2.shares.get_shares_by_ids([sid])[0]
                if live_s.processing_status == "processed":
                    break
                time.sleep(0.05)

            done_s = rt2.shares.get_shares_by_ids([sid])[0]
            assert done_s.processing_status == "processed"
            rad2 = rt2.radar.get_item(f"ingest:{sid}")
            assert rad2 is not None and rad2["status"] == "completed"
        finally:
            rt2.close()


def test_p1_parsing_idempotency_mission_scoped_share_and_chatbox_e2e_lifecycle(tmp_path: Path) -> None:
    """Covers P1.1-P1.5 fixes + full HTTP Chatbox -> opportunity -> reminder -> `.ics` -> completed closure."""
    ref_now = datetime(2026, 12, 16, 7, 50, 0, tzinfo=UTC)  # Wed 2026-12-16 15:50 UTC+8
    # P1.2: Chinese ambiguous/minute/negation/past/multi-event parsing
    c_am = extract_commitment_candidate("明天上午交材料", now_dt=ref_now, timezone_name="Asia/Shanghai")
    assert c_am is not None and c_am["time_ambiguous"] is True and c_am["due_local_label"].endswith("09:00")

    c_min = extract_commitment_candidate("下周三下午三点十五分交实验报告", now_dt=ref_now, timezone_name="Asia/Shanghai")
    assert c_min is not None and c_min["time_ambiguous"] is False and c_min["due_local_label"].endswith("15:15")

    assert extract_commitment_candidate("周五不用交报名表了", now_dt=ref_now, timezone_name="Asia/Shanghai") is None
    assert extract_commitment_candidate("本周一交过材料了", now_dt=ref_now, timezone_name="Asia/Shanghai") is None

    multi = extract_commitment_candidates("明天和周五各有一次会议", now_dt=ref_now, timezone_name="Asia/Shanghai")
    assert len(multi) == 2 and multi[0]["due_at"] != multi[1]["due_at"]

    # End-to-end HTTP app lifecycle
    ws = tmp_path / "ws_e2e_http"
    settings = Settings(workspace=WorkspaceSettings(root=str(ws)))
    app = create_app(settings)

    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        rt.set_model_factory(
            lambda: _ScriptedModel(
                [{"action": "final", "thought": "done", "answer": "已帮你整理出明天交报名表的材料清单。"}]
            )
        )

        # P1.5: Share into Project A (`auto_chat=False`), same content into Project B is NOT swallowed;
        # re-sending to Project A with `auto_chat=True` upgrades `saved -> queued`!
        ma = rt.create_mission(title="ProjectA", objective="A")
        mb = rt.create_mission(title="ProjectB", objective="B")
        s_a = rt.handle_mobile_share(
            title="Python 异步并发笔记",
            text="asyncio task group 与 cancel scope 总结。",
            mission_id=ma.mission_id,
            auto_chat=False,
        )
        s_b = rt.handle_mobile_share(
            title="Python 异步并发笔记",
            text="asyncio task group 与 cancel scope 总结。",
            mission_id=mb.mission_id,
            auto_chat=False,
        )
        assert s_a["share_id"] != s_b["share_id"]
        assert s_a["processing_status"] == "saved"
        s_a_promoted = rt.handle_mobile_share(
            title="Python 异步并发笔记",
            text="asyncio task group 与 cancel scope 总结。",
            mission_id=ma.mission_id,
            auto_chat=True,
        )
        assert s_a_promoted["deduplicated"] is True and s_a_promoted["share_id"] == s_a["share_id"]
        assert s_a_promoted["dispatched"] is True
        deadline = time.time() + 4.0
        while time.time() < deadline:
            cur_sa = rt.shares.get_shares_by_ids([s_a["share_id"]])[0]
            if cur_sa.processing_status not in {"saved", "queued", "processing"}:
                break
            time.sleep(0.05)

        # P1.4: Pure Q&A still gets 0 opportunities, while explicit recall finds saved Python note!
        pure_qa_ops = client.get(
            "/api/dots/proactive/opportunities",
            params={"message": "Python 的列表和元组有什么区别？"},
        ).json()["opportunities"]
        assert pure_qa_ops == []

        py_ops = rt.proactive.evaluate_opportunities(rt, message="找回我之前收藏的 python 异步攻略")
        assert any(op["action_type"] == "recall_shares" for op in py_ops)
        recall_op = next(op for op in py_ops if op["action_type"] == "recall_shares")

        # P1.3: Accepting the exact same action_key twice replays idempotently without bumping used_count twice
        first_rec = rt.accept_proactive_action(
            action_type="recall_shares",
            action_key=recall_op["action_key"],
            payload=recall_op["payload"],
        )
        second_rec = rt.accept_proactive_action(
            action_type="recall_shares",
            action_key=recall_op["action_key"],
            payload=recall_op["payload"],
        )
        assert first_rec["shares"][0]["used_count"] == 1
        assert second_rec.get("idempotent_replay") is True
        assert rt.shares.get_shares_by_ids([s_a["share_id"]])[0].used_count == 1

        # P1.1: Two commitments with same title but DIFFERENT deadlines stay distinct
        r_fri = rt.accept_proactive_action(
            action_type="create_reminder",
            action_key="k-fri",
            payload={"title": "提交报名表", "due_at": "2026-12-18T08:00:00Z", "reminder_at": "2026-12-17T08:00:00Z"},
        )
        r_wed = rt.accept_proactive_action(
            action_type="create_reminder",
            action_key="k-wed",
            payload={"title": "提交报名表", "due_at": "2026-12-23T08:00:00Z", "reminder_at": "2026-12-22T08:00:00Z"},
        )
        assert r_fri["commitment"]["commitment_id"] != r_wed["commitment"]["commitment_id"]

        # Full Chatbox HTTP flow: group notification -> chat response & event stream carry `proactive_opportunities`
        m_chat = client.post("/api/dots/missions", json={"objective": "处理班级群通知"}).json()["mission"]
        chat_res = client.post(
            f"/api/dots/missions/{m_chat['mission_id']}/chat",
            json={
                "message": "老师通知，下周四下午四点前交实验登记表，需要学生证和一寸照片。",
                "wait": True,
            },
        )
        assert chat_res.status_code == 200
        ops = chat_res.json().get("opportunities") or []
        assert ops and ops[0]["action_type"] == "create_reminder"
        assert ops[1]["action_type"] == "create_checklist"

        # Accept reminder -> export `.ics` -> mark completed (cancels active reminder!)
        acc = client.post(
            "/api/dots/proactive/actions/accept",
            json={
                "action_type": ops[0]["action_type"],
                "action_key": ops[0]["action_key"],
                "payload": ops[0]["payload"],
                "actor": "owner",
            },
        )
        assert acc.status_code == 200
        cmt_id = acc.json()["commitment"]["commitment_id"]
        assert acc.json()["commitment"]["reminder_status"] == "scheduled"

        ics_res = client.get(f"/api/dots/commitments/{cmt_id}/ics")
        assert ics_res.status_code == 200 and "text/calendar" in ics_res.headers["content-type"]
        assert "BEGIN:VEVENT" in ics_res.text

        done_res = client.patch(
            f"/api/dots/commitments/{cmt_id}",
            json={"status": "completed"},
        )
        assert done_res.status_code == 200
        assert done_res.json()["commitment"]["status"] == "completed"
        assert done_res.json()["commitment"]["reminder_status"] == "cancelled"
