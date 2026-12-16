# ruff: noqa: RUF001
"""Wave 2.2.1 regression suite covering security boundaries, global memory isolation,
manual/auto verification parity, pause-lifecycle cleanup, writer-lock exclusivity,
CRLF cross-platform hashes, and truncated patrol honesty.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from daedalus.application.identity import OwnerRegistry
from daedalus.domain.fsm import RunState
from daedalus.harness.contracts import MissionConstraints, TriggerKind
from daedalus.harness.evidence import audit_draft_evidence, index_workspace_sources, sha256_text, short_hash
from daedalus.harness.handoff import HandoffError
from daedalus.harness.proactive_sources import SourceStatus, harvest_proactive_evidence
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError
from daedalus.harness.triggers import TriggerPlan
from daedalus.harness.verifier import DeliveryGrade, VerificationStatus
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message


class _ScriptedModel:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.model = "fake-hardening"

    def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
        payload = self._responses.pop(0)
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=20,
            completion_tokens=20,
        )


def test_boundary_denied_paths_and_scheduled_global_memory_isolation(tmp_path: Path) -> None:
    """Proactive scanner skips ALWAYS_DENIED_PATHS; scheduled runs cannot write global memory."""
    ws = tmp_path / "ws_sec"
    ws.mkdir()
    (ws / "sources").mkdir()
    (ws / "sources" / "ok-note.md").write_text("# Valid\n- safe fact\n", encoding="utf-8")
    # `.txt`/`.md` files that pass extension filtering MUST still be blocked by ALWAYS_DENIED_PATHS (`**/id_rsa*`, `**/id_ed25519*`, `**/.ssh/**`, `**/.env`, `**/*.pem`, `**/*.key`).
    (ws / "sources" / "id_rsa.txt").write_text("PRIVATE KEY DATA\n", encoding="utf-8")
    (ws / "sources" / "id_ed25519.md").write_text("ED25519 PRIVATE\n", encoding="utf-8")
    (ws / "sources" / ".env").write_text("SECRET_TOKEN=dot_env_secret\n", encoding="utf-8")
    (ws / "sources" / "config.env").write_text("API_KEY=config_env_secret\n", encoding="utf-8")
    (ws / "sources" / "server.pem").write_text("PEM_DATA\n", encoding="utf-8")
    (ws / "sources" / ".ssh").mkdir()
    (ws / "sources" / ".ssh" / "config.txt").write_text("Host prod\n", encoding="utf-8")

    with EventStore(ws / "events.db") as store:
        scripted: list[dict[str, Any]] = [
            {
                "action": "tool_calls",
                "thought": "attempt global write, global preference, and mission-scoped write",
                "tool_calls": [
                    {
                        "tool_name": "memory_save",
                        "arguments": {"content": "我喜欢喝美式", "scope": "global"},
                    },
                    {
                        "tool_name": "memory_save",
                        "arguments": {"content": "本次周报已汇总"},
                    },
                    {
                        "tool_name": "memory_propose_preference",
                        "arguments": {"memory_key": "pref.global", "content": "全局偏好", "scope": "global"},
                    },
                ],
            },
            {"action": "final", "thought": "done", "answer": "已执行记忆工具测试。"},
        ]
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(scripted),
        )
        try:
            trg = rt.create_trigger(mission_id="auto", template_id="weekly_report", enabled=False)
            auto_mission = rt.missions.get_mission(trg["mission_id"])
            assert auto_mission is not None
            assert "memory_save" not in auto_mission.constraints.allowed_tools
            assert "memory_propose_preference" not in auto_mission.constraints.allowed_tools

            plan = rt.triggers.get_plan(trg["trigger_id"])
            pack = harvest_proactive_evidence(rt, mission_id=trg["mission_id"], plan=plan, local_date="2026-12-12")
            assert "ok-note.md" in pack.rendered_context
            for denied in ("id_rsa.txt", "id_ed25519.md", "config.env", "server.pem", ".env", "Host prod", "dot_env_secret"):
                assert denied not in pack.rendered_context

            m_tools = rt.create_mission(
                title="ScheduledMemIsolation",
                objective="test isolation",
                constraints=MissionConstraints(
                    allowed_tools=("memory_save", "memory_propose_preference", "memory_recall")
                ),
            )
            res = rt.run_chat(m_tools.mission_id, message="run", actor="trigger:trg_x", wait=True)
            tool_results = res["result"]["traces"][0]["tool_results"]
            assert tool_results[0]["ok"] is False and "scheduled_global_memory_write_denied" in tool_results[0]["error"]
            assert tool_results[1]["ok"] is True
            assert tool_results[2]["ok"] is False
            assert rt.memory.list_memories(scopes=("global",), include_unverified=True) == []
            assert len(rt.memory.list_memories(scopes=(f"mission:{m_tools.mission_id}",), include_unverified=True)) == 1

            # Direct registry check on memory_propose_preference when allow_global_write=False
            from daedalus.harness.memory import register_memory_tools
            from daedalus.harness.tools.registry import ToolRegistry

            reg = ToolRegistry()
            register_memory_tools(
                reg,
                rt.memory,
                default_scope=f"mission:{m_tools.mission_id}",
                allow_global_write=False,
            )
            reg_tool = reg.get("memory_propose_preference")
            assert reg_tool is not None
            prop_res = reg_tool.handler({"memory_key": "pref.global", "content": "全局偏好", "scope": "global"})
            assert prop_res.ok is False and "scheduled_global_memory_write_denied" in prop_res.error
        finally:
            rt.close()


def test_manual_verify_mission_refuses_upgrade_when_required_source_missing(tmp_path: Path) -> None:
    """Manual verify_mission() shares required_missing_sources & NEVER upgrades NEEDS_CONFIRMATION to VERIFIED."""
    ws = tmp_path / "ws_manual_parity"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        responses: list[dict[str, Any]] = []
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(responses),
        )
        try:
            trg = rt.create_trigger(mission_id="auto", template_id="weekly_report", timezone="Asia/Shanghai")
            mid = trg["mission_id"]
            notes = "# 会议纪要\n- 本周完成网关限流压测。\n"
            rt.ingest_sources(mid, [{"name": "notes.md", "content": notes}], actor="owner")
            nh = short_hash(sha256_text(notes))
            out_rel = "drafts/weekly/weekly-report-2026-12-18.md"
            responses.extend(
                [
                    {
                        "action": "tool_calls",
                        "thought": "write cited report",
                        "tool_calls": [
                            {
                                "tool_name": "fs_write",
                                "arguments": {
                                    "path": out_rel,
                                    "content": f"# 周报\n- 本周完成网关限流压测 [来源: sources/notes.md @{nh}]\n",
                                },
                            }
                        ],
                    },
                    {"action": "final", "thought": "done", "answer": f"已写入 `{out_rel}`。"},
                ]
            )
            rt.triggers.tick(now_iso="2026-12-18T09:00:00Z")
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                runs = rt.triggers.list_runs(trigger_id=trg["trigger_id"])
                if runs and runs[0].status != "DISPATCHED":
                    break
                time.sleep(0.03)
            manual = rt.verifier.verify_mission(mid, auto_pause_on_drift=False)
            assert manual.status is VerificationStatus.INCONCLUSIVE
            assert manual.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value
        finally:
            rt.close()


def test_user_pause_then_manual_resume_and_complete_allows_next_scheduled_run(tmp_path: Path) -> None:
    """Historical MissionPaused MUST NOT poison subsequent scheduled runs after user resumes & completes."""
    ws = tmp_path / "ws_pause_resume"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        responses: list[dict[str, Any]] = [
            {"action": "final", "thought": "resume", "answer": "手动继续完成，一切正常。"},
            {"action": "final", "thought": "next", "answer": "周期巡检完成，一切正常。"},
        ]
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(responses),
        )
        try:
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="hourly_patrol",
                min_interval_sec=30,
                timezone="Asia/Shanghai",
            )
            mid = trg["mission_id"]
            tid = trg["trigger_id"]
            # User pauses then manually resumes & completes
            rt.pause_mission(mid, actor="owner", reason="paused_by_owner")
            assert rt.missions.pause_block_reason(mid) == "mission_paused_by_user"
            rt.run_chat(mid, message="现在继续完成", actor="user", wait=True)
            assert rt.missions.get_mission(mid).status is RunState.COMPLETED
            assert rt.missions.pause_block_reason(mid) == ""

            # Next scheduled slot fires normally without hitting historical MissionPaused!
            dec = rt.triggers.tick(now_iso="2026-12-12T04:00:00Z")
            assert any(d.trigger_id == tid and d.fired for d in dec)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                runs = rt.triggers.list_runs(trigger_id=tid)
                if runs and runs[0].status == "SUCCEEDED":
                    break
                time.sleep(0.03)
            runs = rt.triggers.list_runs(trigger_id=tid)
            assert runs and runs[0].status == "SUCCEEDED"
        finally:
            rt.close()


def test_standby_instance_run_chat_refused_and_fallback_reconcile_guards_rowcount(tmp_path: Path) -> None:
    """Standby runtime refuses run_chat(); reconcile excludes live missions and emits no event on 0-row update."""
    ws = tmp_path / "ws_ownership"
    ws.mkdir()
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
            m = rt1.create_mission(title="ActiveM", objective="check lock")
            ses, _ = rt1.missions.start_session(m.mission_id, actor="user")
            with pytest.raises(DotsRuntimeError, match="writer|concurrent"):
                rt2.run_chat(m.mission_id, message="hi", wait=True)

            # Reconcile excluding m.mission_id leaves RUNNING mission & session untouched
            rec = rt1.missions.reconcile_orphaned_running_missions(exclude_mission_ids={m.mission_id})
            assert rec == []
            assert rt1.missions.get_mission(m.mission_id).status is RunState.RUNNING

            # Race simulation: while reconcile tries to recover `m`, another caller pauses it first
            # so the fallback UPDATE hits cur.rowcount == 0 and must NOT append a spurious MissionPaused event.
            orig_recover = rt1.missions.recover_crashed_session

            def _raced_recover(mid_arg: str, **_kw: Any) -> Any:
                if mid_arg == m.mission_id:
                    with store1.transaction() as conn:
                        conn.execute(
                            "UPDATE missions SET status = 'PAUSED', active_session_id = '' WHERE mission_id = ?",
                            (m.mission_id,),
                        )
                    raise HandoffError("simulated concurrent pause")
                return orig_recover(mid_arg, **_kw)

            rt1.missions.recover_crashed_session = _raced_recover  # type: ignore[method-assign]
            events_before = len(store1.events_for(f"mission:{m.mission_id}"))
            reconciled = rt1.missions.reconcile_orphaned_running_missions()
            assert reconciled == []
            assert len(store1.events_for(f"mission:{m.mission_id}")) == events_before
            assert ses.session_id
        finally:
            rt2.close()
            rt1.close()


def test_crlf_cross_platform_hash_parity_across_harvest_index_and_audit(tmp_path: Path) -> None:
    """CRLF files produce identical hashes across proactive_sources, index_workspace_sources, and audit_draft_evidence."""
    ws = tmp_path / "ws_crlf"
    ws.mkdir()
    (ws / "sources").mkdir()
    (ws / "drafts").mkdir()
    crlf_bytes = b"# Win Notes\r\n\r\n- Windows CRLF metric improved 15%.\r\n"
    (ws / "sources" / "win-notes.md").write_bytes(crlf_bytes)

    idx = index_workspace_sources(ws, include_drafts=False)
    idx_hash = idx["sources"][0]["short_hash"]

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store), model_factory=lambda: None)  # type: ignore[return-value]
        try:
            m = rt.create_mission(title="CRLF", objective="test")
            plan = TriggerPlan(
                trigger_id="trg_crlf",
                template_id="custom",
                data_sources=("workspace:sources/",),
            )
            pack = harvest_proactive_evidence(rt, mission_id=m.mission_id, plan=plan, local_date="2026-12-12")
            assert f"`sources/win-notes.md` @{idx_hash}" in pack.rendered_context
            aud = audit_draft_evidence(
                ws,
                "drafts/out.md",
                f"# Out\n- Windows CRLF metric improved 15% [来源: sources/win-notes.md @{idx_hash}]\n",
            )
            assert aud["broken_citations"] == []
            assert aud["stale_citations"] == []
            assert aud["cited_claims"] == 1
        finally:
            rt.close()


def test_truncated_patrol_and_old_blocked_mission_status_filter(tmp_path: Path) -> None:
    """TRUNCATED patrol never returns VERIFIED; old blocked mission still found past 30 newer completed ones."""
    ws = tmp_path / "ws_trunc"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        responses = [{"action": "final", "thought": "done", "answer": "巡检完成"}]
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(responses),
        )
        try:
            # Create 1 old PAUSED mission (3 days ago relative to UTC now) + 35 newer COMPLETED missions
            now_utc = datetime.now(UTC)
            old_ts = (now_utc - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
            old_blocked = rt.create_mission(title="OldBlocked", objective="old blocker")
            rt.missions.pause_mission(old_blocked.mission_id, actor="owner", reason="paused_by_owner")
            with store.transaction() as conn:
                conn.execute(
                    "UPDATE missions SET created_at = ?, updated_at = ? WHERE mission_id = ?",
                    (old_ts, old_ts, old_blocked.mission_id),
                )
            for idx in range(35):
                cm = rt.create_mission(title=f"Completed_{idx}", objective="done")
                s, _ = rt.missions.start_session(cm.mission_id, actor="user")
                newer_ts = (now_utc - timedelta(minutes=35 - idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with store.transaction() as conn:
                    conn.execute(
                        "UPDATE missions SET status = 'COMPLETED', updated_at = ? WHERE mission_id = ?",
                        (newer_ts, cm.mission_id),
                    )
                    conn.execute(
                        "UPDATE sessions SET status = 'COMPLETED' WHERE session_id = ?",
                        (s.session_id,),
                    )

            trg = rt.create_trigger(mission_id="auto", template_id="hourly_patrol", enabled=False)
            plan = rt.triggers.get_plan(trg["trigger_id"])
            pack_old = harvest_proactive_evidence(rt, mission_id=trg["mission_id"], plan=plan, local_date=now_utc.strftime("%Y-%m-%d"))
            assert any("OldBlocked" in a for a in pack_old.detected_anomalies)

            # Create >50 PAUSED missions (triggers SourceStatus.TRUNCATED on missions:active)
            for idx in range(52):
                pm = rt.create_mission(title=f"Paused_{idx}", objective="paused")
                rt.missions.pause_mission(pm.mission_id, actor="owner", reason="paused_by_owner")

            pack_trunc = harvest_proactive_evidence(rt, mission_id=trg["mission_id"], plan=plan, local_date="2026-12-12")
            assert "missions:active" in pack_trunc.truncated_sources

            # Even if anomalies list were empty while truncated_sources is non-empty, verifier MUST NOT claim VERIFIED
            assess = rt.verifier.evaluate_session_delivery(
                trg["mission_id"],
                session_id="sess_trunc",
                session_status=RunState.COMPLETED,
                answer="巡检完成",
                template_id="hourly_patrol",
                checked_sources=("radar:today", "approvals:pending", "missions:active"),
                truncated_sources=("missions:active",),
                detected_anomalies=(),
            )
            assert assess.grade is DeliveryGrade.NEEDS_CONFIRMATION
            assert assess.verification_status is VerificationStatus.INCONCLUSIVE
            assert "missions:active" in assess.truncated_sources
        finally:
            rt.close()
