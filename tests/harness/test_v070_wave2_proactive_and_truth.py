# ruff: noqa: RUF001
"""P2 (Active Task Plans, Local Timezone, Receipts, Async Backoff) &
P3 (6-Level Graded Delivery Truthfulness, Chinese/Space Paths, Radar Status) invariant tests.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel
from daedalus.harness.contracts import MissionConstraints, TriggerKind
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.handoff import MissionManager
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.triggers import TriggerDaemon
from daedalus.harness.verifier import (
    DeliveryGrade,
    PeriodicVerifier,
    VerificationStatus,
    extract_claimed_file_paths,
)
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- P2-1
def test_p2_1_local_timezone_cron_scheduling_asia_shanghai(tmp_path: Path) -> None:
    """Asia/Shanghai morning brief (09:00) & weekly report (Fri 17:00) fire on local time, not UTC."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        fired: list[tuple[str, str]] = []
        daemon = TriggerDaemon(
            store=store,
            missions=missions,
            workspace_root=tmp_path,
            on_fire=lambda trg, dedup, _p: fired.append((trg.trigger_id, dedup)),
            timezone="Asia/Shanghai",
        )
        m1 = missions.create_mission(title="Morning", objective="Daily brief")
        m2 = missions.create_mission(title="Weekly", objective="Weekly report")

        t_morning = daemon.register_trigger(
            mission_id=m1.mission_id,
            template_id="morning_brief",
            timezone="Asia/Shanghai",
        )
        t_weekly = daemon.register_trigger(
            mission_id=m2.mission_id,
            template_id="weekly_report",
            timezone="Asia/Shanghai",
        )

        # Friday 2026-12-11 09:00 Beijing time == 01:00 UTC -> morning brief fires!
        daemon.tick(now_iso="2026-12-11T01:00:00Z")
        assert [tid for tid, _ in fired] == [t_morning.trigger_id]

        # Friday 2026-12-11 17:00 Beijing time == 09:00 UTC -> weekly report fires, NOT morning brief!
        fired.clear()
        daemon.tick(now_iso="2026-12-11T09:00:00Z")
        assert [tid for tid, _ in fired] == [t_weekly.trigger_id]

        # Saturday 2026-12-12 01:00 Beijing time == Friday 17:00 UTC -> NOTHING fires!
        fired.clear()
        daemon.tick(now_iso="2026-12-11T17:00:00Z")
        assert fired == []


# --------------------------------------------------------------------------- P2-2
def test_p2_2_dedicated_mission_plan_persistence_autostart_and_restart_survival(
    tmp_path: Path,
) -> None:
    """Creating a template trigger isolates its own mission, persists task plan, and auto-starts daemon."""
    ws = tmp_path / "ws_p2"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))
    with TestClient(app) as client:
        # Existing unrelated user chat mission must NOT be hijacked by weekly report!
        unrelated = client.post(
            "/api/dots/missions",
            json={"title": "重构支付接口", "objective": "优化支付网关延迟"},
        ).json()["mission"]

        # Create weekly_report + hourly_patrol via HTTP with mission_id="auto"
        r_weekly = client.post(
            "/api/dots/triggers",
            json={
                "mission_id": "auto",
                "template_id": "weekly_report",
                "timezone": "Asia/Shanghai",
            },
        )
        assert r_weekly.status_code == 201
        w_body = r_weekly.json()
        assert w_body["daemon_running"] is True
        w_trg = w_body["trigger"]
        assert w_trg["mission_id"] != unrelated["mission_id"]
        assert w_trg["plan"]["output_path"] == "drafts/weekly/weekly-report-{date}.md"
        assert w_trg["plan"]["task_goal"]

        r_hourly = client.post(
            "/api/dots/triggers",
            json={"mission_id": "auto", "template_id": "hourly_patrol"},
        )
        assert r_hourly.status_code == 201
        assert r_hourly.json()["trigger"]["max_fires_per_day"] == 24
        assert r_hourly.json()["trigger"]["plan"]["notify_mode"] == "attention_only"

    # Simulate restart: brand-new app on same workspace MUST auto-start daemon because enabled plans exist!
    app2 = create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))
    with TestClient(app2) as client2:
        listed = client2.get("/api/dots/triggers").json()
        assert listed["daemon_running"] is True
        assert len(listed["triggers"]) == 2
        assert any(t["plan"]["template_id"] == "weekly_report" for t in listed["triggers"])


# --------------------------------------------------------------------------- P2-3
def test_p2_3_async_trigger_receipts_failure_rollback_persistent_backoff_and_low_noise(
    tmp_path: Path,
) -> None:
    """Async model failure rolls back fires_today & persists backoff across restarts; attention_only stays quiet."""
    ws = tmp_path / "ws_p2_async"
    ws.mkdir()
    store = EventStore(ws / "events.db")
    try:
        mem_ch = MemoryChannel(name="desktop")
        channels = ChannelDispatcher(channels=(mem_ch,))
        prompts_seen: list[str] = []
        fail_mode = {"fail": True}

        class _TriggerModel:
            model = "fake-trigger-model"

            def complete(self, messages: list[Message], **_kwargs: Any) -> Completion:
                prompts_seen.append(messages[-1].content)
                if fail_mode["fail"]:
                    raise RuntimeError("upstream_quota_exhausted")
                return Completion(
                    text=json.dumps(
                        {
                            "action": "final",
                            "thought": "all clear",
                            "answer": "巡检完成，一切正常，无异常事项。",
                        }
                    ),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _TriggerModel(),
            channels=channels,
        )
        try:
            # 1. Register hourly_patrol (attention_only) with short min_interval_sec for deterministic test
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="hourly_patrol",
                min_interval_sec=30,
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            # Fire while model fails asynchronously
            decisions = rt.triggers.tick(now_iso="2026-12-11T02:00:00Z")
            assert len(decisions) == 1 and decisions[0].fired is True
            # Wait for background worker to settle failure receipt
            deadline = time.monotonic() + 5.0
            runs = []
            while time.monotonic() < deadline:
                runs = rt.triggers.list_runs(trigger_id=tid)
                if runs and runs[0].status == "FAILED":
                    break
                time.sleep(0.05)
            assert runs and runs[0].status == "FAILED"
            assert "upstream_quota_exhausted" in runs[0].error
            # Prompt MUST carry structured business goal, not bare timestamp
            assert any("检查受管任务阻塞项" in p for p in prompts_seen)
            # Failed run MUST roll back fires_today to 0!
            refreshed = rt.triggers.get_trigger(tid)
            assert refreshed is not None and refreshed.fires_today == 0
        finally:
            rt.close()

        # 2. Restart fresh TriggerDaemon on same DB -> persistent failure backoff STILL blocks premature retry!
        daemon2 = TriggerDaemon(
            store=store,
            missions=MissionManager(store, ContentAddressedBlobStore(ws / "blobs")),
            workspace_root=ws,
            on_fire=lambda *_a: None,
            timezone="Asia/Shanghai",
        )
        # 10s after failure (< 30 * 2^1 = 60s backoff) -> blocked with backoff_cooling!
        blocked_dec = daemon2._attempt_fire(
            daemon2.get_trigger(tid),
            dedup_key="interval:next_attempt",
            event_payload={},
            now_dt=daemon2._last_failure_at[tid] + __import__("datetime").timedelta(seconds=10),
        )
        assert not blocked_dec.fired and blocked_dec.reason == "backoff_cooling"

        # 3. Now let model succeed on hourly_patrol (attention_only) -> SUCCEEDED receipt & ZERO noisy popups!
        fail_mode["fail"] = False
        mem_ch.messages.clear()
        rt2 = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _TriggerModel(),
            channels=channels,
        )
        try:
            # Fire well past backoff window (+2 hours past wall-clock failure)
            future_iso = (
                __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                + __import__("datetime").timedelta(hours=2)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            rt2.triggers.tick(now_iso=future_iso)
            deadline = time.monotonic() + 5.0
            latest = None
            while time.monotonic() < deadline:
                cur_runs = rt2.triggers.list_runs(trigger_id=tid)
                if cur_runs and cur_runs[0].status == "SUCCEEDED":
                    latest = cur_runs[0]
                    break
                time.sleep(0.05)
            assert latest is not None and latest.status == "SUCCEEDED"
            assert latest.delivery_grade == DeliveryGrade.VERIFIED.value
            assert latest.execution_status == "COMPLETED"
            # Low-noise attention_only MUST NOT emit desktop popup when patrol is clean!
            assert mem_ch.messages == []
        finally:
            rt2.close()
    finally:
        store.close()


# --------------------------------------------------------------------------- P3-1 & P3-2
def test_p3_graded_delivery_chinese_paths_no_fake_completion_and_truthful_radar(
    tmp_path: Path,
) -> None:
    """Distinguish REPLIED / EXECUTED / GENERATED / VERIFIED / NEEDS_CONFIRMATION / PARTIAL & fix radar mapping."""
    # 1. Chinese & spaces path extractor unit invariant
    extracted = extract_claimed_file_paths(
        [
            '已完成 file:"drafts/2026 年度周报.md" 以及 [已写入] drafts/会议纪要 v2.md',
            "也参考了 `drafts/产品 评审.md` 与 file:reports/汇总.json。",
        ]
    )
    assert "drafts/2026 年度周报.md" in extracted
    assert "drafts/会议纪要 v2.md" in extracted
    assert "drafts/产品 评审.md" in extracted
    assert "reports/汇总.json" in extracted

    ws = tmp_path / "ws_p3"
    ws.mkdir()
    store = EventStore(ws / "events.db")
    try:
        scripted: list[str] = []

        class _ScriptedModel:
            model = "fake-p3"

            def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
                return Completion(
                    text=scripted.pop(0),
                    model=self.model,
                    prompt_tokens=15,
                    completion_tokens=15,
                )

        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(),
        )
        try:
            # Case A: Model falsely claims weekly report generated while file DOES NOT EXIST -> PARTIAL / DRIFT!
            m_fake = rt.create_mission(title="FakeWeekly", objective="帮我生成一份本周周报草稿")
            scripted.append(
                json.dumps(
                    {
                        "action": "final",
                        "thought": "pretend done",
                        "answer": '周报已经生成好了，位于 file:"drafts/2026 年度周报.md"。',
                    }
                )
            )
            res_fake = rt.run_chat(m_fake.mission_id, message="帮我生成一份本周周报草稿", wait=True)
            assert res_fake["delivery"]["grade"] == DeliveryGrade.PARTIAL.value
            assert res_fake["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert "drafts/2026 年度周报.md" in res_fake["delivery"]["missing_files"]

            # Case B: Real fs_write of Chinese+space draft WITH VERIFIABLE [来源: ...] citation -> VERIFIED!
            m_real = rt.create_mission(title="RealWeekly", objective="帮我生成一份本周周报草稿")
            real_ws = rt._mission_workspace_dir(m_real.mission_id)
            (real_ws / "sources").mkdir(parents=True, exist_ok=True)
            perf_text = "# 性能压测记录\n\n支付延迟从 120ms 降低至 84ms，降幅 30%。\n"
            (real_ws / "sources" / "perf.md").write_text(perf_text, encoding="utf-8")
            perf_hash = short_hash(sha256_text(perf_text))
            scripted.extend(
                [
                    json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write file",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": "drafts/2026 年度周报.md",
                                        "content": f"# 2026 年度周报\n- 支付延迟降低 30% [来源: sources/perf.md @{perf_hash}]\n",
                                    },
                                }
                            ],
                        }
                    ),
                    json.dumps(
                        {
                            "action": "final",
                            "thought": "written",
                            "answer": "已写入 `drafts/2026 年度周报.md`。",
                        }
                    ),
                ]
            )
            res_real = rt.run_chat(m_real.mission_id, message="帮我生成一份本周周报草稿", wait=True)
            assert res_real["delivery"]["grade"] == DeliveryGrade.VERIFIED.value
            assert res_real["delivery"]["grade_label"] == "已验证"
            assert "drafts/2026 年度周报.md" in res_real["delivery"]["verified_files"]

            # Case B2: Fabricated/non-existent citation MUST be rejected (PARTIAL + DRIFT_DETECTED)!
            m_fake_cite = rt.create_mission(title="FakeCitation", objective="帮我生成一份本周周报草稿")
            scripted.extend(
                [
                    json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write with bogus citation",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": "drafts/伪造引用周报.md",
                                        "content": "# 周报\n- 支付延迟降低 30% [来源: sources/nonexistent.md @a1b2c3d4]\n",
                                    },
                                }
                            ],
                        }
                    ),
                    json.dumps(
                        {
                            "action": "final",
                            "thought": "done",
                            "answer": "已写入 `drafts/伪造引用周报.md`。",
                        }
                    ),
                ]
            )
            res_fake_cite = rt.run_chat(m_fake_cite.mission_id, message="帮我生成一份本周周报草稿", wait=True)
            assert res_fake_cite["delivery"]["grade"] == DeliveryGrade.PARTIAL.value
            assert res_fake_cite["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value

            # Case C: Draft with ⚠️ conflict marker -> NEEDS_CONFIRMATION!
            m_conf = rt.create_mission(title="ConflictDraft", objective="整理会议纪要")
            scripted.extend(
                [
                    json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write conflict draft",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": "drafts/会议 纪要.md",
                                        "content": "# 会议纪要\n- 上线日期 ⚠️ 冲突待确认\n",
                                    },
                                }
                            ],
                        }
                    ),
                    json.dumps(
                        {
                            "action": "final",
                            "thought": "done",
                            "answer": "草稿已写入，有 1 处冲突待确认。",
                        }
                    ),
                ]
            )
            res_conf = rt.run_chat(m_conf.mission_id, message="帮我整理会议纪要草稿", wait=True)
            assert res_conf["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value

            # Case D: Pure Q&A -> REPLIED; PAUSED/CANCELLED missions MUST NEVER map to radar `completed`!
            m_qa = rt.create_mission(title="PureQA", objective="回答技术问题")
            scripted.append(
                json.dumps({"action": "final", "thought": "answer", "answer": "SQLite WAL 支持读写并发。"})
            )
            res_qa = rt.run_chat(m_qa.mission_id, message="SQLite WAL 有什么特点？", wait=True)
            assert res_qa["delivery"]["grade"] == DeliveryGrade.REPLIED.value

            m_paused = rt.create_mission(title="PausedTask", objective="长任务")
            scripted.append(json.dumps({"action": "handoff", "thought": "pause", "reason": "paused_midway"}))
            res_p = rt.run_chat(m_paused.mission_id, message="开始分析", wait=True)
            assert res_p["delivery"]["grade"] == DeliveryGrade.PARTIAL.value

            radar_items = {it["item_id"]: it for it in rt._live_mission_radar_items()}
            assert radar_items[f"mission:{m_fake.mission_id}"]["status"] == "attention"
            assert radar_items[f"mission:{m_paused.mission_id}"]["status"] == "attention"
            assert radar_items[f"mission:{m_conf.mission_id}"]["status"] == "attention"
            assert radar_items[f"mission:{m_real.mission_id}"]["status"] == "completed"
            assert "已验证" in radar_items[f"mission:{m_real.mission_id}"]["outcome"]
        finally:
            rt.close()
    finally:
        store.close()

    # Frontend Node contract for delivery_verified + enriched trigger plan/receipt cards
    js_check = (
        "const mod = require('./src/daedalus/service/static/dots.js');"
        "const dHtml = mod.renderTimelineEvent({seq:5, type:'delivery_verified', payload:{"
        "  grade:'PARTIAL', grade_label:'部分完成', missing_files:['drafts/周报.md'], reasons:['文件不存在']"
        "}});"
        "if (!dHtml.includes('部分完成') || !dHtml.includes('drafts/周报.md')) throw new Error('bad delivery render');"
        "const tHtml = mod.renderTriggersList([{"
        "  trigger_id:'trg_1', kind:'cron', schedule_or_pattern:'0 17 * * 5', enabled:true,"
        "  fires_today:1, max_fires_per_day:4, timezone:'Asia/Shanghai',"
        "  plan:{template_id:'weekly_report', name:'每周工作总结', task_goal:'生成周报', output_path:'drafts/weekly/w.md'},"
        "  last_run:{status:'SUCCEEDED', delivery_grade:'VERIFIED', output_paths:['drafts/weekly/w.md']}"
        "}]);"
        "if (!tHtml.includes('Asia/Shanghai') || !tHtml.includes('每周工作总结') || !tHtml.includes('VERIFIED')) {"
        "  throw new Error('bad trigger card render: ' + tHtml);"
        "}"
        "console.log('P2_P3_FRONTEND_OK');"
    )
    proc = subprocess.run(
        ["node", "-e", js_check],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    assert "P2_P3_FRONTEND_OK" in proc.stdout
