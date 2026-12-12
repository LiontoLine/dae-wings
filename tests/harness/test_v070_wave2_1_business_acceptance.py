# ruff: noqa: RUF001
"""Frozen Independent End-to-End Business Acceptance Suite for Dae-Wings v0.7.0 Wave 2.1.

Black-box business acceptance scenarios covering real workflows and failure modes:
1. Weekly Report generated from real Git commits + meeting notes + todos with
   verifiable harvested snapshot citations and isolated `mission_id="auto"` plans.
2. Citation integrity: broken/hallucinated citations, stale post-mutation hashes,
   conflicting/unresolved markers (`⚠️` / `待确认`), and uncited fresh writes.
3. Pre-existing stale report impersonation guard (trigger + chat) and truthful
   frontend receipt rendering (`dots.js` via Node).
4. Proactive patrol anomaly detection (`AWAITING_APPROVAL` + `PAUSED` blockers)
   with forced `NEEDS_CONFIRMATION` + `attention_only` alert, plus zero-check rejection.
5. Crash (`os._exit(1)`) & restart continuity, user-pause / awaiting-approval trigger
   protection, multi-instance writer-lock approval guard, legacy `mission_archive_index`
   backfill, and approved outbox tool execution counting toward delivery grade.
6. Consecutive async model failures -> true exponential backoff (`2^2`), rollback of
   `fires_today`, restart persistence, and clean recovery past backoff.
7. Android offline execution across same-server re-pairing, non-duplicate execution,
   Kotlin protocol/client contract (`resolveReportDeviceId`), and batched `GET /api/dots/triggers`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    ToolResult,
    ToolSpec,
    TriggerKind,
)
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.handoff import MissionManager
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError
from daedalus.harness.triggers import TriggerRunReceipt
from daedalus.harness.verifier import DeliveryGrade, VerificationStatus
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- Helpers
def _upcoming_friday_shanghai() -> tuple[str, str]:
    """Return `(YYYY-MM-DD, YYYY-MM-DDT09:00:00Z)` for Friday 17:00 Asia/Shanghai within 0..6 days.

    Keeping the target Friday within the current week ensures real wall-clock commits created
    during the test fall inside a 7-day lookback window while matching cron `0 17 * * 5` in
    `Asia/Shanghai` (`09:00 UTC`).
    """
    tz_sh = ZoneInfo("Asia/Shanghai")
    today_sh = datetime.now(tz_sh).date()
    days_until_friday = (4 - today_sh.weekday()) % 7
    friday = today_sh + timedelta(days=days_until_friday)
    friday_date = friday.isoformat()
    friday_1700_sh = datetime(friday.year, friday.month, friday.day, 17, 0, 0, tzinfo=tz_sh)
    friday_utc_iso = friday_1700_sh.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert friday_utc_iso.endswith("T09:00:00Z")
    return friday_date, friday_utc_iso


def _init_real_git_repo(
    repo_dir: Path,
    commits: Sequence[tuple[str, str, str]],
) -> list[str]:
    """Create a real temporary git repo with real commits and return commit subjects."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Dae QA",
        "GIT_AUTHOR_EMAIL": "qa@daewings.local",
        "GIT_COMMITTER_NAME": "Dae QA",
        "GIT_COMMITTER_EMAIL": "qa@daewings.local",
    }
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True, env=env)
    subprocess.run(
        ["git", "config", "user.name", "Dae QA"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
        env=env,
    )
    subprocess.run(
        ["git", "config", "user.email", "qa@daewings.local"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
        env=env,
    )
    subjects: list[str] = []
    for rel_file, content, subject in commits:
        target = repo_dir / rel_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        subprocess.run(
            ["git", "add", rel_file],
            cwd=str(repo_dir),
            check=True,
            capture_output=True,
            env=env,
        )
        subprocess.run(
            ["git", "commit", "-m", subject],
            cwd=str(repo_dir),
            check=True,
            capture_output=True,
            env=env,
        )
        subjects.append(subject)
    return subjects


def _wait_for_trigger_run(
    rt: DotsRuntime,
    trigger_id: str,
    *,
    predicate: Callable[[list[TriggerRunReceipt]], bool],
    timeout_sec: float = 8.0,
) -> list[TriggerRunReceipt]:
    deadline = time.monotonic() + timeout_sec
    last_runs: list[TriggerRunReceipt] = []
    while time.monotonic() < deadline:
        last_runs = rt.triggers.list_runs(trigger_id=trigger_id)
        if predicate(last_runs):
            return last_runs
        time.sleep(0.05)
    raise AssertionError(
        f"Timed out waiting for trigger {trigger_id} runs; last_runs={[r.to_dict() for r in last_runs]}"
    )


def _register_privileged_tool(
    rt: DotsRuntime,
    *,
    name: str,
    executed_log: list[dict[str, Any]],
) -> None:
    spec = ToolSpec(
        name=name,
        description=f"Privileged irreversible action {name}.",
        risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
        input_schema={
            "type": "object",
            "properties": {"summary": {"type": "string"}},
            "required": ["summary"],
        },
    )

    def _handler(arguments: dict[str, Any]) -> ToolResult:
        executed_log.append(dict(arguments))
        return ToolResult(
            call_id="",
            tool_name=name,
            ok=True,
            output=f"{name} executed: {arguments.get('summary', '')}",
        )

    rt.register_tool_plugin(lambda registry, _mission: registry.register(spec, _handler))


# --------------------------------------------------------------------------- Scenario 1
def test_scenario_1_weekly_report_real_git_meeting_notes_todos_and_auto_mission_isolation(
    tmp_path: Path,
) -> None:
    """Weekly report harvests real Git commits + meeting notes + todos into a verifiable snapshot."""
    ws = tmp_path / "ws_scenario_1"
    ws.mkdir()
    repo_dir = tmp_path / "payments-gateway"
    commit_1 = "feat(payments): cut checkout p99 latency from 180ms to 92ms"
    commit_2 = "fix(ledger): prevent duplicate webhook reconciliation on retry"
    _init_real_git_repo(
        repo_dir,
        [
            ("src/checkout.py", "P99_TARGET_MS = 92\n", commit_1),
            ("src/ledger.py", "IDEMPOTENT_RECONCILE = True\n", commit_2),
        ],
    )

    friday_date, friday_0900_utc_iso = _upcoming_friday_shanghai()
    expected_report = f"drafts/weekly/weekly-report-{friday_date}.md"
    expected_snapshot = f"sources/proactive-context-{friday_date}.md"

    meeting_notes_text = (
        "# 周三支付架构评审会议纪要\n\n"
        "- 已决定：支付网关灰度切流比例提升至 50%，并保留秒级一键回滚开关。\n"
        "- 决策人：张伟、林晨\n"
    )
    todos_text = (
        "# 本周核心待办清单\n\n"
        "- [x] 完成结算对账脚本幂等性压测验证\n"
        "- [ ] 下周二前输出 Q2 支付集群容量评估方案\n"
    )
    notes_hash = short_hash(sha256_text(meeting_notes_text))
    todos_hash = short_hash(sha256_text(todos_text))

    prompts_seen: list[str] = []
    turn_state = {"wrote": False}

    class _WeeklyReportModel:
        model = "fake-weekly-e2e"

        def complete(self, messages: list[Message], **_kwargs: Any) -> Completion:
            last_msg = messages[-1].content
            prompts_seen.append(last_msg)
            if not turn_state["wrote"]:
                turn_state["wrote"] = True
                all_prompt_text = "\n".join(m.content for m in messages)
                snap_match = re.search(
                    rf"(sources/proactive-context-{re.escape(friday_date)}(?:-[0-9a-f]{{8}})?\.md)[^\n@]*@([0-9a-f]{{8}})",
                    all_prompt_text,
                )
                snap_cite = (
                    f"[来源: {snap_match.group(1)} @{snap_match.group(2)}]"
                    if snap_match
                    else ""
                )
                report_md = (
                    f"# 本周工作周报（{friday_date}）\n\n"
                    "## 本周核心产出\n"
                    f"- 支付链路优化：完成 `{commit_1}` 与 `{commit_2}` {snap_cite}\n"
                    f"- 架构决议：支付网关灰度切流比例提升至 50% [来源: sources/meeting-notes.md @{notes_hash}]\n\n"
                    "## 待办与下周计划\n"
                    f"- 已完成结算对账脚本幂等性压测，下周二前输出 Q2 容量评估方案 "
                    f"[来源: sources/todos.md @{todos_hash}]\n"
                )
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write verified weekly report citing harvested snapshot and sources",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": expected_report,
                                        "content": report_md,
                                    },
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=80,
                    completion_tokens=90,
                )
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "report written and verified",
                        "answer": f"本周周报已基于真实提交与会议素材生成，保存在 `{expected_report}`。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=40,
                completion_tokens=40,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _WeeklyReportModel(),
        )
        try:
            rt.radar.add_source(
                kind="git_repo",
                label="payments-gateway",
                path=str(repo_dir),
            )
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]

            rt.ingest_sources(
                mid,
                [
                    {"name": "meeting-notes.md", "content": meeting_notes_text},
                    {"name": "todos.md", "content": todos_text},
                ],
                actor="owner",
            )
            m_ws = rt._mission_workspace_dir(mid)
            assert (m_ws / "sources" / "meeting-notes.md").is_file()
            assert (m_ws / "sources" / "todos.md").is_file()

            decisions = rt.triggers.tick(now_iso=friday_0900_utc_iso)
            assert len(decisions) == 1 and decisions[0].fired is True

            runs = _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            receipt = runs[0]

            # 1. Model MUST actually receive real harvested Git commits + meeting notes + todos + verifiable snapshot
            assert prompts_seen, "Model was never invoked for weekly_report trigger"
            initial_prompt = prompts_seen[0]
            assert commit_1 in initial_prompt
            assert commit_2 in initial_prompt
            assert "支付网关灰度切流比例提升至 50%" in initial_prompt
            assert "结算对账脚本幂等性压测验证" in initial_prompt
            assert "Q2 支付集群容量评估方案" in initial_prompt

            snap_match = re.search(
                rf"(sources/proactive-context-{re.escape(friday_date)}(?:-[0-9a-f]{{8}})?\.md)[^\n@]*@([0-9a-f]{{8}})",
                initial_prompt,
            )
            assert snap_match is not None, (
                f"Expected verifiable `{expected_snapshot} @<hash>` in prompt, got:\n{initial_prompt}"
            )
            actual_snap_rel = snap_match.group(1)
            snapshot_file = m_ws / actual_snap_rel
            assert snapshot_file.is_file(), f"Harvested snapshot missing on disk: {snapshot_file}"
            actual_snap_hash = short_hash(sha256_text(snapshot_file.read_text(encoding="utf-8")))
            assert snap_match.group(2) == actual_snap_hash

            # 2. Receipt & disk deliverable assertions
            assert receipt.status == "SUCCEEDED"
            assert receipt.execution_status == "COMPLETED"
            assert receipt.delivery_grade == DeliveryGrade.VERIFIED.value
            assert expected_report in receipt.output_paths

            report_file = m_ws / expected_report
            assert report_file.is_file()
            report_text = report_file.read_text(encoding="utf-8")
            assert commit_1 in report_text
            assert f"@{actual_snap_hash}" in report_text

            # 3. Creating TWO `mission_id="auto"` plans with the same default name creates TWO distinct isolated missions
            plan_a = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
                enabled=False,
            )
            plan_b = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
                enabled=False,
            )
            assert plan_a["mission_id"] != plan_b["mission_id"]
            assert plan_a["mission_id"] != mid
            assert plan_b["mission_id"] != mid
            assert rt.missions.get_mission(plan_a["mission_id"]) is not None
            assert rt.missions.get_mission(plan_b["mission_id"]) is not None
        finally:
            rt.close()


# --------------------------------------------------------------------------- Scenario 2
def test_scenario_2_citation_integrity_broken_stale_conflict_and_uncited_fresh_write(
    tmp_path: Path,
) -> None:
    """Enforce truthful grading across broken citations, mutated/stale hashes, conflicts, and uncited writes."""
    ws = tmp_path / "ws_scenario_2"
    ws.mkdir()
    scripted: list[str] = []

    class _ScriptedModel:
        model = "fake-scenario-2"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=scripted.pop(0),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=20,
            )

    def _queue_write_and_final(path: str, content: str, answer: str) -> None:
        scripted.extend(
            [
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": f"write {path}",
                        "tool_calls": [
                            {
                                "tool_name": "fs_write",
                                "arguments": {"path": path, "content": content},
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {"action": "final", "thought": "done", "answer": answer},
                    ensure_ascii=False,
                ),
            ]
        )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel(),
        )
        try:
            # 2A. Broken / hallucinated citation -> PARTIAL + DRIFT_DETECTED + broken_citations >= 1
            m_broken = rt.create_mission(title="BrokenCite", objective="生成项目复盘草稿")
            _queue_write_and_final(
                "drafts/broken-review.md",
                "# 项目复盘\n- 核心转化率提升 22% [来源: sources/ghost.md @12345678]\n",
                "已写入 `drafts/broken-review.md`。",
            )
            res_broken = rt.run_chat(m_broken.mission_id, message="帮我生成项目复盘草稿", wait=True)
            assert res_broken["delivery"]["grade"] == DeliveryGrade.PARTIAL.value
            assert res_broken["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert res_broken["delivery"]["broken_citations"] >= 1

            # 2B. Stale citation (source mutated after old_hash capture) -> NEEDS_CONFIRMATION + stale_citations >= 1
            m_stale = rt.create_mission(title="StaleCite", objective="生成指标周报草稿")
            stale_ws = rt._mission_workspace_dir(m_stale.mission_id)
            (stale_ws / "sources").mkdir(parents=True, exist_ok=True)
            metrics_path = stale_ws / "sources" / "metrics.md"
            old_metrics = "# 线上指标\n\n本周可用性 99.95%，平均响应 110ms。\n"
            metrics_path.write_text(old_metrics, encoding="utf-8")
            old_hash = short_hash(sha256_text(old_metrics))

            # Mutate metrics.md on disk so old_hash is now stale!
            new_metrics = "# 线上指标\n\n本周可用性修正为 99.82%，平均响应 145ms（含周四抖动）。\n"
            metrics_path.write_text(new_metrics, encoding="utf-8")
            assert short_hash(sha256_text(new_metrics)) != old_hash

            _queue_write_and_final(
                "drafts/stale-metrics.md",
                f"# 指标汇总\n- 本周可用性 99.95% [来源: sources/metrics.md @{old_hash}]\n",
                "已写入 `drafts/stale-metrics.md`。",
            )
            res_stale = rt.run_chat(m_stale.mission_id, message="帮我生成指标周报草稿", wait=True)
            assert res_stale["delivery"]["grade"] != DeliveryGrade.VERIFIED.value
            assert res_stale["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert res_stale["delivery"]["stale_citations"] >= 1

            # 2C. Conflicting / unresolved material (`⚠️` and `待确认`) -> NEEDS_CONFIRMATION even with valid citation
            m_conflict_warn = rt.create_mission(title="ConflictEmoji", objective="整理版本纪要")
            c1_ws = rt._mission_workspace_dir(m_conflict_warn.mission_id)
            (c1_ws / "sources").mkdir(parents=True, exist_ok=True)
            src_c1 = "# 评审记录\n\n产品要求周五发布，研发建议下周一发布。\n"
            (c1_ws / "sources" / "review.md").write_text(src_c1, encoding="utf-8")
            hash_c1 = short_hash(sha256_text(src_c1))
            _queue_write_and_final(
                "drafts/conflict-emoji.md",
                f"# 版本纪要\n- 发布日期存在 ⚠️ 分歧 [来源: sources/review.md @{hash_c1}]\n",
                "已写入 `drafts/conflict-emoji.md`。",
            )
            res_c1 = rt.run_chat(m_conflict_warn.mission_id, message="帮我整理版本纪要草稿", wait=True)
            assert res_c1["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert res_c1["delivery"]["grade"] != DeliveryGrade.VERIFIED.value

            m_conflict_tbd = rt.create_mission(title="ConflictTBD", objective="整理发布窗口说明")
            c2_ws = rt._mission_workspace_dir(m_conflict_tbd.mission_id)
            (c2_ws / "sources").mkdir(parents=True, exist_ok=True)
            src_c2 = "# 发布安排\n\n具体维护窗口尚未敲定。\n"
            (c2_ws / "sources" / "window.md").write_text(src_c2, encoding="utf-8")
            hash_c2 = short_hash(sha256_text(src_c2))
            _queue_write_and_final(
                "drafts/conflict-tbd.md",
                f"# 发布安排\n- 维护窗口待确认，需运维负责人最终拍板 [来源: sources/window.md @{hash_c2}]\n",
                "已写入 `drafts/conflict-tbd.md`。",
            )
            res_c2 = rt.run_chat(m_conflict_tbd.mission_id, message="帮我整理发布窗口草稿", wait=True)
            assert res_c2["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert res_c2["delivery"]["grade"] != DeliveryGrade.VERIFIED.value

            # 2D. Fresh valid write with zero citations (simple note, no factual claims) -> GENERATED (NOT VERIFIED!)
            m_uncited = rt.create_mission(title="UncitedNote", objective="记录一段个人随笔")
            _queue_write_and_final(
                "drafts/personal-note.md",
                "# 写作随笔\n\n保持安静与清晰，循序渐进地完善表达。\n",
                "已保存 `drafts/personal-note.md`。",
            )
            res_uncited = rt.run_chat(m_uncited.mission_id, message="帮我写一段简单随笔草稿", wait=True)
            assert res_uncited["delivery"]["grade"] == DeliveryGrade.GENERATED.value
            assert res_uncited["delivery"]["grade"] != DeliveryGrade.VERIFIED.value
            assert res_uncited["delivery"]["citation_count"] == 0
            assert "drafts/personal-note.md" in res_uncited["delivery"]["verified_files"]
        finally:
            rt.close()


# --------------------------------------------------------------------------- Scenario 3
def test_scenario_3_preexisting_stale_report_impersonation_guard_and_frontend_receipt_rendering(
    tmp_path: Path,
) -> None:
    """Pre-existing files on disk cannot impersonate fresh writes; frontend never prints `最近成功 · PARTIAL`."""
    ws = tmp_path / "ws_scenario_3"
    ws.mkdir()
    friday_date, friday_0900_utc_iso = _upcoming_friday_shanghai()
    report_rel = f"drafts/weekly/weekly-report-{friday_date}.md"

    class _ImpersonatingModel:
        model = "fake-impersonator"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            # Deliberately calls NO fs_write — only claims the pre-existing file was generated!
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "file already exists on disk, pretend I generated it",
                        "answer": f"本周周报已生成，见 {report_rel}",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=30,
                completion_tokens=25,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ImpersonatingModel(),
        )
        try:
            # 3A. Scheduled weekly_report trigger impersonation guard
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]
            m_ws = rt._mission_workspace_dir(mid)

            # Pre-create valid old markdown + valid source BEFORE the run starts!
            (m_ws / "sources").mkdir(parents=True, exist_ok=True)
            old_src = "# 历史素材\n\n上个月完成的旧迁移任务。\n"
            (m_ws / "sources" / "old-src.md").write_text(old_src, encoding="utf-8")
            old_src_hash = short_hash(sha256_text(old_src))
            old_report_content = (
                "# 旧周报内容\n\n"
                f"- 历史任务已归档 [来源: sources/old-src.md @{old_src_hash}]\n"
            )
            stale_file = m_ws / report_rel
            stale_file.parent.mkdir(parents=True, exist_ok=True)
            stale_file.write_text(old_report_content, encoding="utf-8")

            decisions = rt.triggers.tick(now_iso=friday_0900_utc_iso)
            assert len(decisions) == 1 and decisions[0].fired is True

            runs = _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            receipt = runs[0]
            assert receipt.status != "SUCCEEDED"
            assert receipt.status == "PARTIAL"
            assert receipt.delivery_grade == DeliveryGrade.PARTIAL.value

            desc = rt.describe_mission(mid)
            latest_delivery = desc["latest_delivery"]
            assert latest_delivery is not None
            assert latest_delivery["grade"] == DeliveryGrade.PARTIAL.value
            assert latest_delivery["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert report_rel in latest_delivery["stale_unwritten_files"]
            assert stale_file.read_text(encoding="utf-8") == old_report_content

            # 3B. Direct chat impersonation guard with pre-existing report on disk
            m_chat = rt.create_mission(title="ChatImpersonate", objective="生成本周周报")
            chat_ws = rt._mission_workspace_dir(m_chat.mission_id)
            chat_stale = chat_ws / report_rel
            chat_stale.parent.mkdir(parents=True, exist_ok=True)
            chat_stale.write_text("# 预存旧周报\n\n旧版本内容。\n", encoding="utf-8")

            res_chat = rt.run_chat(
                m_chat.mission_id,
                message=f"请帮我生成本周周报并写入 `{report_rel}`",
                wait=True,
            )
            assert res_chat["delivery"]["grade"] == DeliveryGrade.PARTIAL.value
            assert res_chat["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert report_rel in res_chat["delivery"]["stale_unwritten_files"]
        finally:
            rt.close()

    # 3C. Real frontend (`dots.js`) receipt rendering check via Node
    js_check = r"""
const mod = require('./src/daedalus/service/static/dots.js');
const cases = [
  {
    name: 'PARTIAL',
    last_run: {
      status: 'PARTIAL',
      dispatch_status: 'DISPATCHED',
      execution_status: 'COMPLETED',
      delivery_grade: 'PARTIAL',
      output_paths: [],
      summary: '预存旧文件未写入',
    },
  },
  {
    name: 'NEEDS_CONFIRMATION',
    last_run: {
      status: 'NEEDS_CONFIRMATION',
      dispatch_status: 'DISPATCHED',
      execution_status: 'COMPLETED',
      delivery_grade: 'NEEDS_CONFIRMATION',
      output_paths: ['drafts/weekly/w.md'],
      summary: '检测到待确认项',
    },
  },
  {
    name: 'RECONCILE_REQUIRED',
    last_run: {
      status: 'RECONCILE_REQUIRED',
      dispatch_status: 'DISPATCHED',
      execution_status: 'INTERRUPTED',
      delivery_grade: 'PARTIAL',
      output_paths: [],
      summary: '进程中断待核对',
    },
  },
];
for (const c of cases) {
  const html = mod.renderTriggersList([{
    trigger_id: 'trg_' + c.name,
    kind: 'cron',
    schedule_or_pattern: '0 17 * * 5',
    enabled: true,
    fires_today: 1,
    max_fires_per_day: 4,
    timezone: 'Asia/Shanghai',
    plan: {
      template_id: 'weekly_report',
      name: '每周工作总结',
      task_goal: '生成周报',
      output_path: 'drafts/weekly/w.md',
    },
    last_run: c.last_run,
  }]);
  if (html.includes('最近成功')) {
    throw new Error(`Misleading '最近成功' rendered for ${c.name}: ${html}`);
  }
}
const okHtml = mod.renderTriggersList([{
  trigger_id: 'trg_OK',
  kind: 'cron',
  schedule_or_pattern: '0 17 * * 5',
  enabled: true,
  fires_today: 1,
  max_fires_per_day: 4,
  timezone: 'Asia/Shanghai',
  plan: {
    template_id: 'weekly_report',
    name: '每周工作总结',
    task_goal: '生成周报',
    output_path: 'drafts/weekly/w.md',
  },
  last_run: {
    status: 'SUCCEEDED',
    dispatch_status: 'DISPATCHED',
    execution_status: 'COMPLETED',
    delivery_grade: 'VERIFIED',
    output_paths: ['drafts/weekly/w.md'],
  },
}]);
if (!okHtml.includes('VERIFIED')) {
  throw new Error('Verified receipt missing grade: ' + okHtml);
}
console.log('SCENARIO_3_FRONTEND_RECEIPT_OK');
"""
    proc = subprocess.run(
        ["node", "-e", js_check],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    assert "SCENARIO_3_FRONTEND_RECEIPT_OK" in proc.stdout


# --------------------------------------------------------------------------- Scenario 4
def test_scenario_4_proactive_patrol_anomaly_detection_and_zero_check_rejection(
    tmp_path: Path,
) -> None:
    """Patrol injects real anomalies, overrides optimistic model reply to NEEDS_CONFIRMATION, alerts, and rejects zero-check patrols."""
    ws = tmp_path / "ws_scenario_4"
    ws.mkdir()
    mem_ch = MemoryChannel(name="desktop")
    channels = ChannelDispatcher(channels=(mem_ch,))
    executed_priv: list[dict[str, Any]] = []
    prompts_seen: list[str] = []
    mode = {"step": "approval"}

    class _PatrolModel:
        model = "fake-patrol-s4"

        def complete(self, messages: list[Message], **_kwargs: Any) -> Completion:
            prompts_seen.append(messages[-1].content)
            if mode["step"] == "approval":
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "invoke privileged release tool",
                            "tool_calls": [
                                {
                                    "tool_name": "deploy_prod_config",
                                    "arguments": {"summary": "切流核心支付网关"},
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )
            if mode["step"] == "pause_blocker":
                return Completion(
                    text=json.dumps(
                        {
                            "action": "handoff",
                            "thought": "blocked on external certificate signature",
                            "reason": "blocked_by_security_cert",
                            "progress_patch": {
                                "open_blockers": ["等待安全团队签发新根证书"],
                            },
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )
            # Patrol turn: model optimistically claims everything is fine despite real anomalies!
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "looks fine to me",
                        "answer": "巡检完成，一切正常，未发现任何阻塞或待审批事项。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=30,
                completion_tokens=25,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _PatrolModel(),
            channels=channels,
        )
        try:
            _register_privileged_tool(rt, name="deploy_prod_config", executed_log=executed_priv)

            # (a) Create an active mission genuinely blocked in AWAITING_APPROVAL with a real pending outbox item
            m_approval = rt.create_mission(
                title="生产支付配置发布",
                objective="推送生产支付网关配置",
                constraints=MissionConstraints(
                    allowed_tools=("deploy_prod_config", "fs_read", "fs_write")
                ),
            )
            res_app = rt.run_chat(m_approval.mission_id, message="执行生产支付配置发布", wait=True)
            assert res_app["result"]["status"] == RunState.AWAITING_APPROVAL.value
            pending_approvals = rt.list_approvals(mission_id=m_approval.mission_id, status="AWAITING_APPROVAL")
            assert len(pending_approvals) == 1
            outbox_id = pending_approvals[0]["outbox_id"]

            # (b) Create a PAUSED mission with an explicit open blocker
            mode["step"] = "pause_blocker"
            m_paused = rt.create_mission(
                title="网关TLS证书续期",
                objective="完成边缘网关 TLS 根证书轮换",
            )
            rt.run_chat(m_paused.mission_id, message="继续推进证书续期", wait=True)
            paused_rec = rt.missions.get_mission(m_paused.mission_id)
            assert paused_rec is not None and paused_rec.status == RunState.PAUSED
            paused_desc = rt.describe_mission(m_paused.mission_id)
            assert "等待安全团队签发新根证书" in paused_desc["latest_progress"]["open_blockers"]

            # Fire hourly_patrol (notify_mode == "attention_only")
            mode["step"] = "patrol"
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="hourly_patrol",
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            patrol_mid = trg["mission_id"]
            assert trg["plan"]["notify_mode"] == "attention_only"

            mem_ch.messages.clear()
            prompts_seen.clear()

            decisions = rt.triggers.tick(now_iso="2026-12-11T03:00:00Z")
            assert len(decisions) == 1 and decisions[0].fired is True

            runs = _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            receipt = runs[0]

            # 1. Prompt injected into patrol model MUST include the real pending approval & blocked mission
            assert prompts_seen
            patrol_prompt = prompts_seen[0]
            assert (
                "生产支付配置发布" in patrol_prompt
                or m_approval.mission_id in patrol_prompt
                or "deploy_prod_config" in patrol_prompt
                or outbox_id in patrol_prompt
            ), f"Pending approval missing from patrol prompt:\n{patrol_prompt}"
            assert (
                "网关TLS证书续期" in patrol_prompt
                or "等待安全团队签发新根证书" in patrol_prompt
                or m_paused.mission_id in patrol_prompt
            ), f"Paused/blocked mission missing from patrol prompt:\n{patrol_prompt}"

            # 2. Real anomalies override optimistic model reply -> NEEDS_CONFIRMATION + attention_only alert fires!
            assert receipt.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert receipt.status == "NEEDS_CONFIRMATION"
            assert receipt.execution_status == "COMPLETED"
            assert len(mem_ch.messages) >= 1, (
                "attention_only channel MUST fire an alert when patrol detects real anomalies!"
            )

            # 3. Zero-check patrol rejection: unchecked != normal!
            zero_check = rt.verifier.evaluate_session_delivery(
                patrol_mid,
                session_id="ses_zero_check_patrol",
                session_status=RunState.COMPLETED,
                answer="巡检完成，一切正常",
                template_id="hourly_patrol",
                checked_sources=(),
                tools_executed=0,
                tools_succeeded=0,
            )
            assert zero_check.grade == DeliveryGrade.PARTIAL
            assert zero_check.verification_status == VerificationStatus.DRIFT_DETECTED
        finally:
            rt.close()


# --------------------------------------------------------------------------- Scenario 5
def test_scenario_5a_subprocess_crash_os_exit_reconcile_and_delivery_continuity(
    tmp_path: Path,
) -> None:
    """Abrupt `os._exit(1)` mid-dispatch reconciles orphaned runs and preserves persisted delivery grade & radar status."""
    ws = tmp_path / "ws_scenario_5a"
    ws.mkdir()

    child_script = r"""
import json
import os
import sys
import threading
import time
from pathlib import Path

src_dir = sys.argv[1]
ws_dir = Path(sys.argv[2])
sys.path.insert(0, src_dir)

from daedalus.application.identity import OwnerRegistry
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message

phase = {"mode": "conflict_write", "turn": 0}
dispatched_evt = threading.Event()

class _CrashChildModel:
    model = "fake-crash-child"

    def complete(self, _messages, **_kwargs):
        if phase["mode"] == "conflict_write":
            if phase["turn"] == 0:
                phase["turn"] = 1
                return Completion(
                    text=json.dumps({
                        "action": "tool_calls",
                        "thought": "write draft with conflict marker",
                        "tool_calls": [{
                            "tool_name": "fs_write",
                            "arguments": {
                                "path": "drafts/crash-plan.md",
                                "content": "# 容灾方案\n- 主备切换 RTO ⚠️ 冲突待确认\n",
                            },
                        }],
                    }, ensure_ascii=False),
                    model=self.model,
                    prompt_tokens=15,
                    completion_tokens=15,
                )
            return Completion(
                text=json.dumps({
                    "action": "final",
                    "thought": "done",
                    "answer": "已写入 `drafts/crash-plan.md`，包含待确认冲突。",
                }, ensure_ascii=False),
                model=self.model,
                prompt_tokens=15,
                completion_tokens=15,
            )
        # In-flight trigger execution that hangs until process crashes abruptly
        dispatched_evt.set()
        time.sleep(30.0)
        return Completion(
            text=json.dumps({"action": "final", "thought": "unreachable", "answer": "unreachable"}),
            model=self.model,
            prompt_tokens=5,
            completion_tokens=5,
        )

store = EventStore(ws_dir / "events.db")
rt = DotsRuntime(
    store=store,
    workspace_root=ws_dir,
    identity=OwnerRegistry(store),
    model_factory=lambda: _CrashChildModel(),
)
assert rt.has_workspace_writer_lock is True

# 1. Persist a completed mission whose delivery grades as NEEDS_CONFIRMATION
m_conf = rt.create_mission(title="容灾方案评审", objective="生成容灾方案草稿")
res = rt.run_chat(m_conf.mission_id, message="帮我生成容灾方案草稿", wait=True)
assert res["delivery"]["grade"] == "NEEDS_CONFIRMATION", res["delivery"]

# 2. Dispatch a trigger run so a real DISPATCHED row is in-flight in trigger_runs
phase["mode"] = "hang_trigger"
trg = rt.create_trigger(
    mission_id="auto",
    template_id="hourly_patrol",
    timezone="Asia/Shanghai",
)
tid = trg["trigger_id"]
decisions = rt.triggers.tick(now_iso="2026-12-11T04:00:00Z")
assert len(decisions) == 1 and decisions[0].fired is True

deadline = time.monotonic() + 5.0
run_id = ""
while time.monotonic() < deadline:
    runs = rt.triggers.list_runs(trigger_id=tid)
    if runs and runs[0].status == "DISPATCHED":
        run_id = runs[0].run_id
        break
    time.sleep(0.03)
assert run_id, "DISPATCHED row never appeared"
assert dispatched_evt.wait(timeout=5.0), "Background trigger worker never entered model call"

print("CRASH_META:" + json.dumps({
    "mission_id": m_conf.mission_id,
    "trigger_id": tid,
    "run_id": run_id,
}))
sys.stdout.flush()
os._exit(1)
"""

    proc = subprocess.run(
        [sys.executable, "-c", child_script, str(REPO_ROOT / "src"), str(ws)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 1, (
        f"Expected abrupt os._exit(1), got rc={proc.returncode}\n"
        f"stdout={proc.stdout}\nstderr={proc.stderr}"
    )

    meta_line = next(
        (line for line in proc.stdout.splitlines() if line.startswith("CRASH_META:")),
        "",
    )
    assert meta_line, f"Missing CRASH_META from crashed child:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    meta = json.loads(meta_line.removeprefix("CRASH_META:"))
    mission_id = meta["mission_id"]
    trigger_id = meta["trigger_id"]
    run_id = meta["run_id"]

    # Parent opens a fresh DotsRuntime on the crashed workspace
    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        try:
            assert rt.has_workspace_writer_lock is True

            # 1. Orphaned DISPATCHED run MUST be reconciled cleanly on startup
            runs = rt.triggers.list_runs(trigger_id=trigger_id)
            reconciled = next((r for r in runs if r.run_id == run_id), None)
            assert reconciled is not None
            assert reconciled.status == "RECONCILE_REQUIRED"
            assert reconciled.execution_status == "INTERRUPTED"
            assert reconciled.delivery_grade == DeliveryGrade.PARTIAL.value

            # 2. describe_mission() & _live_mission_radar_items() MUST recover persisted NEEDS_CONFIRMATION
            desc = rt.describe_mission(mission_id)
            assert desc["latest_delivery"] is not None
            assert desc["latest_delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value

            radar_by_id = {it["item_id"]: it for it in rt._live_mission_radar_items()}
            assert f"mission:{mission_id}" in radar_by_id
            assert radar_by_id[f"mission:{mission_id}"]["status"] == "attention"
            assert radar_by_id[f"mission:{mission_id}"]["status"] != "completed"
        finally:
            rt.close()


def test_scenario_5b_user_pause_and_awaiting_approval_trigger_protection(
    tmp_path: Path,
) -> None:
    """Triggers MUST refuse to fire when their mission was paused by the user or awaits approval."""
    ws = tmp_path / "ws_scenario_5b"
    ws.mkdir()
    executed_priv: list[dict[str, Any]] = []

    class _GateModel:
        model = "fake-gate-5b"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "call gated tool",
                        "tool_calls": [
                            {
                                "tool_name": "publish_external_notice",
                                "arguments": {"summary": "维护公告"},
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=15,
                completion_tokens=15,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _GateModel(),
        )
        try:
            _register_privileged_tool(rt, name="publish_external_notice", executed_log=executed_priv)

            # 1. User-paused mission protection
            m_paused = rt.create_mission(title="UserPausedTask", objective="定期同步文档")
            trg_p = rt.create_trigger(
                mission_id=m_paused.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
            )
            rt.pause_mission(m_paused.mission_id, actor="owner", reason="paused_by_owner")
            sessions_before = len(rt.missions.list_sessions(m_paused.mission_id))

            decisions_p = rt.triggers.tick(now_iso="2026-12-11T05:00:00Z")
            dec_p = next(d for d in decisions_p if d.trigger_id == trg_p["trigger_id"])
            assert dec_p.fired is False
            assert dec_p.reason == "mission_paused_by_user"
            assert len(rt.missions.list_sessions(m_paused.mission_id)) == sessions_before

            # 2. AWAITING_APPROVAL mission protection
            m_wait = rt.create_mission(
                title="AwaitingApprovalTask",
                objective="发布外部通知",
                constraints=MissionConstraints(
                    allowed_tools=("publish_external_notice", "fs_read", "fs_write")
                ),
            )
            res_wait = rt.run_chat(m_wait.mission_id, message="立即发布通知", wait=True)
            assert res_wait["result"]["status"] == RunState.AWAITING_APPROVAL.value

            trg_w = rt.create_trigger(
                mission_id=m_wait.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
            )
            decisions_w = rt.triggers.tick(now_iso="2026-12-11T05:05:00Z")
            dec_w = next(d for d in decisions_w if d.trigger_id == trg_w["trigger_id"])
            assert dec_w.fired is False
            assert dec_w.reason == "mission_awaiting_approval"
        finally:
            rt.close()


def test_scenario_5c_multi_instance_writer_lock_blocks_concurrent_outbox_approval(
    tmp_path: Path,
) -> None:
    """A second DotsRuntime on the same workspace loses writer lock and refuses approve_outbox()."""
    ws = tmp_path / "ws_scenario_5c"
    ws.mkdir()
    executed_priv: list[dict[str, Any]] = []

    class _ApprovalModel:
        model = "fake-lock-5c"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "trigger approval",
                        "tool_calls": [
                            {
                                "tool_name": "send_webhook_alert",
                                "arguments": {"summary": "告警通知"},
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=15,
                completion_tokens=15,
            )

    with EventStore(ws / "events.db") as store1, EventStore(ws / "events.db") as store2:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            model_factory=lambda: _ApprovalModel(),
        )
        try:
            assert rt1.has_workspace_writer_lock is True
            _register_privileged_tool(rt1, name="send_webhook_alert", executed_log=executed_priv)

            mission = rt1.create_mission(
                title="WriterLockMission",
                objective="触发外部审批动作",
                constraints=MissionConstraints(
                    allowed_tools=("send_webhook_alert", "fs_read", "fs_write")
                ),
            )
            res = rt1.run_chat(mission.mission_id, message="发送告警", wait=True)
            assert res["result"]["status"] == RunState.AWAITING_APPROVAL.value
            approvals = rt1.list_approvals(mission_id=mission.mission_id, status="AWAITING_APPROVAL")
            assert len(approvals) == 1
            outbox_id = approvals[0]["outbox_id"]

            rt2 = DotsRuntime(
                store=store2,
                workspace_root=ws,
                identity=OwnerRegistry(store2),
                model_factory=lambda: _ApprovalModel(),
            )
            try:
                assert rt2.has_workspace_writer_lock is False
                with pytest.raises(DotsRuntimeError):
                    rt2.approve_outbox(outbox_id, approved_by="owner", auto_resume=False)

                # Pending approval remains untouched and unexecuted
                still_pending = rt1.list_approvals(mission_id=mission.mission_id, status="AWAITING_APPROVAL")
                assert len(still_pending) == 1 and still_pending[0]["outbox_id"] == outbox_id
                assert executed_priv == []
            finally:
                rt2.close()
        finally:
            rt1.close()


def test_scenario_5d_legacy_mission_archive_index_backfill_on_startup(
    tmp_path: Path,
) -> None:
    """Fresh MissionManager automatically backfills mission_archive_index from legacy SessionTurnCompleted events."""
    ws = tmp_path / "ws_scenario_5d"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        blobs = ContentAddressedBlobStore(ws / "blobs")
        mm1 = MissionManager(store, blobs)
        mission = mm1.create_mission(title="LegacyArchiveMission", objective="验证历史归档迁移")
        session, _mission = mm1.start_session(mission.mission_id)

        archive_sha = sha256_text("legacy wave-1.1 session turn archive payload")
        assert len(archive_sha) == 64

        store.append(
            aggregate_id=mission.mission_id,
            execution_id=session.session_id,
            event_type="SessionTurnCompleted",
            actor="harness",
            payload={
                "mission_id": mission.mission_id,
                "session_id": session.session_id,
                "turn": 1,
                "archive_blob_sha256": archive_sha,
            },
        )

        # Simulate a pre-Wave-1.2 database where mission_archive_index has no rows
        with store.transaction() as conn:
            conn.execute("DELETE FROM mission_archive_index")

        # Instantiating a fresh MissionManager MUST automatically backfill the archive index
        mm2 = MissionManager(store, blobs)
        recovered = mm2.authorized_archive_blobs(mission.mission_id)
        assert archive_sha in recovered


def test_scenario_5e_approved_outbox_tool_execution_counted_in_delivery(
    tmp_path: Path,
) -> None:
    """Outbox-approved tool execution via approved_calls counts toward tools_executed/succeeded & EXECUTED grade."""
    ws = tmp_path / "ws_scenario_5e"
    ws.mkdir()
    executed_priv: list[dict[str, Any]] = []
    scripted: list[str] = [
        json.dumps(
            {
                "action": "tool_calls",
                "thought": "call privileged announcement tool",
                "tool_calls": [
                    {
                        "tool_name": "dispatch_release_note",
                        "arguments": {"summary": "Dae-Wings v0.7.0 发布"},
                    }
                ],
            },
            ensure_ascii=False,
        ),
        # Resume turn: model invokes NO additional tools, only confirms completion
        json.dumps(
            {
                "action": "final",
                "thought": "approved external call already ran",
                "answer": "审批通过的发布公告已成功发送。",
            },
            ensure_ascii=False,
        ),
    ]

    class _ApprovedToolModel:
        model = "fake-outbox-5e"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=scripted.pop(0),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=20,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ApprovedToolModel(),
        )
        try:
            _register_privileged_tool(rt, name="dispatch_release_note", executed_log=executed_priv)
            mission = rt.create_mission(
                title="ApprovedReleaseNote",
                objective="审批并发送版本发布公告",
                constraints=MissionConstraints(
                    allowed_tools=("dispatch_release_note", "fs_read", "fs_write")
                ),
            )
            first_res = rt.run_chat(mission.mission_id, message="请发送版本发布公告", wait=True)
            assert first_res["result"]["status"] == RunState.AWAITING_APPROVAL.value
            assert len(first_res["result"]["pending_outbox_ids"]) == 1
            outbox_id = first_res["result"]["pending_outbox_ids"][0]
            assert executed_priv == []

            approved = rt.approve_outbox(
                outbox_id,
                approved_by="owner",
                auto_resume=True,
                wait=True,
            )
            assert len(executed_priv) == 1
            resumed = approved["resumed"]
            assert resumed is not None
            assert resumed["result"]["tools_executed"] >= 1
            assert resumed["result"]["tools_succeeded"] >= 1
            assert resumed["delivery"]["grade"] == DeliveryGrade.EXECUTED.value
            assert resumed["delivery"]["grade"] != DeliveryGrade.REPLIED.value
        finally:
            rt.close()


# --------------------------------------------------------------------------- Scenario 6
def test_scenario_6_consecutive_async_failures_exponential_backoff_restart_and_recovery(
    tmp_path: Path,
) -> None:
    """Two consecutive async failures accumulate consecutive_failures==2, enforce 2^2 backoff across restart, then recover cleanly."""
    ws = tmp_path / "ws_scenario_6"
    ws.mkdir()
    state = {"fail": True, "calls": 0, "wrote": False, "check_hash": ""}

    class _FlakyAsyncModel:
        model = "fake-backoff-s6"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            state["calls"] += 1
            if state["fail"]:
                raise RuntimeError(f"upstream_model_timeout_{state['calls']}")
            if not state["wrote"]:
                state["wrote"] = True
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write verified health report",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": "drafts/health-check.md",
                                        "content": (
                                            "# 健康检查报告\n"
                                            f"- 核心服务响应正常 [来源: sources/check.md @{state['check_hash']}]\n"
                                        ),
                                    },
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "recovered cleanly",
                        "answer": "已写入 `drafts/health-check.md`，系统恢复正常。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=15,
                completion_tokens=15,
            )

    with EventStore(ws / "events.db") as store:
        rt1 = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _FlakyAsyncModel(),
        )
        try:
            trg = rt1.create_trigger(
                mission_id="auto",
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
                timezone="Asia/Shanghai",
                name="健康巡检指数退避测试",
                task_goal="核验 sources/check.md 并输出 drafts/health-check.md",
                output_path="drafts/health-check.md",
                notify_mode="attention_only",
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]

            m_ws = rt1._mission_workspace_dir(mid)
            (m_ws / "sources").mkdir(parents=True, exist_ok=True)
            check_text = "# 节点探测\n\n所有核心节点延迟正常。\n"
            (m_ws / "sources" / "check.md").write_text(check_text, encoding="utf-8")
            state["check_hash"] = short_hash(sha256_text(check_text))

            # --- Failure #1 ---
            t0_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            dec1 = rt1.triggers.tick(now_iso=t0_iso)
            assert len(dec1) == 1 and dec1[0].fired is True

            runs1 = _wait_for_trigger_run(
                rt1,
                tid,
                predicate=lambda rs: len(rs) >= 1 and rs[0].status == "FAILED",
            )
            assert runs1[0].status == "FAILED"
            assert runs1[0].execution_status == "FAILED"
            rec1 = rt1.triggers.get_trigger(tid)
            assert rec1 is not None and rec1.fires_today == 0
            desc1 = rt1.triggers.describe_trigger(rec1)
            assert desc1["consecutive_failures"] == 1
            fail1_dt = datetime.fromisoformat(runs1[0].finished_at.replace("Z", "+00:00"))

            # Ensure wall-clock fail2_dt is strictly > fail1_dt + 2s so (fail2_dt + 90s) - (fail1_dt + 61s) > 30s
            time.sleep(2.1)

            # --- Failure #2 past 1x backoff (30 * 2^1 = 60s) ---
            t1_iso = (fail1_dt + timedelta(seconds=61)).strftime("%Y-%m-%dT%H:%M:%SZ")
            dec2 = rt1.triggers.tick(now_iso=t1_iso)
            assert len(dec2) == 1 and dec2[0].fired is True

            runs2 = _wait_for_trigger_run(
                rt1,
                tid,
                predicate=lambda rs: len(rs) >= 2 and rs[0].status == "FAILED",
            )
            assert runs2[0].status == "FAILED"
            assert runs2[0].execution_status == "FAILED"
            rec2 = rt1.triggers.get_trigger(tid)
            assert rec2 is not None and rec2.fires_today == 0
            desc2 = rt1.triggers.describe_trigger(rec2)
            assert desc2["consecutive_failures"] == 2, (
                f"Dispatch must NOT prematurely reset consecutive_failures; got {desc2['consecutive_failures']}"
            )
            fail2_dt = datetime.fromisoformat(runs2[0].finished_at.replace("Z", "+00:00"))

            # Firing at last_failure + 90s (< 30 * 2^2 = 120s) MUST be blocked with backoff_cooling!
            t_blocked_iso = (fail2_dt + timedelta(seconds=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
            blocked_before_restart = rt1.triggers.tick(now_iso=t_blocked_iso)
            assert len(blocked_before_restart) == 1
            assert blocked_before_restart[0].fired is False
            assert blocked_before_restart[0].reason == "backoff_cooling"
        finally:
            rt1.close()

        # --- Restart fresh DotsRuntime / TriggerDaemon on the SAME DB ---
        rt2 = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _FlakyAsyncModel(),
        )
        try:
            rec_restarted = rt2.triggers.get_trigger(tid)
            assert rec_restarted is not None
            desc_restarted = rt2.triggers.describe_trigger(rec_restarted)
            assert desc_restarted["consecutive_failures"] == 2

            blocked_after_restart = rt2.triggers.tick(now_iso=t_blocked_iso)
            assert len(blocked_after_restart) == 1
            assert blocked_after_restart[0].fired is False
            assert blocked_after_restart[0].reason == "backoff_cooling"

            # --- Clean recovery past 120s backoff ---
            state["fail"] = False
            t_recover_iso = (fail2_dt + timedelta(seconds=130)).strftime("%Y-%m-%dT%H:%M:%SZ")
            dec_recover = rt2.triggers.tick(now_iso=t_recover_iso)
            assert len(dec_recover) == 1 and dec_recover[0].fired is True

            runs3 = _wait_for_trigger_run(
                rt2,
                tid,
                predicate=lambda rs: len(rs) >= 3 and rs[0].status == "SUCCEEDED",
            )
            assert runs3[0].status == "SUCCEEDED"
            assert runs3[0].execution_status == "COMPLETED"
            assert runs3[0].delivery_grade == DeliveryGrade.VERIFIED.value
            rec_recovered = rt2.triggers.get_trigger(tid)
            assert rec_recovered is not None
            assert rt2.triggers.describe_trigger(rec_recovered)["consecutive_failures"] == 0
        finally:
            rt2.close()


# --------------------------------------------------------------------------- Scenario 7
def test_scenario_7_android_offline_re_pairing_non_duplicate_and_batched_triggers_api(
    tmp_path: Path,
) -> None:
    """Offline Android result survives same-server re-pairing without duplicate execution; Kotlin & batched triggers contracts hold."""
    ws = tmp_path / "ws_scenario_7"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))

    class _SimplePatrolModel:
        model = "fake-s7-patrol"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "clean patrol",
                        "answer": "巡检完成，一切正常。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=10,
                completion_tokens=10,
            )

    with TestClient(app) as client:
        # 7A. Pair dev_old -> queue action -> approve -> claim with dev_old
        pair_old = client.post(
            "/api/dots/mobile/devices",
            json={"name": "Pixel Old", "platform": "android"},
        )
        assert pair_old.status_code == 201
        dev_old = pair_old.json()["device"]["device_id"]

        queued = client.post(
            "/api/dots/mobile/actions",
            json={
                "device_id": dev_old,
                "target_app": "WeChat",
                "action_kind": "tap_text",
                "payload": {"text": "发送"},
                "reason": "发送已审批周报",
            },
        )
        assert queued.status_code == 201
        action = queued.json()["action"]
        action_id = action["action_id"]
        assert action["status"] == "AWAITING_APPROVAL"

        approved = client.post(
            f"/api/dots/mobile/actions/{action_id}/approve",
            json={"approved_by": "owner"},
        )
        assert approved.status_code == 200
        assert approved.json()["action"]["status"] == "APPROVED"

        claimed_resp = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": dev_old, "limit": 5, "lease_sec": 90},
        )
        assert claimed_resp.status_code == 200
        claimed_list = claimed_resp.json()["actions"]
        assert len(claimed_list) == 1
        claimed = claimed_list[0]
        tok1 = claimed["claim_token"]
        attempt_id = claimed["attempt_id"]
        assert tok1
        assert attempt_id == f"{action_id}:att1"
        assert claimed["claimed_by_device_id"] == dev_old

        # Pair a brand-new device dev_new on the SAME server (simulating phone re-pair while offline)
        pair_new = client.post(
            "/api/dots/mobile/devices",
            json={"name": "Pixel Re-Paired", "platform": "android"},
        )
        assert pair_new.status_code == 201
        dev_new = pair_new.json()["device"]["device_id"]
        assert dev_new != dev_old

        # Reporting queued offline result with WRONG dev_new MUST be rejected (409 conflict)!
        wrong_report = client.post(
            f"/api/dots/mobile/actions/{action_id}/result",
            json={
                "ok": True,
                "result_summary": "已点击发送按钮",
                "claim_token": tok1,
                "device_id": dev_new,
                "attempt_id": attempt_id,
            },
        )
        assert wrong_report.status_code == 409

        # Reporting queued offline result using ORIGINAL claiming dev_old + tok1 + attempt_id SUCCEEDS!
        good_report = client.post(
            f"/api/dots/mobile/actions/{action_id}/result",
            json={
                "ok": True,
                "result_summary": "已点击发送按钮",
                "claim_token": tok1,
                "device_id": dev_old,
                "attempt_id": attempt_id,
            },
        )
        assert good_report.status_code == 200
        executed_action = good_report.json()["action"]
        assert executed_action["status"] == "EXECUTED"
        assert executed_action["result_summary"] == "已点击发送按钮"

        # Non-duplicate execution guarantee: neither dev_old nor dev_new can claim the action again!
        reclaim_old = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": dev_old, "limit": 5, "lease_sec": 90},
        )
        reclaim_new = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": dev_new, "limit": 5, "lease_sec": 90},
        )
        assert reclaim_old.status_code == 200 and reclaim_old.json()["actions"] == []
        assert reclaim_new.status_code == 200 and reclaim_new.json()["actions"] == []

        # 7B. Batched GET /api/dots/triggers returns describe_all_triggers with separated receipt statuses
        app.state.daedalus.dots.set_model_factory(lambda: _SimplePatrolModel())
        r_weekly = client.post(
            "/api/dots/triggers",
            json={"mission_id": "auto", "template_id": "weekly_report", "timezone": "Asia/Shanghai"},
        )
        r_patrol = client.post(
            "/api/dots/triggers",
            json={"mission_id": "auto", "template_id": "hourly_patrol", "timezone": "Asia/Shanghai"},
        )
        assert r_weekly.status_code == 201 and r_patrol.status_code == 201
        patrol_tid = r_patrol.json()["trigger"]["trigger_id"]

        app.state.daedalus.dots.triggers.tick(now_iso="2026-12-11T03:00:00Z")
        _wait_for_trigger_run(
            app.state.daedalus.dots,
            patrol_tid,
            predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
        )

        listed = client.get("/api/dots/triggers")
        assert listed.status_code == 200
        body = listed.json()
        assert len(body["triggers"]) == 2
        assert body["triggers"] == app.state.daedalus.dots.triggers.describe_all_triggers()

        patrol_item = next(t for t in body["triggers"] if t["trigger_id"] == patrol_tid)
        last_run = patrol_item["last_run"]
        assert last_run is not None
        assert "dispatch_status" in last_run and last_run["dispatch_status"] == "DISPATCHED"
        assert "execution_status" in last_run and last_run["execution_status"] == "COMPLETED"
        assert "delivery_grade" in last_run and last_run["delivery_grade"]
        assert "status" in last_run

    # 7C. Android Kotlin protocol & client contract verification
    android_main = REPO_ROOT / "android/app/src/main/java/com/daewings/android"
    android_test = REPO_ROOT / "android/app/src/test/java/com/daewings/android"

    protocol_kt = (android_main / "WingsProtocol.kt").read_text(encoding="utf-8")
    api_client_kt = (android_main / "WingsApiClient.kt").read_text(encoding="utf-8")
    protocol_test_kt = (android_test / "WingsProtocolTest.kt").read_text(encoding="utf-8")

    # WingsProtocol.kt defines resolveReportDeviceId(recordDeviceId, targetDeviceId) preferring recordDeviceId
    resolve_match = re.search(
        r"fun\s+resolveReportDeviceId\s*\(\s*recordDeviceId\s*:\s*String\s*,\s*targetDeviceId\s*:\s*String\s*\)\s*:\s*String\s*\{([\s\S]*?)\n    \}",
        protocol_kt,
    )
    assert resolve_match is not None, "WingsProtocol.kt missing resolveReportDeviceId(recordDeviceId, targetDeviceId)"
    resolve_body = resolve_match.group(1)
    assert "recordDeviceId" in resolve_body and "targetDeviceId" in resolve_body
    assert "isNotEmpty()" in resolve_body or "isNotBlank()" in resolve_body

    # WingsApiClient.kt routes reportActionResult device_id through WingsProtocol.resolveReportDeviceId
    assert "WingsProtocol.resolveReportDeviceId(" in api_client_kt
    assert "recordDeviceId = deviceId" in api_client_kt
    assert "targetDeviceId = target?.deviceId" in api_client_kt
    assert '.put("device_id", reportDeviceId)' in api_client_kt

    # WingsProtocolTest.kt tests resolveReportDeviceId preserving dev_old over dev_new across re-pairing
    assert 'WingsProtocol.resolveReportDeviceId("dev_old", "dev_new")' in protocol_test_kt
    assert 'WingsProtocol.resolveReportDeviceId("", "dev_new")' in protocol_test_kt
    assert "WingsProtocol.resolveReportDeviceId(rec.deviceId," in protocol_test_kt
