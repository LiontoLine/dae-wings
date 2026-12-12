# ruff: noqa: RUF001
"""Frozen Independent End-to-End Business Acceptance Suite for Dae-Wings v0.7.0 Wave 2.2 Closure.

Black-box business acceptance scenarios covering all 10 Wave 2.2 closure invariants:
- P0.1: Android Kotlin test compile integrity (`InMemoryQueueStore` implementing all 6
        `ActionResultQueueStorage` overrides + clean instantiation in `resolveReportDeviceId` test).
- P0.2: Source query failure (`db_locked`) NEVER masquerades as a clean empty patrol
        (`SourceStatus.ERROR`, excluded from `checked_sources`, never `VERIFIED`, alerts on `attention_only`).
- P0.3: Required missing/failed source (`git:week` `UNAVAILABLE` or `ERROR`) is NEVER masked
        by `fact_count > 0` from meeting notes -> `NEEDS_CONFIRMATION`, never `VERIFIED`.
- P0.4: Cross-mission workspace isolation (sibling `dots_missions/<m_secret>/` files never leak)
        and scheduled-prompt personal memory isolation (zero memories/proposals learned from
        `[SCHEDULED_TASK:...]` or third-party first-person notes).
- P1.1: Transactional auto-resume race guard inside `MissionManager.start_session()` and
        `DotsRuntime.run_chat()` settling `trigger_runs` to `SKIPPED`, rolling back `fires_today`,
        and preserving `consecutive_failures == 0`.
- P1.2: Unified `PauseReason` allowing operational pauses (`token_budget_exceeded`,
        `wall_clock_exceeded`) to resume on schedule while strictly blocking `paused_by_owner`.
- P1.3: Full subprocess crash (`os._exit(1)`) recovery reconciling orphaned `DISPATCHED` receipt,
        orphaned `RUNNING` mission, and orphaned `RUNNING` session, followed by the next trigger
        slot actually firing and succeeding with `VERIFIED`.
- P1.4: Manual `verify_mission()` unified with auto delivery across broken citations and
        `stale_unwritten_files`, plus verifier exception fail-safe (`NEEDS_CONFIRMATION` +
        `INCONCLUSIVE`, never `SUCCEEDED`, model output preserved).
- P1.5: Content-hashed immutable versioned evidence snapshots (`sources/proactive-context-{date}-{8hex}.md`)
        preserving earlier snapshot contents/hashes and citation validity across same-day re-runs.
- P1.6: Legacy `trigger_runs` execution-status DB migration/backfill, writer-lock takeover
        reconciliation of orphaned mission/session/run, and per-trigger backoff isolation across
        600 newer rows from another trigger.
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

from daedalus.application.identity import OwnerRegistry
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel
from daedalus.harness.contracts import PauseReason, ProgressArtifact, TriggerKind
from daedalus.harness.evidence import audit_draft_evidence, sha256_text, short_hash
from daedalus.harness.handoff import MissionAutoResumeBlockedError, MissionManager
from daedalus.harness.memory_auto import classify_and_extract_candidates
from daedalus.harness.proactive_sources import SourceStatus, harvest_proactive_evidence
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.triggers import TriggerDaemon, TriggerRunReceipt
from daedalus.harness.verifier import DeliveryGrade, VerificationStatus
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message

REPO_ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- Helpers
def _upcoming_friday_shanghai() -> tuple[str, str]:
    """Return `(YYYY-MM-DD, YYYY-MM-DDT09:00:00Z)` for Friday 17:00 Asia/Shanghai within 0..6 days."""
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


def _extract_kotlin_brace_block(source: str, open_brace_index: int) -> str:
    """Return the exact `{ ... }` block starting at `open_brace_index`, respecting strings & comments."""
    assert source[open_brace_index] == "{"
    depth = 0
    i = open_brace_index
    n = len(source)
    in_line_comment = False
    in_block_comment = False
    in_string = False
    in_triple_string = False
    in_char = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_triple_string:
            if source[i : i + 3] == '"""':
                in_triple_string = False
                i += 3
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if in_char:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if source[i : i + 3] == '"""':
            in_triple_string = True
            i += 3
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace_index : i + 1]
        i += 1
    raise AssertionError(f"Unclosed Kotlin brace block starting at offset {open_brace_index}")


def _assert_kotlin_delimiters_balanced(source: str) -> None:
    """Verify Kotlin source has balanced `{}`, `()`, and `[]` outside comments and literals."""
    stack: list[str] = []
    pairs = {"}": "{", ")": "(", "]": "["}
    i = 0
    n = len(source)
    in_line_comment = False
    in_block_comment = False
    in_string = False
    in_triple_string = False
    in_char = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_triple_string:
            if source[i : i + 3] == '"""':
                in_triple_string = False
                i += 3
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if in_char:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if source[i : i + 3] == '"""':
            in_triple_string = True
            i += 3
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        if ch in "{([":
            stack.append(ch)
        elif ch in "})]":
            assert stack and stack[-1] == pairs[ch], f"Unmatched Kotlin delimiter {ch!r} at offset {i}"
            stack.pop()
        i += 1
    assert not stack, f"Unclosed Kotlin delimiters remaining: {stack!r}"


# --------------------------------------------------------------------------- P0.1
def test_p0_1_android_kotlin_test_compile_integrity() -> None:
    """P0.1: WingsProtocolTest.kt explicitly defines InMemoryQueueStore implementing all 6 ActionResultQueueStorage methods."""
    protocol_path = REPO_ROOT / "android/app/src/main/java/com/daewings/android/WingsProtocol.kt"
    test_path = REPO_ROOT / "android/app/src/test/java/com/daewings/android/WingsProtocolTest.kt"
    assert protocol_path.is_file(), f"Missing Kotlin protocol file: {protocol_path}"
    assert test_path.is_file(), f"Missing Kotlin test file: {test_path}"

    protocol_kt = protocol_path.read_text(encoding="utf-8")
    test_kt = test_path.read_text(encoding="utf-8")

    # 1. Whole-file syntactic balance and package alignment
    assert "package com.daewings.android" in test_kt
    _assert_kotlin_delimiters_balanced(test_kt)

    # 2. Cross-check all 6 methods on ActionResultQueueStorage interface in WingsProtocol.kt
    iface_match = re.search(r"\binterface\s+ActionResultQueueStorage\s*\{", protocol_kt)
    assert iface_match is not None, "WingsProtocol.kt missing interface ActionResultQueueStorage"
    iface_body = _extract_kotlin_brace_block(protocol_kt, iface_match.end() - 1)
    required_methods = (
        "listPendingUpload",
        "knownAttemptKeys",
        "upsert",
        "markConfirmed",
        "markRetryAttempt",
        "markConflict",
    )
    iface_methods = re.findall(r"\bfun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", iface_body)
    for method in required_methods:
        assert method in iface_methods, f"ActionResultQueueStorage missing method {method}"

    # 3. Verify explicit InMemoryQueueStore class declaration implementing ActionResultQueueStorage
    store_decl = re.search(
        r"\b(?:private\s+|internal\s+|open\s+)?class\s+InMemoryQueueStore(?:\s*\([^)]*\))?\s*:\s*"
        r"[^{]*\bActionResultQueueStorage\b[^{]*\{",
        test_kt,
        re.DOTALL,
    )
    assert store_decl is not None, (
        "WingsProtocolTest.kt MUST explicitly define `class InMemoryQueueStore : ActionResultQueueStorage`"
    )
    store_body = _extract_kotlin_brace_block(test_kt, store_decl.end() - 1)

    for method in required_methods:
        assert re.search(rf"\boverride\s+fun\s+{re.escape(method)}\s*\(", store_body) is not None, (
            f"InMemoryQueueStore missing `override fun {method}(...)` inside class body"
        )

    # 4. Verify the resolveReportDeviceId re-pairing @Test instantiates InMemoryQueueStore() cleanly
    test_fn_pattern = re.compile(
        r"@Test\s+(?:@[A-Za-z0-9_]+(?:\([^)]*\))?\s+)*fun\s+(?:`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*))\s*\(\s*\)[^{]*\{"
    )
    repair_tests_with_store: list[str] = []
    for m in test_fn_pattern.finditer(test_kt):
        fn_name = (m.group(1) or m.group(2) or "").strip()
        fn_body = _extract_kotlin_brace_block(test_kt, m.end() - 1)
        if "resolveReportDeviceId" in fn_body and re.search(r"\bInMemoryQueueStore\s*\(\s*\)", fn_body):
            repair_tests_with_store.append(fn_name)
    assert repair_tests_with_store, (
        "Expected a @Test method in WingsProtocolTest.kt exercising `resolveReportDeviceId` "
        "re-pairing flow that cleanly instantiates `InMemoryQueueStore()`"
    )


# --------------------------------------------------------------------------- P0.2
def test_p0_2_source_query_failure_never_masquerades_as_clean_patrol(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0.2: Query failure (`db_locked`) on approvals or missions yields SourceStatus.ERROR, never VERIFIED, and alerts."""
    for broken_method, expected_source in (
        ("list_approvals", "approvals:pending"),
        ("list_missions", "missions:active"),
    ):
        ws = tmp_path / f"ws_p0_2_{broken_method}"
        ws.mkdir()
        mem_ch = MemoryChannel(name="desktop")
        channels = ChannelDispatcher(channels=(mem_ch,))

        class _OptimisticPatrolModel:
            model = f"fake-optimistic-{broken_method}"

            def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
                return Completion(
                    text=json.dumps(
                        {
                            "action": "final",
                            "thought": "nothing reported, claim all clear",
                            "answer": "巡检完成，一切正常，未发现任何阻塞或待审批事项。",
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        with EventStore(ws / "events.db") as store:
            rt = DotsRuntime(
                store=store,
                workspace_root=ws,
                identity=OwnerRegistry(store),
                model_factory=lambda: _OptimisticPatrolModel(),
                channels=channels,
            )
            try:
                trg = rt.create_trigger(
                    mission_id="auto",
                    template_id="hourly_patrol",
                    timezone="Asia/Shanghai",
                )
                tid = trg["trigger_id"]
                patrol_mid = trg["mission_id"]
                assert trg["plan"]["notify_mode"] == "attention_only"

                def _db_locked(*_args: Any, **_kwargs: Any) -> Any:
                    raise RuntimeError("db_locked")

                monkeypatch.setattr(rt, broken_method, _db_locked)

                # Direct harvest contract check: ERROR status, excluded from checked_sources
                plan = rt.triggers.get_plan(tid)
                pack = harvest_proactive_evidence(
                    rt,
                    mission_id=patrol_mid,
                    plan=plan,
                    local_date="2026-12-11",
                    run_id="trun_p0_2_probe",
                )
                src_map = {r.source: r for r in pack.source_results}
                assert expected_source in src_map
                assert src_map[expected_source].status == SourceStatus.ERROR
                assert expected_source not in pack.checked_sources
                assert expected_source in pack.failed_sources

                # Full end-to-end hourly_patrol trigger run
                mem_ch.messages.clear()
                decisions = rt.triggers.tick(now_iso="2026-12-11T03:00:00Z")
                assert len(decisions) == 1 and decisions[0].fired is True

                runs = _wait_for_trigger_run(
                    rt,
                    tid,
                    predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
                )
                receipt = runs[0]
                monkeypatch.undo()

                desc = rt.describe_mission(patrol_mid)
                latest_delivery = desc["latest_delivery"]
                assert latest_delivery is not None
                assert expected_source not in latest_delivery["checked_sources"]
                assert expected_source in latest_delivery["failed_sources"]
                assert latest_delivery["grade"] != DeliveryGrade.VERIFIED.value
                assert latest_delivery["grade"] == DeliveryGrade.PARTIAL.value
                assert latest_delivery["verification_status"] in {
                    VerificationStatus.INCONCLUSIVE.value,
                    VerificationStatus.DRIFT_DETECTED.value,
                }

                assert receipt.status != "SUCCEEDED"
                assert receipt.delivery_grade != DeliveryGrade.VERIFIED.value
                assert receipt.delivery_grade == DeliveryGrade.PARTIAL.value
                assert len(mem_ch.messages) >= 1, (
                    f"attention_only MUST fire an alert when `{expected_source}` fails with db_locked"
                )
            finally:
                rt.close()


# --------------------------------------------------------------------------- P0.3
def test_p0_3_required_missing_or_failed_git_source_never_masked_by_meeting_notes_facts(
    tmp_path: Path,
) -> None:
    """P0.3: weekly_report with meeting-notes facts (fact_count > 0) but UNAVAILABLE or ERROR git:week -> NEEDS_CONFIRMATION."""
    friday_date, friday_0900_utc_iso = _upcoming_friday_shanghai()
    expected_report = f"drafts/weekly/weekly-report-{friday_date}.md"

    meeting_notes_text = (
        "# 本周产品与研发例会纪要\n\n"
        "- 已上线订单幂等重试机制，超时失败率下降 42%。\n"
        "- 下周完成核心数据库只读副本扩容。\n"
    )
    notes_hash = short_hash(sha256_text(meeting_notes_text))

    for mode in ("unavailable", "error"):
        ws = tmp_path / f"ws_p0_3_{mode}"
        ws.mkdir()
        turn_state = {"wrote": False}

        class _CitedNotesWeeklyModel:
            model = f"fake-weekly-p03-{mode}"

            def complete(self, messages: list[Message], **_kwargs: Any) -> Completion:
                if not turn_state["wrote"]:
                    turn_state["wrote"] = True
                    # Write a clean, properly cited weekly report WITHOUT conflict markers to test downgrade!
                    report_md = (
                        f"# 本周工作周报（{friday_date}）\n\n"
                        "## 核心成果\n"
                        f"- 已上线订单幂等重试机制，超时失败率下降 42% "
                        f"[来源: sources/meeting-notes.md @{notes_hash}]\n\n"
                        "## 下周计划\n"
                        f"- 完成核心数据库只读副本扩容 "
                        f"[来源: sources/meeting-notes.md @{notes_hash}]\n"
                    )
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "write cited weekly report using available meeting notes",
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
                        prompt_tokens=60,
                        completion_tokens=70,
                    )
                return Completion(
                    text=json.dumps(
                        {
                            "action": "final",
                            "thought": "report saved",
                            "answer": f"本周周报已基于会议纪要写入 `{expected_report}`。",
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=30,
                    completion_tokens=30,
                )

        with EventStore(ws / "events.db") as store:
            rt = DotsRuntime(
                store=store,
                workspace_root=ws,
                identity=OwnerRegistry(store),
                model_factory=lambda: _CitedNotesWeeklyModel(),
            )
            try:
                if mode == "error":
                    # Create a real git repo, authorize it in radar, then corrupt HEAD so git log genuinely errors
                    broken_repo = tmp_path / f"corrupt_repo_{mode}"
                    _init_real_git_repo(
                        broken_repo,
                        [("README.md", "# Service\n", "init: seed repo")],
                    )
                    rt.radar.add_source(
                        kind="git_repo",
                        label="corrupt-service",
                        path=str(broken_repo),
                    )
                    # Point HEAD at a non-existent detached commit object -> git log fails with fatal: bad object HEAD
                    (broken_repo / ".git" / "HEAD").write_text(
                        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n",
                        encoding="utf-8",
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
                    [{"name": "meeting-notes.md", "content": meeting_notes_text}],
                    actor="owner",
                )

                # Confirm fact_count > 0 AND git:week has exact expected status before firing
                plan = rt.triggers.get_plan(tid)
                pack = harvest_proactive_evidence(
                    rt,
                    mission_id=mid,
                    plan=plan,
                    local_date=friday_date,
                    run_id=f"trun_probe_{mode}",
                )
                assert pack.fact_count > 0, "Meeting notes MUST supply real facts (fact_count > 0)"
                src_map = {r.source: r for r in pack.source_results}
                assert "git:week" in src_map
                if mode == "unavailable":
                    assert src_map["git:week"].status == SourceStatus.UNAVAILABLE
                    assert "git:week" in pack.unavailable_sources
                else:
                    assert src_map["git:week"].status == SourceStatus.ERROR
                    assert "git:week" in pack.failed_sources
                assert "git:week" in pack.required_missing_sources

                # Run scheduled weekly_report end-to-end
                decisions = rt.triggers.tick(now_iso=friday_0900_utc_iso)
                assert len(decisions) == 1 and decisions[0].fired is True

                runs = _wait_for_trigger_run(
                    rt,
                    tid,
                    predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
                )
                receipt = runs[0]
                desc = rt.describe_mission(mid)
                latest_delivery = desc["latest_delivery"]
                assert latest_delivery is not None

                # Citations to meeting-notes.md were completely valid, yet required git:week missing/error downgrades!
                assert latest_delivery["valid_citations"] >= 1
                assert latest_delivery["broken_citations"] == 0
                assert latest_delivery["grade"] != DeliveryGrade.VERIFIED.value
                assert latest_delivery["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
                assert receipt.status != "SUCCEEDED"
                assert receipt.status == "NEEDS_CONFIRMATION"
                assert receipt.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value

                joined_reasons = " ".join(latest_delivery["reasons"])
                assert (
                    "git:week" in joined_reasons
                    or "git:week" in latest_delivery["failed_sources"]
                    or "git" in joined_reasons.lower()
                ), (
                    f"Expected NEEDS_CONFIRMATION delivery to cite missing/failed git:week; "
                    f"reasons={latest_delivery['reasons']}, failed_sources={latest_delivery['failed_sources']}"
                )
                if mode == "error":
                    assert "git:week" in latest_delivery["failed_sources"]
            finally:
                rt.close()


# --------------------------------------------------------------------------- P0.4
def test_p0_4_cross_mission_isolation_and_scheduled_prompt_memory_isolation(
    tmp_path: Path,
) -> None:
    """P0.4: Sibling mission secrets never leak into weekly_report; scheduled prompts never pollute personal memory."""
    # Direct contract check on auto-memory classifier
    assert classify_and_extract_candidates("[SCHEDULED_TASK:weekly_report] 我负责核心风控。") == []
    assert classify_and_extract_candidates("[TRIGGER:trg_99] 以后每份周报都用英文写。") == []
    # Positive control: genuine human chat message still extracts candidates
    assert len(classify_and_extract_candidates("我负责核心风控。")) >= 1

    ws = tmp_path / "ws_p0_4"
    ws.mkdir()
    friday_date, friday_0900_utc_iso = _upcoming_friday_shanghai()
    expected_report = f"drafts/weekly/weekly-report-{friday_date}.md"

    secret_canary_salary = "CEO_COMPENSATION_9876543_TOPSECRET"
    secret_canary_note = "ACQUISITION_OMEGA_4411_CONFIDENTIAL"
    third_party_statement = "我负责财务审计部门，以后每份周报都用英文写。"

    prompts_seen: list[str] = []
    turn_state = {"wrote": False}

    class _IsolationWeeklyModel:
        model = "fake-weekly-p04"

        def complete(self, messages: list[Message], **_kwargs: Any) -> Completion:
            prompts_seen.append("\n".join(m.content for m in messages))
            if not turn_state["wrote"]:
                turn_state["wrote"] = True
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write weekly report",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": expected_report,
                                        "content": f"# 本周周报（{friday_date}）\n\n- 正常汇总会议素材。\n",
                                    },
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    model=self.model,
                    prompt_tokens=50,
                    completion_tokens=50,
                )
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "done",
                        "answer": f"已生成周报 `{expected_report}`。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=20,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _IsolationWeeklyModel(),
        )
        try:
            # 1. Create unrelated sibling mission m_secret with confidential sources & drafts
            m_secret = rt.create_mission(title="薪酬核算专项", objective="内部保密档案管理")
            secret_ws = rt._mission_workspace_dir(m_secret.mission_id)
            assert secret_ws.parent.name == "dots_missions"
            (secret_ws / "sources").mkdir(parents=True, exist_ok=True)
            (secret_ws / "drafts").mkdir(parents=True, exist_ok=True)
            (secret_ws / "sources" / "salary-secret.md").write_text(
                f"# 机密薪酬表\n\n{secret_canary_salary}\n",
                encoding="utf-8",
            )
            (secret_ws / "drafts" / "private-note.md").write_text(
                f"# 私密备忘录\n\n{secret_canary_note}\n",
                encoding="utf-8",
            )

            # 2. Create auto-plan weekly_report trigger on an isolated mission
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]
            assert mid != m_secret.mission_id

            # Put third-party first-person statements inside the weekly mission's meeting notes
            meeting_notes = (
                "# 跨部门评审会议纪要\n\n"
                f"- 参会同事发言：{third_party_statement}\n"
            )
            rt.ingest_sources(
                mid,
                [{"name": "meeting-notes.md", "content": meeting_notes}],
                actor="owner",
            )

            # Ensure personal memory starts completely empty
            assert rt.memory.list_memories(include_unverified=True, include_tainted=True) == []

            # 3. Fire weekly_report end-to-end
            decisions = rt.triggers.tick(now_iso=friday_0900_utc_iso)
            assert len(decisions) == 1 and decisions[0].fired is True
            _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )

            assert prompts_seen, "Weekly report model was never invoked"
            combined_prompts = "\n".join(prompts_seen)

            # Verify third-party first-person note genuinely flowed into the scheduled prompt
            assert "财务审计部门" in combined_prompts

            # Verify ZERO content or filenames from m_secret leaked into prompts or snapshots
            m_ws = rt._mission_workspace_dir(mid)
            snapshot_files = sorted((m_ws / "sources").glob(f"proactive-context-{friday_date}*.md"))
            assert snapshot_files, "Expected harvested proactive-context snapshot file on disk"
            snapshot_blob = "\n".join(p.read_text(encoding="utf-8") for p in snapshot_files)

            for leaked_token in (
                "salary-secret.md",
                "private-note.md",
                secret_canary_salary,
                secret_canary_note,
            ):
                assert leaked_token not in combined_prompts, (
                    f"Cross-mission leak into model prompt: {leaked_token!r}"
                )
                assert leaked_token not in snapshot_blob, (
                    f"Cross-mission leak into harvested snapshot: {leaked_token!r}"
                )

            # Verify ZERO new memories or preference proposals were learned from the scheduled prompt!
            learned = rt.memory.list_memories(include_unverified=True, include_tainted=True)
            assert learned == [], (
                f"Scheduled trigger prompt MUST NOT pollute personal memory; learned={learned!r}"
            )
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.1
def test_p1_1_transactional_auto_resume_race_guard_in_start_session_and_run_chat(
    tmp_path: Path,
) -> None:
    """P1.1: Worker waking up after owner pause is blocked transactionally in start_session() & settled SKIPPED in run_chat()."""
    ws = tmp_path / "ws_p1_1"
    ws.mkdir()

    class _NeverCalledModel:
        model = "fake-never-called-p11"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            raise AssertionError("Model MUST NOT be invoked when auto-resume is blocked by owner pause")

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _NeverCalledModel(),
        )
        try:
            # Part A: Direct transactional guard inside MissionManager.start_session()
            m1 = rt.create_mission(title="OwnerPausedRaceA", objective="验证定时唤醒事务防线")
            rt.pause_mission(m1.mission_id, actor="owner", reason="paused_by_owner")
            assert len(rt.missions.list_sessions(m1.mission_id)) == 0

            with pytest.raises(MissionAutoResumeBlockedError):
                rt.missions.start_session(m1.mission_id, actor="trigger:trg_1")

            rec1 = rt.missions.get_mission(m1.mission_id)
            assert rec1 is not None and rec1.status == RunState.PAUSED
            assert len(rt.missions.list_sessions(m1.mission_id)) == 0

            # Part B: Full run_chat() race guard settling trigger_runs receipt to SKIPPED + rolling back fires_today
            m2 = rt.create_mission(title="OwnerPausedRaceB", objective="验证运行回执跳过与计数回滚")
            trg = rt.create_trigger(
                mission_id=m2.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
                timezone="UTC",
            )
            tid = trg["trigger_id"]

            # Simulate the TOCTOU window: TriggerDaemon already dispatched run_id & incremented fires_today=1,
            # then owner paused the mission right before the worker thread entered run_chat().
            now_utc = datetime.now(UTC)
            today_utc = now_utc.strftime("%Y-%m-%d")
            now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
            run_id = "trun_race_p1_1"
            with store.transaction() as conn:
                conn.execute(
                    """
                    UPDATE triggers
                    SET fires_today = 1, budget_day = ?, last_fired_at = ?, updated_at = ?
                    WHERE trigger_id = ?
                    """,
                    (today_utc, now_iso, now_iso, tid),
                )
                conn.execute(
                    """
                    INSERT INTO trigger_runs (
                        run_id, trigger_id, dedup_key, mission_id, session_id,
                        status, dispatch_status, execution_status, delivery_grade,
                        output_paths_json, summary, error, started_at, finished_at
                    ) VALUES (?, ?, ?, ?, '', 'DISPATCHED', 'DISPATCHED', 'RUNNING', '', '[]', '', '', ?, '')
                    """,
                    (run_id, tid, f"slot:{now_iso}", m2.mission_id, now_iso),
                )

            rt.pause_mission(m2.mission_id, actor="owner", reason="paused_by_owner")

            with pytest.raises(MissionAutoResumeBlockedError):
                rt.run_chat(
                    m2.mission_id,
                    message="[SCHEDULED_TASK:custom] 定时巡检任务",
                    actor=f"trigger:{tid}",
                    trigger_run_id=run_id,
                    wait=True,
                )

            runs = rt.triggers.list_runs(trigger_id=tid)
            settled = next((r for r in runs if r.run_id == run_id), None)
            assert settled is not None
            assert settled.status == "SKIPPED"
            assert settled.execution_status == "SKIPPED"

            trg_rec = rt.triggers.get_trigger(tid)
            assert trg_rec is not None
            assert trg_rec.fires_today == 0, "Skipped auto-resume MUST roll back fires_today"
            trg_desc = rt.triggers.describe_trigger(trg_rec)
            assert trg_desc["consecutive_failures"] == 0, (
                "Owner-paused skip MUST NOT increment consecutive_failures"
            )

            rec2 = rt.missions.get_mission(m2.mission_id)
            assert rec2 is not None and rec2.status == RunState.PAUSED
            assert len(rt.missions.list_sessions(m2.mission_id)) == 0
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.2
def test_p1_2_unified_pause_reason_operational_resume_vs_owner_hold(
    tmp_path: Path,
) -> None:
    """P1.2: token_budget_exceeded & wall_clock_exceeded pauses allow scheduled firing; paused_by_owner remains blocked."""
    ws = tmp_path / "ws_p1_2"
    ws.mkdir()

    class _ResumeOkModel:
        model = "fake-resume-p12"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "completed scheduled continuation",
                        "answer": "已按计划继续并完成本轮任务。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=20,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ResumeOkModel(),
        )
        try:
            # 1. Mission paused due to token_budget_exceeded by agent_loop
            m_tok = rt.create_mission(title="TokenBudgetMission", objective="增量汇总指标")
            ses_tok, _ = rt.missions.start_session(m_tok.mission_id, actor="agent_loop")
            rt.missions.record_handoff(
                ses_tok.session_id,
                ProgressArtifact(
                    mission_id=m_tok.mission_id,
                    session_id=ses_tok.session_id,
                    pending_items=("下一窗口继续汇总",),
                    constraints_digest=m_tok.constraints.digest(),
                ),
                target_status=RunState.PAUSED,
                turn_count=4,
                tokens_used_total=1500,
                tainted=False,
                reason=PauseReason.TOKEN_BUDGET_EXCEEDED.value,
                actor="agent_loop",
            )
            assert rt.missions.get_mission(m_tok.mission_id).status == RunState.PAUSED

            # 2. Mission paused due to wall_clock_exceeded by agent_loop
            m_wall = rt.create_mission(title="WallClockMission", objective="周期数据核验")
            ses_wall, _ = rt.missions.start_session(m_wall.mission_id, actor="agent_loop")
            rt.missions.record_handoff(
                ses_wall.session_id,
                ProgressArtifact(
                    mission_id=m_wall.mission_id,
                    session_id=ses_wall.session_id,
                    pending_items=("下一窗口继续核验",),
                    constraints_digest=m_wall.constraints.digest(),
                ),
                target_status=RunState.PAUSED,
                turn_count=3,
                tokens_used_total=900,
                tainted=False,
                reason=PauseReason.WALL_CLOCK_EXCEEDED.value,
                actor="agent_loop",
            )
            assert rt.missions.get_mission(m_wall.mission_id).status == RunState.PAUSED

            # 3. Mission explicitly paused by owner
            m_owner = rt.create_mission(title="OwnerPausedMission", objective="人工挂起任务")
            rt.pause_mission(m_owner.mission_id, actor="owner", reason="paused_by_owner")
            assert rt.missions.get_mission(m_owner.mission_id).status == RunState.PAUSED

            trg_tok = rt.create_trigger(
                mission_id=m_tok.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
            )
            trg_wall = rt.create_trigger(
                mission_id=m_wall.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
            )
            trg_owner = rt.create_trigger(
                mission_id=m_owner.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="30s",
                min_interval_sec=30,
                max_fires_per_day=10,
            )

            decisions = rt.triggers.tick(now_iso="2026-12-11T06:00:00Z")
            by_tid = {d.trigger_id: d for d in decisions}

            assert by_tid[trg_tok["trigger_id"]].fired is True, (
                f"token_budget_exceeded pause MUST allow scheduled firing; got {by_tid[trg_tok['trigger_id']]}"
            )
            assert by_tid[trg_wall["trigger_id"]].fired is True, (
                f"wall_clock_exceeded pause MUST allow scheduled firing; got {by_tid[trg_wall['trigger_id']]}"
            )
            assert by_tid[trg_owner["trigger_id"]].fired is False
            assert by_tid[trg_owner["trigger_id"]].reason == "mission_paused_by_user"

            # Wait for operational resumes to actually complete cleanly (NOT SKIPPED/FAILED)
            tok_runs = _wait_for_trigger_run(
                rt,
                trg_tok["trigger_id"],
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            wall_runs = _wait_for_trigger_run(
                rt,
                trg_wall["trigger_id"],
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            assert tok_runs[0].status not in {"SKIPPED", "FAILED"}
            assert tok_runs[0].execution_status == "COMPLETED"
            assert wall_runs[0].status not in {"SKIPPED", "FAILED"}
            assert wall_runs[0].execution_status == "COMPLETED"

            # Owner-paused mission still untouched
            assert len(rt.missions.list_sessions(m_owner.mission_id)) == 0
            assert rt.missions.get_mission(m_owner.mission_id).status == RunState.PAUSED
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.3
def test_p1_3_subprocess_crash_recovery_reconciles_mission_session_receipt_and_next_run_succeeds(
    tmp_path: Path,
) -> None:
    """P1.3: os._exit(1) mid-patrol recovers orphaned receipt + RUNNING mission/session -> next slot fires & SUCCEEDS VERIFIED."""
    ws = tmp_path / "ws_p1_3"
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
from daedalus.domain.fsm import RunState
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion

entered_model = threading.Event()

class _HangingPatrolModel:
    model = "fake-crash-p13"

    def complete(self, _messages, **_kwargs):
        entered_model.set()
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
    model_factory=lambda: _HangingPatrolModel(),
)
assert rt.has_workspace_writer_lock is True

trg = rt.create_trigger(
    mission_id="auto",
    template_id="hourly_patrol",
    timezone="Asia/Shanghai",
)
tid = trg["trigger_id"]
mid = trg["mission_id"]

decisions = rt.triggers.tick(now_iso="2026-12-11T04:00:00Z")
assert len(decisions) == 1 and decisions[0].fired is True
assert entered_model.wait(timeout=6.0), "Background patrol worker never entered model call"

# Confirm mission RUNNING, session RUNNING, and trigger_runs DISPATCHED are all persisted right before crash
deadline = time.monotonic() + 5.0
run_id = ""
session_id = ""
while time.monotonic() < deadline:
    m_rec = rt.missions.get_mission(mid)
    sessions = rt.missions.list_sessions(mid)
    runs = rt.triggers.list_runs(trigger_id=tid)
    if (
        m_rec is not None
        and m_rec.status == RunState.RUNNING
        and sessions
        and sessions[0].status == RunState.RUNNING
        and runs
        and runs[0].status == "DISPATCHED"
    ):
        run_id = runs[0].run_id
        session_id = sessions[0].session_id
        break
    time.sleep(0.03)

assert run_id and session_id, (
    f"Expected RUNNING mission/session + DISPATCHED receipt before crash; "
    f"mission={rt.missions.get_mission(mid)}, sessions={rt.missions.list_sessions(mid)}, "
    f"runs={rt.triggers.list_runs(trigger_id=tid)}"
)

print("CRASH_META:" + json.dumps({
    "trigger_id": tid,
    "mission_id": mid,
    "session_id": session_id,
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
        f"Expected abrupt os._exit(1), got rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
    )

    meta_line = next(
        (line for line in proc.stdout.splitlines() if line.startswith("CRASH_META:")),
        "",
    )
    assert meta_line, f"Missing CRASH_META from crashed child:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    meta = json.loads(meta_line.removeprefix("CRASH_META:"))
    tid = meta["trigger_id"]
    mid = meta["mission_id"]
    crashed_sid = meta["session_id"]
    crashed_run_id = meta["run_id"]

    class _HealthyPatrolModel:
        model = "fake-recovered-patrol-p13"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            return Completion(
                text=json.dumps(
                    {
                        "action": "final",
                        "thought": "patrol verified clean",
                        "answer": "每小时巡检完成，当前所有任务与待签批状态均正常。",
                    },
                    ensure_ascii=False,
                ),
                model=self.model,
                prompt_tokens=20,
                completion_tokens=20,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _HealthyPatrolModel(),
        )
        try:
            assert rt.has_workspace_writer_lock is True

            # (a) Orphaned DISPATCHED receipt reconciled to RECONCILE_REQUIRED / INTERRUPTED
            runs_after_boot = rt.triggers.list_runs(trigger_id=tid)
            crashed_receipt = next((r for r in runs_after_boot if r.run_id == crashed_run_id), None)
            assert crashed_receipt is not None
            assert crashed_receipt.status == "RECONCILE_REQUIRED"
            assert crashed_receipt.execution_status == "INTERRUPTED"

            # (b) Orphaned RUNNING mission & session BOTH recovered to PAUSED (NOT stuck in RUNNING)
            recovered_mission = rt.missions.get_mission(mid)
            assert recovered_mission is not None
            assert recovered_mission.status == RunState.PAUSED, (
                f"Orphaned RUNNING mission MUST recover to PAUSED; got {recovered_mission.status}"
            )
            # active_session_id stays as parent-session handoff pointer while that session is PAUSED (not RUNNING)

            sessions_after_boot = rt.missions.list_sessions(mid)
            crashed_session = next((s for s in sessions_after_boot if s.session_id == crashed_sid), None)
            assert crashed_session is not None
            assert crashed_session.status == RunState.PAUSED, (
                f"Orphaned RUNNING session MUST recover to PAUSED; got {crashed_session.status}"
            )

            # (c) Ticking the SAME trigger on the next hourly slot ACTUALLY FIRES & SUCCEEDS VERIFIED
            decisions = rt.triggers.tick(now_iso="2026-12-11T05:05:00Z")
            dec = next((d for d in decisions if d.trigger_id == tid), None)
            assert dec is not None
            assert dec.fired is True, f"Recovered trigger MUST fire on next slot; got {dec}"

            runs_next = _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: (
                    len(rs) >= 2
                    and rs[0].run_id != crashed_run_id
                    and rs[0].status != "DISPATCHED"
                ),
            )
            next_receipt = runs_next[0]
            assert next_receipt.status == "SUCCEEDED"
            assert next_receipt.execution_status == "COMPLETED"
            assert next_receipt.delivery_grade == DeliveryGrade.VERIFIED.value
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.4
def test_p1_4_manual_verify_mission_unified_and_verifier_exception_fail_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1.4: Manual verify_mission() matches auto delivery on broken/stale drafts; verifier crash fails safe to NEEDS_CONFIRMATION."""
    ws = tmp_path / "ws_p1_4"
    ws.mkdir()
    scripted: list[str] = []

    class _ScriptedP14Model:
        model = "fake-p14"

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
            model_factory=lambda: _ScriptedP14Model(),
        )
        try:
            # (a) Broken citation: BOTH auto delivery AND manual verify_mission() -> DRIFT_DETECTED + PARTIAL
            m_broken = rt.create_mission(title="BrokenCiteManual", objective="生成项目总结草稿")
            scripted.extend(
                [
                    json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "write draft with broken citation",
                            "tool_calls": [
                                {
                                    "tool_name": "fs_write",
                                    "arguments": {
                                        "path": "drafts/broken-manual.md",
                                        "content": (
                                            "# 项目总结\n"
                                            "- 成本下降 35% [来源: sources/nonexistent.md @deadbeef]\n"
                                        ),
                                    },
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    json.dumps(
                        {
                            "action": "final",
                            "thought": "done",
                            "answer": "已写入 `drafts/broken-manual.md`。",
                        },
                        ensure_ascii=False,
                    ),
                ]
            )
            res_broken = rt.run_chat(m_broken.mission_id, message="帮我生成项目总结草稿", wait=True)
            assert res_broken["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert res_broken["delivery"]["grade"] == DeliveryGrade.PARTIAL.value

            manual_broken = rt.verifier.verify_mission(m_broken.mission_id, auto_pause_on_drift=False)
            assert manual_broken.status == VerificationStatus.DRIFT_DETECTED
            assert manual_broken.delivery_grade == DeliveryGrade.PARTIAL.value

            # (b) Pre-existing stale unwritten file: BOTH auto delivery AND manual verify_mission() -> DRIFT_DETECTED + PARTIAL
            m_stale = rt.create_mission(title="StaleUnwrittenManual", objective="输出季度回顾草稿")
            stale_ws = rt._mission_workspace_dir(m_stale.mission_id)
            (stale_ws / "sources").mkdir(parents=True, exist_ok=True)
            src_txt = "# 历史季度数据\n\n上季度完成架构解耦。\n"
            (stale_ws / "sources" / "q1.md").write_text(src_txt, encoding="utf-8")
            src_hash = short_hash(sha256_text(src_txt))
            (stale_ws / "drafts").mkdir(parents=True, exist_ok=True)
            (stale_ws / "drafts" / "q1-review.md").write_text(
                f"# 历史季度回顾\n- 架构解耦完成 [来源: sources/q1.md @{src_hash}]\n",
                encoding="utf-8",
            )
            scripted.append(
                json.dumps(
                    {
                        "action": "final",
                        "thought": "claim preexisting file without writing",
                        "answer": "季度回顾已生成，见 `drafts/q1-review.md`。",
                    },
                    ensure_ascii=False,
                )
            )
            res_stale = rt.run_chat(
                m_stale.mission_id,
                message="请帮我生成季度回顾并写入 `drafts/q1-review.md`",
                wait=True,
            )
            assert "drafts/q1-review.md" in res_stale["delivery"]["stale_unwritten_files"]
            assert res_stale["delivery"]["verification_status"] == VerificationStatus.DRIFT_DETECTED.value
            assert res_stale["delivery"]["grade"] == DeliveryGrade.PARTIAL.value

            manual_stale = rt.verifier.verify_mission(m_stale.mission_id, auto_pause_on_drift=False)
            assert manual_stale.status == VerificationStatus.DRIFT_DETECTED
            assert manual_stale.delivery_grade == DeliveryGrade.PARTIAL.value
            assert manual_stale.status != VerificationStatus.VERIFIED
            assert manual_stale.delivery_grade != DeliveryGrade.VERIFIED.value

            # (c) Verifier exception fail-safe: output preserved, delivery NEEDS_CONFIRMATION + INCONCLUSIVE, never SUCCEEDED
            def _verifier_crash(*_args: Any, **_kwargs: Any) -> Any:
                raise RuntimeError("verifier_internal_crash")

            monkeypatch.setattr(rt.verifier, "evaluate_session_delivery", _verifier_crash)

            # Scheduled trigger run under verifier crash
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="hourly_patrol",
                timezone="Asia/Shanghai",
            )
            tid = trg["trigger_id"]
            patrol_mid = trg["mission_id"]

            preserved_trigger_reply = "巡检报告正文：核心服务状态正常（输出保留标记_TRG_8841）。"
            scripted.append(
                json.dumps(
                    {
                        "action": "final",
                        "thought": "patrol done",
                        "answer": preserved_trigger_reply,
                    },
                    ensure_ascii=False,
                )
            )
            decisions = rt.triggers.tick(now_iso="2026-12-11T03:00:00Z")
            assert len(decisions) == 1 and decisions[0].fired is True

            runs = _wait_for_trigger_run(
                rt,
                tid,
                predicate=lambda rs: bool(rs) and rs[0].status != "DISPATCHED",
            )
            receipt = runs[0]
            assert receipt.status == "NEEDS_CONFIRMATION"
            assert receipt.status != "SUCCEEDED"
            assert receipt.delivery_grade == DeliveryGrade.NEEDS_CONFIRMATION.value

            patrol_desc = rt.describe_mission(patrol_mid)
            patrol_delivery = patrol_desc["latest_delivery"]
            assert patrol_delivery is not None
            assert patrol_delivery["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert patrol_delivery["verification_status"] == VerificationStatus.INCONCLUSIVE.value

            # Direct run_chat(..., wait=True) under the same verifier crash confirms model reply is returned intact
            m_direct = rt.create_mission(title="VerifierCrashDirect", objective="核验模型输出不丢失")
            preserved_chat_reply = "模型输出完整保留：关键结论_CHAT_9912。"
            scripted.append(
                json.dumps(
                    {
                        "action": "final",
                        "thought": "direct answer",
                        "answer": preserved_chat_reply,
                    },
                    ensure_ascii=False,
                )
            )
            res_crash = rt.run_chat(m_direct.mission_id, message="总结核心进展", wait=True)
            assert res_crash["completed"] is True
            assert preserved_chat_reply in res_crash["result"]["answer"]
            assert res_crash["delivery"]["grade"] == DeliveryGrade.NEEDS_CONFIRMATION.value
            assert res_crash["delivery"]["verification_status"] == VerificationStatus.INCONCLUSIVE.value
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.5
def test_p1_5_immutable_versioned_evidence_snapshots_preserve_prior_citations(
    tmp_path: Path,
) -> None:
    """P1.5: Same-day re-harvest after source edit creates a distinct content-hashed snapshot without breaking Run 1 citations."""
    ws = tmp_path / "ws_p1_5"
    ws.mkdir()
    local_date = "2026-12-11"
    snap_re = re.compile(rf"^sources/proactive-context-{re.escape(local_date)}-[0-9a-f]{{8}}\.md$")

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        try:
            trg = rt.create_trigger(
                mission_id="auto",
                template_id="weekly_report",
                timezone="Asia/Shanghai",
                enabled=False,
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]
            plan = rt.triggers.get_plan(tid)
            m_ws = rt._mission_workspace_dir(mid)
            notes_path = m_ws / "sources" / "meeting-notes.md"
            notes_path.parent.mkdir(parents=True, exist_ok=True)

            # Run 1 harvest
            notes_path.write_text(
                "# 架构评审 V1\n\n- 决议：支付网关采用方案 A，目标延迟 95ms。\n",
                encoding="utf-8",
            )
            pack1 = harvest_proactive_evidence(
                rt,
                mission_id=mid,
                plan=plan,
                local_date=local_date,
                run_id="trun_snap_1",
            )
            assert snap_re.match(pack1.snapshot_rel_path), (
                f"Expected versioned snapshot path matching {snap_re.pattern}, got {pack1.snapshot_rel_path!r}"
            )
            snap1_file = m_ws / pack1.snapshot_rel_path
            assert snap1_file.is_file()
            snap1_content_before = snap1_file.read_text(encoding="utf-8")
            snap1_hash_before = short_hash(sha256_text(snap1_content_before))
            assert snap1_hash_before == pack1.snapshot_short_hash
            assert "方案 A" in snap1_content_before

            draft_citing_snap1 = (
                "# 周报 V1 草稿\n\n"
                f"- 支付网关采用方案 A，目标延迟 95ms "
                f"[来源: {pack1.snapshot_rel_path} @{pack1.snapshot_short_hash}]\n"
            )

            # Modify meeting-notes.md and re-harvest on the SAME local_date
            notes_path.write_text(
                "# 架构评审 V2\n\n- 更新决议：切换至方案 B，并发上限提升至 2000 QPS。\n",
                encoding="utf-8",
            )
            pack2 = harvest_proactive_evidence(
                rt,
                mission_id=mid,
                plan=plan,
                local_date=local_date,
                run_id="trun_snap_2",
            )
            assert snap_re.match(pack2.snapshot_rel_path), (
                f"Expected versioned snapshot path matching {snap_re.pattern}, got {pack2.snapshot_rel_path!r}"
            )
            assert pack1.snapshot_rel_path != pack2.snapshot_rel_path

            snap2_file = m_ws / pack2.snapshot_rel_path
            assert snap1_file.is_file() and snap2_file.is_file()

            # Snapshot 1 contents & hash MUST remain completely unchanged after Run 2
            snap1_content_after = snap1_file.read_text(encoding="utf-8")
            assert snap1_content_after == snap1_content_before
            assert short_hash(sha256_text(snap1_content_after)) == snap1_hash_before

            snap2_content = snap2_file.read_text(encoding="utf-8")
            assert "方案 B" in snap2_content
            assert short_hash(sha256_text(snap2_content)) == pack2.snapshot_short_hash

            # Draft citing Snapshot 1 MUST STILL pass audit_draft_evidence() cleanly after Run 2!
            audit = audit_draft_evidence(m_ws, "drafts/weekly-v1.md", draft_citing_snap1)
            assert audit["citations_count"] == 1
            assert audit["version_verified_count"] == 1
            assert audit["stale_citations"] == []
            assert audit["broken_citations"] == []
        finally:
            rt.close()


# --------------------------------------------------------------------------- P1.6
def test_p1_6a_legacy_trigger_runs_execution_status_migration_and_backfill(
    tmp_path: Path,
) -> None:
    """P1.6(a): Legacy trigger_runs table without dispatch_status/execution_status migrates and backfills finished rows."""
    ws = tmp_path / "ws_p1_6a"
    ws.mkdir()

    with EventStore(ws / "events.db") as store:
        blobs = ContentAddressedBlobStore(ws / "blobs")
        mm = MissionManager(store, blobs)

        # Create a legacy pre-Wave-2.1 trigger_runs schema WITHOUT dispatch_status or execution_status
        with store.transaction() as conn:
            conn.execute("DROP TABLE IF EXISTS trigger_runs")
            conn.execute(
                """
                CREATE TABLE trigger_runs (
                    run_id TEXT PRIMARY KEY,
                    trigger_id TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'DISPATCHED',
                    delivery_grade TEXT NOT NULL DEFAULT '',
                    output_paths_json TEXT NOT NULL DEFAULT '[]',
                    summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.executemany(
                """
                INSERT INTO trigger_runs (
                    run_id, trigger_id, dedup_key, mission_id, session_id,
                    status, delivery_grade, output_paths_json, summary, error,
                    started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)
                """,
                [
                    (
                        "run_legacy_ok",
                        "trg_legacy",
                        "k1",
                        "mis_legacy",
                        "ses_ok",
                        "SUCCEEDED",
                        "VERIFIED",
                        "ok",
                        "",
                        "2026-12-10T09:00:00Z",
                        "2026-12-10T09:01:00Z",
                    ),
                    (
                        "run_legacy_fail",
                        "trg_legacy",
                        "k2",
                        "mis_legacy",
                        "ses_fail",
                        "FAILED",
                        "",
                        "",
                        "upstream_error",
                        "2026-12-10T10:00:00Z",
                        "2026-12-10T10:01:00Z",
                    ),
                    (
                        "run_legacy_reconcile",
                        "trg_legacy",
                        "k3",
                        "mis_legacy",
                        "ses_rec",
                        "RECONCILE_REQUIRED",
                        "PARTIAL",
                        "interrupted",
                        "process_restarted",
                        "2026-12-10T11:00:00Z",
                        "2026-12-10T11:01:00Z",
                    ),
                ],
            )
            cols_before = {
                row["name"] for row in conn.execute("PRAGMA table_info(trigger_runs)").fetchall()
            }
            assert "dispatch_status" not in cols_before
            assert "execution_status" not in cols_before

        # Instantiating TriggerDaemon MUST add columns and backfill historical rows in SQLite
        daemon = TriggerDaemon(
            store=store,
            missions=mm,
            workspace_root=ws,
            on_fire=lambda _t, _k, _p: None,
        )

        with store.transaction() as conn:
            cols_after = {
                row["name"] for row in conn.execute("PRAGMA table_info(trigger_runs)").fetchall()
            }
            assert "dispatch_status" in cols_after
            assert "execution_status" in cols_after

            rows = {
                row["run_id"]: dict(row)
                for row in conn.execute(
                    "SELECT run_id, status, dispatch_status, execution_status FROM trigger_runs"
                ).fetchall()
            }
            assert rows["run_legacy_ok"]["execution_status"] == "COMPLETED"
            assert rows["run_legacy_fail"]["execution_status"] == "FAILED"
            assert rows["run_legacy_reconcile"]["execution_status"] == "INTERRUPTED"

            stuck_running = conn.execute(
                "SELECT COUNT(*) AS cnt FROM trigger_runs "
                "WHERE status != 'DISPATCHED' AND execution_status = 'RUNNING'"
            ).fetchone()["cnt"]
            assert stuck_running == 0, "Zero historical finished rows may remain execution_status='RUNNING'"

        receipts = {r.run_id: r for r in daemon.list_runs(trigger_id="trg_legacy")}
        assert receipts["run_legacy_ok"].execution_status == "COMPLETED"
        assert receipts["run_legacy_fail"].execution_status == "FAILED"
        assert receipts["run_legacy_reconcile"].execution_status == "INTERRUPTED"


def test_p1_6b_writer_lock_takeover_reconciles_orphaned_mission_session_and_trigger_run(
    tmp_path: Path,
) -> None:
    """P1.6(b): Standby runtime acquiring writer lock after rt1 release reconciles BOTH orphaned RUNNING mission & DISPATCHED run."""
    ws = tmp_path / "ws_p1_6b"
    ws.mkdir()

    with EventStore(ws / "events.db") as store1, EventStore(ws / "events.db") as store2:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws,
            identity=OwnerRegistry(store1),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        try:
            assert rt1.has_workspace_writer_lock is True
            assert rt2.has_workspace_writer_lock is False

            # rt1 leaves behind an orphaned RUNNING mission + session and an in-flight DISPATCHED trigger run
            trg = rt1.create_trigger(
                mission_id="auto",
                template_id="hourly_patrol",
                timezone="Asia/Shanghai",
                enabled=False,
            )
            tid = trg["trigger_id"]
            mid = trg["mission_id"]

            ses, _ = rt1.missions.start_session(mid, actor=f"trigger:{tid}")
            assert rt1.missions.get_mission(mid).status == RunState.RUNNING
            assert rt1.missions.list_sessions(mid)[0].status == RunState.RUNNING

            orphan_run_id = "trun_takeover_orphan"
            with store1.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO trigger_runs (
                        run_id, trigger_id, dedup_key, mission_id, session_id,
                        status, dispatch_status, execution_status, delivery_grade,
                        output_paths_json, summary, error, started_at, finished_at
                    ) VALUES (?, ?, 'slot:takeover', ?, ?, 'DISPATCHED', 'DISPATCHED', 'RUNNING', '', '[]', '', '', '2026-12-11T07:00:00Z', '')
                    """,
                    (orphan_run_id, tid, mid, ses.session_id),
                )

            # Simulate rt1 releasing writer lock (e.g. crash/exit) without closing the orphaned mission/run
            rt1._writer_lock.release()

            # rt2 takes over workspace writer ownership -> MUST reconcile both orphaned mission/session and trigger_run
            rt2._ensure_workspace_writer_ownership()
            assert rt2.has_workspace_writer_lock is True

            reconciled_mission = rt2.missions.get_mission(mid)
            assert reconciled_mission is not None
            assert reconciled_mission.status == RunState.PAUSED, (
                f"Takeover MUST reconcile orphaned RUNNING mission to PAUSED; got {reconciled_mission.status}"
            )
            # active_session_id preserves parent-session pointer while session itself is closed to PAUSED

            reconciled_sessions = rt2.missions.list_sessions(mid)
            orphan_ses = next((s for s in reconciled_sessions if s.session_id == ses.session_id), None)
            assert orphan_ses is not None and orphan_ses.status == RunState.PAUSED

            reconciled_runs = rt2.triggers.list_runs(trigger_id=tid)
            orphan_receipt = next((r for r in reconciled_runs if r.run_id == orphan_run_id), None)
            assert orphan_receipt is not None
            assert orphan_receipt.status == "RECONCILE_REQUIRED"
            assert orphan_receipt.execution_status == "INTERRUPTED"
        finally:
            rt2.close()
            rt1.close()


def test_p1_6c_per_trigger_backoff_isolation_survives_600_newer_runs_from_other_trigger(
    tmp_path: Path,
) -> None:
    """P1.6(c): 600 newer SUCCEEDED runs on Trigger A MUST NOT evict Trigger B's 2 FAILED runs on restart."""
    ws = tmp_path / "ws_p1_6c"
    ws.mkdir()

    with EventStore(ws / "events.db") as store:
        blobs = ContentAddressedBlobStore(ws / "blobs")
        mm = MissionManager(store, blobs)
        daemon1 = TriggerDaemon(
            store=store,
            missions=mm,
            workspace_root=ws,
            on_fire=lambda _t, _k, _p: None,
        )

        m_a = mm.create_mission(title="HighVolumeTriggerA", objective="高频任务A")
        m_b = mm.create_mission(title="FailingTriggerB", objective="故障退避任务B")

        trg_a = daemon1.register_trigger(
            mission_id=m_a.mission_id,
            kind=TriggerKind.INTERVAL,
            schedule_or_pattern="30s",
            min_interval_sec=30,
            max_fires_per_day=1000,
            enabled=False,
            timezone="UTC",
        )
        trg_b = daemon1.register_trigger(
            mission_id=m_b.mission_id,
            kind=TriggerKind.INTERVAL,
            schedule_or_pattern="30s",
            min_interval_sec=30,
            max_fires_per_day=10,
            enabled=True,
            timezone="UTC",
        )

        base_dt = datetime(2026, 12, 11, 8, 0, 0, tzinfo=UTC)
        fail_b1_start = (base_dt - timedelta(seconds=65)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fail_b1_end = (base_dt - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fail_b2_start = (base_dt - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fail_b2_end = base_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        with store.transaction() as conn:
            # Update Trigger B last_fired_at to fail_b2_start
            conn.execute(
                "UPDATE triggers SET last_fired_at = ?, updated_at = ? WHERE trigger_id = ?",
                (fail_b2_start, fail_b2_end, trg_b.trigger_id),
            )
            # 2 recent FAILED runs for Trigger B
            conn.executemany(
                """
                INSERT INTO trigger_runs (
                    run_id, trigger_id, dedup_key, mission_id, session_id,
                    status, dispatch_status, execution_status, delivery_grade,
                    output_paths_json, summary, error, started_at, finished_at
                ) VALUES (?, ?, ?, ?, '', 'FAILED', 'DISPATCHED', 'FAILED', '', '[]', '', 'timeout', ?, ?)
                """,
                [
                    ("run_b_fail_1", trg_b.trigger_id, "kb1", m_b.mission_id, fail_b1_start, fail_b1_end),
                    ("run_b_fail_2", trg_b.trigger_id, "kb2", m_b.mission_id, fail_b2_start, fail_b2_end),
                ],
            )
            # 600 strictly NEWER SUCCEEDED runs for Trigger A (exceeding any global 500-row cap!)
            rows_a = []
            for idx in range(1, 601):
                st_iso = (base_dt + timedelta(seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
                fin_iso = (base_dt + timedelta(seconds=idx, milliseconds=500)).strftime("%Y-%m-%dT%H:%M:%SZ")
                rows_a.append(
                    (
                        f"run_a_ok_{idx:04d}",
                        trg_a.trigger_id,
                        f"ka_{idx:04d}",
                        m_a.mission_id,
                        st_iso,
                        fin_iso,
                    )
                )
            conn.executemany(
                """
                INSERT INTO trigger_runs (
                    run_id, trigger_id, dedup_key, mission_id, session_id,
                    status, dispatch_status, execution_status, delivery_grade,
                    output_paths_json, summary, error, started_at, finished_at
                ) VALUES (?, ?, ?, ?, 'ses_ok', 'SUCCEEDED', 'DISPATCHED', 'COMPLETED', 'VERIFIED', '[]', 'ok', '', ?, ?)
                """,
                rows_a,
            )

        # Restart a brand-new TriggerDaemon on the SAME DB -> Trigger B MUST still have consecutive_failures == 2!
        daemon2 = TriggerDaemon(
            store=store,
            missions=mm,
            workspace_root=ws,
            on_fire=lambda _t, _k, _p: None,
        )
        rec_b = daemon2.get_trigger(trg_b.trigger_id)
        rec_a = daemon2.get_trigger(trg_a.trigger_id)
        assert rec_b is not None and rec_a is not None

        desc_b = daemon2.describe_trigger(rec_b)
        desc_a = daemon2.describe_trigger(rec_a)
        assert desc_a["consecutive_failures"] == 0
        assert desc_b["consecutive_failures"] == 2, (
            f"600 SUCCEEDED rows on Trigger A MUST NOT evict Trigger B's 2 FAILED runs; got {desc_b['consecutive_failures']}"
        )

        # Verify 2^2 exponential backoff (30 * 4 = 120s) is genuinely enforced at +90s after fail_b2_end
        t_90s_iso = (base_dt + timedelta(seconds=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
        decisions = daemon2.tick(now_iso=t_90s_iso)
        dec_b = next(d for d in decisions if d.trigger_id == trg_b.trigger_id)
        assert dec_b.fired is False
        assert dec_b.reason == "backoff_cooling"
