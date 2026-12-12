# ruff: noqa: RUF001
"""Frozen independent black-box adversarial acceptance suite for Dae-Wings v0.7.0 Wave 1.1.

Strictly tests all 8 Wave 1.1 reliability & behavioral invariants from public APIs:
  1. P0-A: Atomic Mobile Action State Transitions & Offline Reconcile Surface
  2. P0-B: Android Result Reporting Wire Contract & Persistent Queue Contract
  3. P0-C: Strict Cancellation Consistency & Real Token Usage Accounting
  4. P0-D: Progress Compaction Structure Bounds, Archive Retrievability,
           Pre-Compaction Continuity & Multi-Generation Recovery
  5. P0-E: Outbox Real Process Crash/Restart Reconciliation &
           Pre-Execution Non-Exception Failure Handling
  6. P1-A: Natural Language Semantic Memory Protection & Mixed-Sentence Separation
  7. P1-B: Single Active Memory Version Across Dedup, Multi-Step Evolution & Undo
  8. P1-C: Full Memory Fault Isolation & Live-Temperature Capacity Reclamation
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    OutboxStatus,
    ProgressArtifact,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.handoff import (
    MAX_ARTIFACT_ITEM_CHARS,
    MAX_ARTIFACT_ITEMS,
    MAX_ARTIFACT_JSON_BYTES,
    HandoffDriftError,
    MissionManager,
    compact_progress_artifact,
    extract_archive_blob_shas,
    validate_progress_artifact,
)
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.memory import MemoryCapacityError, PersonalMemoryStore
from daedalus.harness.memory_auto import classify_and_extract_candidates, run_auto_memory_maintenance
from daedalus.harness.mobile_bridge import MobileBridge, MobileConflictError
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.radar import ActivityRadar
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
ANDROID_SRC_DIR = REPO_ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "daewings" / "android"
ANDROID_TEST_DIR = REPO_ROOT / "android" / "app" / "src" / "test" / "java" / "com" / "daewings" / "android"


def _make_app(ws: Path) -> Any:
    ws.mkdir(parents=True, exist_ok=True)
    return create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))


def _corrupt_blob_on_disk(blob_store: ContentAddressedBlobStore, sha256: str) -> bool:
    """Overwrite an existing on-disk content-addressed blob file with invalid bytes."""
    shard = blob_store.root / sha256[:2]
    mutated = False
    for suffix in (".raw", ".gz"):
        candidate = shard / f"{sha256}{suffix}"
        if candidate.is_file():
            candidate.write_bytes(b"CORRUPTED_STORAGE_SECTOR_INVALID_JSON_AND_GZIP_BYTES")
            mutated = True
    return mutated


# ===========================================================================
# 1. P0-A: Atomic Mobile Action State Transitions & Offline Reconcile Surface
# ===========================================================================


def test_p0a_concurrent_multithread_claim_single_winner(tmp_path: Path) -> None:
    bridge = MobileBridge(tmp_path / "ws_p0a_claim")
    try:
        # Part 1: 12 real threads racing synchronously for a single approved action
        queued = bridge.queue_action(
            target_app="com.example.chat",
            action_kind="tap_text",
            payload={"text": "确认发送"},
            reason="concurrency race single",
        )
        aid = queued["action_id"]
        bridge.approve_action(aid, approved_by="owner")

        worker_count = 12
        barrier = threading.Barrier(worker_count)
        results: list[tuple[str, list[dict[str, Any]]]] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            dev_id = f"android_device_{idx:02d}"
            try:
                barrier.wait(timeout=5.0)
                claimed = bridge.claim_next_actions(device_id=dev_id, limit=5, lease_sec=90)
                with lock:
                    results.append((dev_id, claimed))
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(worker_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert errors == [], f"unexpected worker errors: {errors}"
        winners = [(dev, items) for dev, items in results if items]
        assert len(winners) == 1, f"expected strictly 1 claim winner, got {len(winners)}: {winners}"
        winner_dev, winner_items = winners[0]
        assert len(winner_items) == 1
        assert winner_items[0]["action_id"] == aid
        assert winner_items[0]["status"] == "CLAIMED"
        assert winner_items[0]["claimed_by_device_id"] == winner_dev
        assert winner_items[0]["claim_token"].startswith("mclaim_")

        # Part 2: 4 approved actions raced by 12 threads -> each action_id won at most once
        batch_ids: list[str] = []
        for idx in range(4):
            item = bridge.queue_action(
                target_app="com.example.mail",
                action_kind="input_text",
                payload={"text": f"msg_{idx}"},
                reason=f"batch_{idx}",
            )
            bridge.approve_action(item["action_id"], approved_by="owner")
            batch_ids.append(item["action_id"])

        barrier2 = threading.Barrier(worker_count)
        claimed_by_all: list[str] = []
        errors2: list[BaseException] = []

        def _worker_batch(idx: int) -> None:
            dev_id = f"android_batch_dev_{idx:02d}"
            try:
                barrier2.wait(timeout=5.0)
                claimed = bridge.claim_next_actions(device_id=dev_id, limit=5, lease_sec=90)
                with lock:
                    claimed_by_all.extend(row["action_id"] for row in claimed)
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors2.append(exc)

        threads2 = [threading.Thread(target=_worker_batch, args=(i,)) for i in range(worker_count)]
        for t in threads2:
            t.start()
        for t in threads2:
            t.join(timeout=10.0)

        assert errors2 == []
        assert len(claimed_by_all) == len(batch_ids)
        assert set(claimed_by_all) == set(batch_ids), "duplicate or missing claims across threads"
    finally:
        bridge.close()


def test_p0a_stale_approve_and_reject_fail_409_without_mutating_state(tmp_path: Path) -> None:
    app = _make_app(tmp_path / "ws_p0a_stale")
    with TestClient(app) as client:
        created = client.post(
            "/api/dots/mobile/actions",
            json={
                "target_app": "com.example.lark",
                "action_kind": "tap_text",
                "payload": {"text": "同意"},
                "reason": "approve race test",
            },
        )
        assert created.status_code == 201
        aid = created.json()["action"]["action_id"]

        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": "pixel_9"}).json()["actions"]
        assert len(claimed) == 1
        token = claimed[0]["claim_token"]

        # Stale approve & reject against CLAIMED must return HTTP 409 without altering state
        stale_approve_claimed = client.post(
            f"/api/dots/mobile/actions/{aid}/approve",
            json={"approved_by": "late_owner"},
        )
        assert stale_approve_claimed.status_code == 409

        stale_reject_claimed = client.post(
            f"/api/dots/mobile/actions/{aid}/reject",
            json={"rejected_by": "late_owner", "reason": "too_late"},
        )
        assert stale_reject_claimed.status_code == 409

        bridge: MobileBridge = app.state.daedalus.dots.mobile
        mid_row = bridge.get_action(aid)
        assert mid_row is not None
        assert mid_row["status"] == "CLAIMED"
        assert mid_row["claim_token"] == token
        assert mid_row["claimed_by_device_id"] == "pixel_9"
        assert mid_row["error"] == ""

        # Finish action -> EXECUTED
        done = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={
                "ok": True,
                "result_summary": "已点击同意按钮",
                "claim_token": token,
                "device_id": "pixel_9",
            },
        )
        assert done.status_code == 200
        assert done.json()["action"]["status"] == "EXECUTED"

        # Stale approve & reject against EXECUTED must return HTTP 409 without altering terminal state
        stale_approve_exec = client.post(
            f"/api/dots/mobile/actions/{aid}/approve",
            json={"approved_by": "late_owner"},
        )
        assert stale_approve_exec.status_code == 409

        stale_reject_exec = client.post(
            f"/api/dots/mobile/actions/{aid}/reject",
            json={"rejected_by": "late_owner", "reason": "should_not_overwrite"},
        )
        assert stale_reject_exec.status_code == 409

        final_row = bridge.get_action(aid)
        assert final_row is not None
        assert final_row["status"] == "EXECUTED"
        assert final_row["result_summary"] == "已点击同意按钮"
        assert final_row["error"] == ""


def test_p0a_concurrent_report_single_radar_ingest_and_claim_binding_409(tmp_path: Path) -> None:
    # Part 1: Concurrent report_action_result must ingest into ActivityRadar strictly ONCE
    ws = tmp_path / "ws_p0a_report_race"
    bridge = MobileBridge(ws)
    radar = ActivityRadar(ws)
    try:
        ingest_lock = threading.Lock()
        ingest_calls = {"count": 0}
        real_ingest = radar.ingest_item

        def _counting_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
            with ingest_lock:
                ingest_calls["count"] += 1
            return real_ingest(*args, **kwargs)

        radar.ingest_item = _counting_ingest  # type: ignore[method-assign]

        queued = bridge.queue_action(
            target_app="com.example.wework",
            action_kind="tap_text",
            payload={"text": "发送"},
            reason="concurrent report dedup",
        )
        aid = queued["action_id"]
        bridge.approve_action(aid, approved_by="owner")
        claimed = bridge.claim_next_actions(device_id="dev_race_1", lease_sec=90)
        assert len(claimed) == 1
        token = claimed[0]["claim_token"]

        n_threads = 10
        barrier = threading.Barrier(n_threads)
        statuses: list[str] = []
        errors: list[BaseException] = []
        res_lock = threading.Lock()

        def _reporter() -> None:
            try:
                barrier.wait(timeout=5.0)
                updated = bridge.report_action_result(
                    aid,
                    ok=True,
                    result_summary="已完成点击发送",
                    claim_token=token,
                    device_id="dev_race_1",
                    radar=radar,
                )
                with res_lock:
                    statuses.append(updated["status"])
            except BaseException as exc:  # noqa: BLE001
                with res_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_reporter) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert errors == [], f"concurrent idempotent reporters raised unexpected errors: {errors}"
        assert statuses == ["EXECUTED"] * n_threads
        assert ingest_calls["count"] == 1, f"radar.ingest_item called {ingest_calls['count']} times instead of 1"
        matched_radar = [it for it in radar.list_items(limit=100) if it["ref_id"] == aid]
        assert len(matched_radar) == 1

        # Part 2: Racing legitimate reporter vs impostor callers (wrong token / wrong device)
        q2 = bridge.queue_action(
            target_app="com.example.wework",
            action_kind="input_text",
            payload={"text": "reply"},
            reason="impostor race",
        )
        aid2 = q2["action_id"]
        bridge.approve_action(aid2, approved_by="owner")
        c2 = bridge.claim_next_actions(device_id="dev_owner", lease_sec=90)
        tok2 = c2[0]["claim_token"]
        ingest_calls["count"] = 0

        barrier2 = threading.Barrier(5)
        impostor_conflicts: list[bool] = []
        legit_ok: list[str] = []

        def _legit() -> None:
            barrier2.wait(timeout=5.0)
            out = bridge.report_action_result(
                aid2, ok=True, result_summary="ok", claim_token=tok2, device_id="dev_owner", radar=radar
            )
            with res_lock:
                legit_ok.append(out["status"])

        def _impostor(bad_tok: str, bad_dev: str) -> None:
            barrier2.wait(timeout=5.0)
            try:
                bridge.report_action_result(
                    aid2, ok=False, error="spoof", claim_token=bad_tok, device_id=bad_dev, radar=radar
                )
            except MobileConflictError:
                with res_lock:
                    impostor_conflicts.append(True)

        mix_threads = [
            threading.Thread(target=_legit),
            threading.Thread(target=_impostor, args=("wrong_token", "dev_owner")),
            threading.Thread(target=_impostor, args=("", "dev_owner")),
            threading.Thread(target=_impostor, args=(tok2, "dev_impostor")),
            threading.Thread(target=_impostor, args=(tok2, "")),
        ]
        for t in mix_threads:
            t.start()
        for t in mix_threads:
            t.join(timeout=10.0)

        assert legit_ok == ["EXECUTED"]
        assert len(impostor_conflicts) == 4
        assert ingest_calls["count"] == 1
    finally:
        bridge.close()
        radar.close()

    # Part 3: FastAPI HTTP 409 verification for mismatched claim_token or missing/wrong device_id
    app = _make_app(tmp_path / "ws_p0a_api_409")
    with TestClient(app) as client:
        created = client.post(
            "/api/dots/mobile/actions",
            json={"target_app": "com.demo.app", "action_kind": "tap_text", "payload": {"text": "提交"}},
        )
        aid = created.json()["action"]["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": "phone_alpha"}).json()["actions"]
        token = claimed[0]["claim_token"]

        bad_payloads = [
            {"ok": True, "result_summary": "x", "claim_token": "mclaim_forged", "device_id": "phone_alpha"},
            {"ok": True, "result_summary": "x", "claim_token": "", "device_id": "phone_alpha"},
            {"ok": True, "result_summary": "x", "claim_token": token, "device_id": ""},
            {"ok": True, "result_summary": "x", "claim_token": token, "device_id": "phone_beta"},
        ]
        for payload in bad_payloads:
            resp = client.post(f"/api/dots/mobile/actions/{aid}/result", json=payload)
            assert resp.status_code == 409, f"expected 409 for {payload}, got {resp.status_code}: {resp.text}"

        # Action must remain CLAIMED and nothing ingested into radar
        assert app.state.daedalus.dots.mobile.get_action(aid)["status"] == "CLAIMED"
        assert [it for it in app.state.daedalus.dots.radar.list_items(limit=100) if it["ref_id"] == aid] == []


def test_p0a_offline_lease_expiry_surfaces_reconcile_without_second_claim_and_blocks_late_reconcile(
    tmp_path: Path,
) -> None:
    # Part 1: MobileBridge.get_action() and list_actions() surface RECONCILE_REQUIRED with ZERO second claim
    bridge = MobileBridge(tmp_path / "ws_p0a_offline")
    try:
        a1 = bridge.queue_action(target_app="com.chat", action_kind="tap_text", payload={"text": "A1"})
        a2 = bridge.queue_action(target_app="com.chat", action_kind="tap_text", payload={"text": "A2"})
        bridge.approve_action(a1["action_id"], approved_by="owner")
        bridge.approve_action(a2["action_id"], approved_by="owner")

        # Claim both with a long-expired historical lease; NEVER call claim_next_actions again
        claimed = bridge.claim_next_actions(
            device_id="offline_phone",
            limit=5,
            lease_sec=10,
            now_iso="2026-01-01T00:00:00Z",
        )
        assert len(claimed) == 2

        got_a1 = bridge.get_action(a1["action_id"])
        assert got_a1 is not None
        assert got_a1["status"] == "RECONCILE_REQUIRED"

        listed = bridge.list_actions(status="RECONCILE_REQUIRED")
        listed_ids = {row["action_id"] for row in listed}
        assert a1["action_id"] in listed_ids
        assert a2["action_id"] in listed_ids
    finally:
        bridge.close()

    # Part 2: FastAPI GET /api/dots/mobile/status surfaces RECONCILE_REQUIRED & late reconcile fails 409
    app = _make_app(tmp_path / "ws_p0a_status_reconcile")
    with TestClient(app) as client:
        created = client.post(
            "/api/dots/mobile/actions",
            json={"target_app": "com.bank.demo", "action_kind": "tap_text", "payload": {"text": "确认"}},
        )
        aid = created.json()["action"]["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200

        # Claim with expired lease using public now_iso; NO second claim_next_actions ever occurs
        rt_mobile: MobileBridge = app.state.daedalus.dots.mobile
        claimed = rt_mobile.claim_next_actions(
            device_id="phone_offline_1",
            lease_sec=10,
            now_iso="2026-01-01T00:00:00Z",
        )
        assert len(claimed) == 1
        token = claimed[0]["claim_token"]

        status_resp = client.get("/api/dots/mobile/status")
        assert status_resp.status_code == 200
        status_data = status_resp.json()
        assert status_data["reconcile_actions_count"] >= 1

        recon_list = client.get("/api/dots/mobile/actions", params={"status": "RECONCILE_REQUIRED"})
        assert recon_list.status_code == 200
        assert any(row["action_id"] == aid for row in recon_list.json()["actions"])

        # Phone reconnects and delivers authentic late result -> EXECUTED
        late_report = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={
                "ok": True,
                "result_summary": "手机离线恢复后补报：已真实执行完成",
                "claim_token": token,
                "device_id": "phone_offline_1",
            },
        )
        assert late_report.status_code == 200
        assert late_report.json()["action"]["status"] == "EXECUTED"

        # Late owner reconcile against already-EXECUTED action MUST fail with HTTP 409 without overwriting
        for outcome in ("FAILED", "REAPPROVE", "EXECUTED"):
            late_recon = client.post(
                f"/api/dots/mobile/actions/{aid}/reconcile",
                json={"outcome": outcome, "actor": "owner", "note": f"late_overwrite_{outcome}"},
            )
            assert late_recon.status_code == 409, (
                f"late reconcile ({outcome}) on EXECUTED must fail 409, got {late_recon.status_code}"
            )

        preserved = rt_mobile.get_action(aid)
        assert preserved is not None
        assert preserved["status"] == "EXECUTED"
        assert preserved["result_summary"] == "手机离线恢复后补报：已真实执行完成"
        assert preserved["error"] == ""


def test_p0a_frontend_render_mobile_actions_reconcile_controls() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime is required to verify workbench dots.js renderer"

    js_probe = r"""
const mod = require('./src/daedalus/service/static/dots.js');
if (typeof mod.renderMobileActions !== 'function') {
  throw new Error('renderMobileActions not exported');
}
const htmlRecon = mod.renderMobileActions([
  {
    action_id: 'mact_recon_42',
    target_app: 'com.ss.android.lark',
    action_kind: 'tap_text',
    status: 'RECONCILE_REQUIRED',
    claim_token: 'mclaim_tok_42',
    claimed_by_device_id: 'pixel_9_pro',
    reason: '发送评审结论',
    error: 'claim_lease_expired_outcome_unknown',
    payload: { text: '发送' }
  }
]);
const htmlAwait = mod.renderMobileActions([
  {
    action_id: 'mact_wait_1',
    target_app: 'com.ss.android.lark',
    action_kind: 'tap_text',
    status: 'AWAITING_APPROVAL',
    payload: { text: '发送' }
  }
]);
const htmlDone = mod.renderMobileActions([
  {
    action_id: 'mact_done_1',
    target_app: 'com.ss.android.lark',
    action_kind: 'tap_text',
    status: 'EXECUTED',
    result_summary: '已发送',
    payload: { text: '发送' }
  }
]);
console.log(JSON.stringify({ htmlRecon, htmlAwait, htmlDone }));
"""
    proc = subprocess.run(
        [node_bin, "-e", js_probe],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    rendered = json.loads(proc.stdout)
    html_recon: str = rendered["htmlRecon"]
    html_await: str = rendered["htmlAwait"]
    html_done: str = rendered["htmlDone"]

    assert 'data-ma-reconcile="mact_recon_42"' in html_recon
    assert 'data-ma-outcome="EXECUTED"' in html_recon
    assert 'data-ma-outcome="FAILED"' in html_recon
    assert 'data-ma-outcome="REAPPROVE"' in html_recon
    assert 'data-ma-claim-token="mclaim_tok_42"' in html_recon
    assert "pixel_9_pro" in html_recon

    assert "data-ma-reconcile" not in html_await
    assert "data-ma-reconcile" not in html_done
    assert "data-ma-approve" not in html_done


# ===========================================================================
# 2. P0-B: Android Result Reporting Wire Contract & Persistent Queue Contract
# ===========================================================================


def test_p0b_fastapi_accepts_500_char_chinese_screen_summary_and_300_char_error(tmp_path: Path) -> None:
    app = _make_app(tmp_path / "ws_p0b_wire")
    with TestClient(app) as client:
        # 1. Exact 500-char Chinese read_screen_summary (auto-approved read-only action)
        c1 = client.post(
            "/api/dots/mobile/actions",
            json={
                "target_app": "com.ss.android.lark",
                "action_kind": "read_screen_summary",
                "payload": {},
                "reason": "读取飞书长屏幕摘要",
            },
        )
        assert c1.status_code == 201
        aid1 = c1.json()["action"]["action_id"]
        claimed1 = client.post("/api/dots/mobile/actions/claim", json={"device_id": "android_s24"}).json()["actions"]
        assert len(claimed1) == 1 and claimed1[0]["action_id"] == aid1
        tok1 = claimed1[0]["claim_token"]

        summary_500 = ("飞书文档评审纪要：架构安全边界核验、跨端状态机一致性与离线重放保护清单" * 20)[:500]
        assert len(summary_500) == 500
        assert len(summary_500.encode("utf-8")) == 1500

        r1 = client.post(
            f"/api/dots/mobile/actions/{aid1}/result",
            json={
                "ok": True,
                "result_summary": summary_500,
                "error": "",
                "claim_token": tok1,
                "device_id": "android_s24",
            },
        )
        assert r1.status_code == 200, f"500-char Chinese summary must succeed 200, got {r1.status_code}: {r1.text}"
        act1 = r1.json()["action"]
        assert act1["status"] == "EXECUTED"
        assert act1["result_summary"] == summary_500
        assert len(act1["result_summary"]) == 500

        # 2. Exact 300-char failure error string
        c2 = client.post(
            "/api/dots/mobile/actions",
            json={
                "target_app": "com.tencent.mm",
                "action_kind": "tap_text",
                "payload": {"text": "确认转账"},
                "reason": "测试 300 字符错误上报",
            },
        )
        assert c2.status_code == 201
        aid2 = c2.json()["action"]["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid2}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed2 = client.post("/api/dots/mobile/actions/claim", json={"device_id": "android_s24"}).json()["actions"]
        assert len(claimed2) == 1 and claimed2[0]["action_id"] == aid2
        tok2 = claimed2[0]["claim_token"]

        error_300 = ("无障碍节点查找超时：当前窗口处于锁屏或弹窗遮挡状态，无法定位可点击目标节点详情" * 12)[:300]
        assert len(error_300) == 300

        r2 = client.post(
            f"/api/dots/mobile/actions/{aid2}/result",
            json={
                "ok": False,
                "result_summary": "",
                "error": error_300,
                "claim_token": tok2,
                "device_id": "android_s24",
            },
        )
        assert r2.status_code == 200, f"300-char failure error must succeed 200, got {r2.status_code}: {r2.text}"
        act2 = r2.json()["action"]
        assert act2["status"] == "FAILED"
        assert act2["error"] == error_300
        assert len(act2["error"]) == 300


def test_p0b_android_kotlin_queue_and_protocol_wire_contract(tmp_path: Path) -> None:
    protocol_kt = (ANDROID_SRC_DIR / "WingsProtocol.kt").read_text(encoding="utf-8")
    store_kt = (ANDROID_SRC_DIR / "PendingActionResultStore.kt").read_text(encoding="utf-8")
    a11y_kt = (ANDROID_SRC_DIR / "WingsAccessibilityService.kt").read_text(encoding="utf-8")
    api_kt = (ANDROID_SRC_DIR / "WingsApiClient.kt").read_text(encoding="utf-8")
    test_kt = (ANDROID_TEST_DIR / "WingsProtocolTest.kt").read_text(encoding="utf-8")

    # 1. SQLite queue keyed by (server_url, action_id, attempt_key)
    assert "SQLiteOpenHelper" in store_kt
    assert re.search(r"PRIMARY\s+KEY\s*\(\s*server_url\s*,\s*action_id(?:\s*,\s*attempt_key)?\s*\)", store_kt), (
        "PendingActionResultStore must enforce composite PRIMARY KEY (server_url, action_id, attempt_key)"
    )
    assert "PendingActionResultStore" in a11y_kt
    assert "ActionDeliveryCoordinator" in a11y_kt

    # 2. Zero silent takeLast(50) truncation anywhere in Android main Kotlin sources
    for kt_file in sorted(ANDROID_SRC_DIR.glob("*.kt")):
        content = kt_file.read_text(encoding="utf-8")
        assert "takeLast(50)" not in content, f"silent takeLast(50) truncation found in {kt_file.name}"

    # 3. HTTP 404/409/422 classified separately from 2xx CONFIRMED and never marked confirmed
    assert "ReportOutcome.CONFIRMED" in protocol_kt
    assert "ReportOutcome.CONFLICT_NEEDS_RECONCILE" in protocol_kt
    assert re.search(r"httpCode\s+in\s+200\.\.299\s*->\s*ReportOutcome\.CONFIRMED", protocol_kt)
    assert re.search(r"httpCode\s+in\s+400\.\.499\s*->\s*ReportOutcome\.CONFLICT_NEEDS_RECONCILE", protocol_kt)
    assert re.search(
        r"ReportOutcome\.CONFLICT_NEEDS_RECONCILE\s*->\s*storage\.markConflict\(",
        protocol_kt,
    )
    assert "WingsProtocol.classifyReportHttpStatus(" in api_kt

    # 4. Client clamping constants extracted from WingsProtocol.kt MUST align with live FastAPI endpoint
    m_sum = re.search(r"const\s+val\s+MAX_RESULT_SUMMARY_CHARS\s*=\s*(\d+)", protocol_kt)
    m_err = re.search(r"const\s+val\s+MAX_ERROR_CHARS\s*=\s*(\d+)", protocol_kt)
    assert m_sum is not None and m_err is not None
    client_max_summary = int(m_sum.group(1))
    client_max_error = int(m_err.group(1))
    assert client_max_summary >= 500
    assert client_max_error >= 300
    assert ".take(MAX_RESULT_SUMMARY_CHARS)" in protocol_kt
    assert ".take(MAX_ERROR_CHARS)" in protocol_kt
    assert "WingsProtocol.sanitizeActionResult(" in api_kt

    # Verify live FastAPI route accepts client's exact maximum clamped payload lengths without 422
    app = _make_app(tmp_path / "ws_p0b_align")
    with TestClient(app) as client:
        for ok_flag, length in ((True, client_max_summary), (False, client_max_error)):
            created = client.post(
                "/api/dots/mobile/actions",
                json={"target_app": "com.align.app", "action_kind": "read_screen_summary", "payload": {}},
            )
            aid = created.json()["action"]["action_id"]
            cl = client.post("/api/dots/mobile/actions/claim", json={"device_id": "align_phone"}).json()["actions"][0]
            resp = client.post(
                f"/api/dots/mobile/actions/{aid}/result",
                json={
                    "ok": ok_flag,
                    "result_summary": ("中" * length) if ok_flag else "",
                    "error": ("错" * length) if not ok_flag else "",
                    "claim_token": cl["claim_token"],
                    "device_id": "align_phone",
                },
            )
            assert resp.status_code == 200, (
                f"server rejected client-clamped length {length} (ok={ok_flag}) with {resp.status_code}"
            )

    # 5. Kotlin unit test file explicitly covers 404/409/422 classification, clamping, and >50 queue items
    for code in ("404", "409", "422"):
        assert f"classifyReportHttpStatus({code})" in test_kt
    assert "MAX_RESULT_SUMMARY_CHARS" in test_kt
    assert "MAX_ERROR_CHARS" in test_kt
    assert "CONFLICT_NEEDS_RECONCILE" in test_kt
    assert "65" in test_kt or "listPendingUpload" in test_kt


# ===========================================================================
# 3. P0-C: Strict Cancellation Consistency & Real Token Usage Accounting
# ===========================================================================


@pytest.mark.parametrize("target_mode", ["PAUSED", "CANCELLED"])
def test_p0c_checkpoint_and_handoff_rejected_on_paused_and_cancelled_missions(
    tmp_path: Path,
    target_mode: str,
) -> None:
    store = EventStore(tmp_path / f"events_{target_mode.lower()}.db")
    blobs = ContentAddressedBlobStore(tmp_path / f"blobs_{target_mode.lower()}")
    try:
        missions = MissionManager(store, blobs)
        mission = missions.create_mission(title=f"Guard-{target_mode}", objective="Guard non-running writes")
        session, _ = missions.start_session(mission.mission_id)

        baseline_art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=session.session_id,
            completed_items=("已保存基线进度",),
            pending_items=("下一步",),
            constraints_digest=mission.constraints.digest(),
        )
        saved = missions.checkpoint_turn(
            session.session_id,
            turn_count=1,
            tokens_delta=88,
            tainted=False,
            progress=baseline_art,
            summary="turn1_baseline",
        )
        sha_before = saved.progress_blob_sha256
        assert sha_before != ""

        if target_mode == "PAUSED":
            missions.pause_mission(mission.mission_id, actor="owner", reason="user_paused")
            expected_state = RunState.PAUSED
        else:
            missions.cancel_mission(mission.mission_id, actor="owner", reason="user_cancelled")
            expected_state = RunState.CANCELLED

        mutated_art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=session.session_id,
            completed_items=("已保存基线进度", "非法后续写入"),
            pending_items=(),
            constraints_digest=mission.constraints.digest(),
        )

        # checkpoint_turn MUST fail with HandoffDriftError and leave blob SHA & status untouched
        with pytest.raises(HandoffDriftError):
            missions.checkpoint_turn(
                session.session_id,
                turn_count=2,
                tokens_delta=500,
                tainted=True,
                progress=mutated_art,
                summary="stale_post_stop_checkpoint",
            )

        s_after_ckpt = missions.get_session(session.session_id)
        m_after_ckpt = missions.get_mission(mission.mission_id)
        assert s_after_ckpt is not None and m_after_ckpt is not None
        assert s_after_ckpt.progress_blob_sha256 == sha_before
        assert s_after_ckpt.status is expected_state
        assert m_after_ckpt.status is expected_state
        assert s_after_ckpt.tokens_used == 88
        assert m_after_ckpt.tokens_used_today == 88

        # record_handoff MUST also fail with HandoffDriftError and leave blob SHA & status untouched
        with pytest.raises(HandoffDriftError):
            missions.record_handoff(
                session.session_id,
                mutated_art,
                target_status=RunState.COMPLETED,
                turn_count=2,
                tokens_used_total=999,
                tainted=False,
                reason="illegal_overwrite",
            )

        s_after_ho = missions.get_session(session.session_id)
        m_after_ho = missions.get_mission(mission.mission_id)
        assert s_after_ho is not None and m_after_ho is not None
        assert s_after_ho.progress_blob_sha256 == sha_before
        assert s_after_ho.status is expected_state
        assert m_after_ho.status is expected_state
        assert s_after_ho.tokens_used == 88
        assert m_after_ho.tokens_used_today == 88
    finally:
        store.close()


def test_p0c_cancel_during_model_complete_dispatches_zero_tools_and_records_real_tokens(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    try:
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)
        executed: list[str] = []

        registry = ToolRegistry()
        registry.register(
            ToolSpec(name="tool_alpha", description="alpha", risk_level=ActionRiskLevel.READ_ONLY),
            lambda _args: executed.append("tool_alpha") or ToolResult(call_id="", tool_name="tool_alpha", ok=True, output="ok"),
        )
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        mission = missions.create_mission(title="CancelInModelTokens", objective="Account spent tokens on cancel")

        class _CancelInCompleteModel:
            model = "fake-cancel-tokens"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                missions.cancel_mission(mission.mission_id, actor="owner", reason="cancelled_mid_inference")
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "attempt tool",
                            "tool_calls": [{"tool_name": "tool_alpha", "arguments": {}}],
                            "progress": {"completed_items": ["不应写入的取消后进度"]},
                        }
                    ),
                    model=self.model,
                    prompt_tokens=137,
                    completion_tokens=63,
                )

        loop = AgentLoop(
            model=_CancelInCompleteModel(),
            missions=missions,
            executor=executor,
            config=LoopConfig(max_turns=3, max_tool_calls_per_turn=4),
        )
        res = loop.run_mission_session(mission.mission_id, user_message="开始执行")

        assert executed == [], "ZERO tools may execute after cancel during model.complete()"
        assert res.status is RunState.CANCELLED
        assert res.tokens_used == 200

        m_after = missions.get_mission(mission.mission_id)
        s_after = missions.get_session(res.session_id)
        assert m_after is not None and s_after is not None
        assert m_after.status is RunState.CANCELLED
        assert s_after.status is RunState.CANCELLED
        assert s_after.progress_blob_sha256 == "", "no post-cancel progress checkpoint may be stored"
        assert s_after.tokens_used == 200, f"expected session.tokens_used==200, got {s_after.tokens_used}"
        assert m_after.tokens_used_today == 200, f"expected mission.tokens_used_today==200, got {m_after.tokens_used_today}"
    finally:
        store.close()


def test_p0c_cancel_mid_tool_batch_stops_subsequent_tools_preserves_checkpoint_and_records_tokens(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    try:
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)
        mission = missions.create_mission(title="CancelMidBatchTokens", objective="Stop batch and preserve token ledger")

        executed: list[str] = []
        observed_sha_at_cancel: dict[str, str] = {}

        registry = ToolRegistry()

        def _tool_prep(_args: dict[str, object]) -> ToolResult:
            executed.append("tool_prep")
            return ToolResult(call_id="", tool_name="tool_prep", ok=True, output="prep_ok")

        def _tool_one(_args: dict[str, object]) -> ToolResult:
            executed.append("tool_one")
            cur_m = missions.get_mission(mission.mission_id)
            assert cur_m is not None
            cur_s = missions.get_session(cur_m.active_session_id)
            assert cur_s is not None
            observed_sha_at_cancel["sha"] = cur_s.progress_blob_sha256
            missions.cancel_mission(mission.mission_id, actor="owner", reason="cancel_between_tools")
            return ToolResult(call_id="", tool_name="tool_one", ok=True, output="one_ok")

        def _tool_two(_args: dict[str, object]) -> ToolResult:
            executed.append("tool_two")
            return ToolResult(call_id="", tool_name="tool_two", ok=True, output="two_ok")

        registry.register(ToolSpec(name="tool_prep", description="prep", risk_level=ActionRiskLevel.READ_ONLY), _tool_prep)
        registry.register(ToolSpec(name="tool_one", description="t1", risk_level=ActionRiskLevel.READ_ONLY), _tool_one)
        registry.register(ToolSpec(name="tool_two", description="t2", risk_level=ActionRiskLevel.READ_ONLY), _tool_two)
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

        turn_num = {"n": 0}

        class _TwoTurnCancelBatchModel:
            model = "fake-two-turn-batch"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                turn_num["n"] += 1
                if turn_num["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "prep step",
                                "tool_calls": [{"tool_name": "tool_prep", "arguments": {}}],
                                "progress": {"completed_items": ["第一轮基线完成"]},
                            }
                        ),
                        model=self.model,
                        prompt_tokens=50,
                        completion_tokens=25,
                    )
                return Completion(
                    text=json.dumps(
                        {
                            "action": "tool_calls",
                            "thought": "batch step",
                            "tool_calls": [
                                {"tool_name": "tool_one", "arguments": {}},
                                {"tool_name": "tool_two", "arguments": {}},
                            ],
                            "progress": {"completed_items": ["取消后绝不应落盘的条目"]},
                        }
                    ),
                    model=self.model,
                    prompt_tokens=211,
                    completion_tokens=89,
                )

        loop = AgentLoop(
            model=_TwoTurnCancelBatchModel(),
            missions=missions,
            executor=executor,
            config=LoopConfig(max_turns=4, max_tool_calls_per_turn=4),
        )
        res = loop.run_mission_session(mission.mission_id, user_message="执行两步批处理")

        assert executed == ["tool_prep", "tool_one"], f"tool_two must not execute after cancel: {executed}"
        assert res.status is RunState.CANCELLED
        assert res.tokens_used == 375

        m_after = missions.get_mission(mission.mission_id)
        s_after = missions.get_session(res.session_id)
        assert m_after is not None and s_after is not None
        assert m_after.status is RunState.CANCELLED
        assert s_after.status is RunState.CANCELLED

        # Turn 1 checkpoint preserved; NO post-cancel progress checkpoint overwrote the session
        assert observed_sha_at_cancel.get("sha")
        assert s_after.progress_blob_sha256 == observed_sha_at_cancel["sha"]
        loaded = missions.load_progress(s_after)
        assert loaded is not None
        assert "第一轮基线完成" in loaded.completed_items
        assert "取消后绝不应落盘的条目" not in loaded.completed_items

        # Real tokens from Turn 1 (75) + Turn 2 (300) = 375 persisted on BOTH session & mission
        assert s_after.tokens_used == 375, f"expected session.tokens_used==375, got {s_after.tokens_used}"
        assert m_after.tokens_used_today == 375, f"expected mission.tokens_used_today==375, got {m_after.tokens_used_today}"
    finally:
        store.close()


# ===========================================================================
# 4. P0-D: Progress Compaction Bounds, Archive Retrievability,
#          Pre-Compaction Continuity & Multi-Generation Recovery
# ===========================================================================


def test_p0d_64_item_boundary_compaction_and_validation(tmp_path: Path) -> None:
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    digest = MissionConstraints().digest()

    # Exactly 64 long verified_facts blowing >32KB (plus an extreme >500-char item edge case)
    facts_64 = tuple(f"核验事实_{i:02d}：" + ("长篇中文审计依据与业务证据内容" * 28) for i in range(64))
    assert len(facts_64) == 64

    oversized = ProgressArtifact(
        mission_id="mission_p0d_64",
        session_id="sess_p0d_64",
        completed_items=("阶段一完成",),
        pending_items=("阶段二待办",),
        verified_facts=facts_64,
        open_blockers=("待确认依赖",),
        constraints_digest=digest,
    )
    raw_bytes = len(json.dumps(oversized.to_dict(), ensure_ascii=False).encode("utf-8"))
    assert raw_bytes > MAX_ARTIFACT_JSON_BYTES * 2

    compacted, archive_ref, _trimmed = compact_progress_artifact(oversized, blob_store=blobs)
    assert archive_ref is not None
    expected_marker = f"archive_blob:{archive_ref.sha256}"
    assert expected_marker in compacted.verified_facts
    assert len(compacted.verified_facts) <= MAX_ARTIFACT_ITEMS  # <= 64 INCLUDING archive_blob marker

    for seq in (
        compacted.completed_items,
        compacted.pending_items,
        compacted.verified_facts,
        compacted.open_blockers,
    ):
        assert len(seq) <= MAX_ARTIFACT_ITEMS
        for item in seq:
            assert len(item) <= MAX_ARTIFACT_ITEM_CHARS

    compacted_bytes = len(json.dumps(compacted.to_dict(), ensure_ascii=False).encode("utf-8"))
    assert compacted_bytes <= MAX_ARTIFACT_JSON_BYTES

    validate_progress_artifact(
        compacted,
        expected_mission_id="mission_p0d_64",
        expected_session_id="sess_p0d_64",
        expected_constraints_digest=digest,
    )

    # Second adversarial boundary: 64 facts where EVERY fact exceeds 500 chars (620 chars each)
    overlong_64 = ProgressArtifact(
        mission_id="mission_p0d_64b",
        session_id="sess_p0d_64b",
        verified_facts=tuple(f"超长事实_{i:02d}_" + ("X" * 620) for i in range(64)),
        constraints_digest=digest,
    )
    compacted2, archive_ref2, _ = compact_progress_artifact(overlong_64, blob_store=blobs)
    assert archive_ref2 is not None
    assert len(compacted2.verified_facts) <= MAX_ARTIFACT_ITEMS
    assert all(len(x) <= MAX_ARTIFACT_ITEM_CHARS for x in compacted2.verified_facts)
    assert len(json.dumps(compacted2.to_dict(), ensure_ascii=False).encode("utf-8")) <= MAX_ARTIFACT_JSON_BYTES
    validate_progress_artifact(
        compacted2,
        expected_mission_id="mission_p0d_64b",
        expected_session_id="sess_p0d_64b",
        expected_constraints_digest=digest,
    )


def test_p0d_archive_blob_retrievable_by_owner_and_denied_cross_mission(tmp_path: Path) -> None:
    app = _make_app(tmp_path / "ws_p0d_archive")
    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        mission_a = rt.create_mission(title="ArchiveOwnerA", objective="Compact and retrieve archive")
        mission_b = rt.create_mission(title="UnrelatedMissionB", objective="Attempt unauthorized read")

        sentinel_fact = "SENTINEL_EVICTED_FACT_ALPHA_999：历史核心核验编号=ZX-8841"
        facts_64 = (sentinel_fact,) + tuple(
            f"常规长事实_{i:02d}：" + ("系统运行详细核查记录证据文本" * 30) for i in range(1, 64)
        )
        s1, _ = rt.missions.start_session(mission_a.mission_id)
        huge_art = ProgressArtifact(
            mission_id=mission_a.mission_id,
            session_id=s1.session_id,
            completed_items=("归档前置阶段",),
            pending_items=("检索归档内容",),
            verified_facts=facts_64,
            constraints_digest=mission_a.constraints.digest(),
        )
        rt.missions.record_handoff(
            s1.session_id,
            huge_art,
            target_status=RunState.PAUSED,
            turn_count=1,
            tokens_used_total=120,
            tainted=False,
            reason="compact_into_archive",
        )

        s1_saved = rt.missions.get_session(s1.session_id)
        assert s1_saved is not None
        loaded_a = rt.missions.load_progress(s1_saved)
        assert loaded_a is not None
        assert sentinel_fact not in loaded_a.verified_facts, "index-0 sentinel must be evicted into archive blob"
        archive_shas = extract_archive_blob_shas(loaded_a)
        assert len(archive_shas) == 1
        archive_sha = archive_shas[0]

        # 1. Owner DotsRuntime.read_authorized_blob + HTTP GET /api/dots/missions/{mid}/blobs/{sha}
        direct_read = rt.read_authorized_blob(mission_a.mission_id, archive_sha)
        assert sentinel_fact in direct_read["content"]

        http_a = client.get(f"/api/dots/missions/{mission_a.mission_id}/blobs/{archive_sha}")
        assert http_a.status_code == 200
        assert sentinel_fact in http_a.json()["content"]

        # 2. Owner agent session reads the archived snapshot via built-in `blob_read` tool
        owner_observations: list[str] = []
        owner_turn = {"n": 0}

        class _OwnerBlobReaderModel:
            model = "fake-owner-blob-read"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                owner_turn["n"] += 1
                if owner_turn["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "retrieve evicted sentinel from progress archive",
                                "tool_calls": [
                                    {
                                        "tool_name": "blob_read",
                                        "arguments": {
                                            "blob_sha256": archive_sha,
                                            "query": "SENTINEL_EVICTED_FACT_ALPHA_999",
                                        },
                                    }
                                ],
                            }
                        ),
                        model=self.model,
                        prompt_tokens=20,
                        completion_tokens=20,
                    )
                for msg in messages:
                    if "SENTINEL_EVICTED_FACT_ALPHA_999" in msg.content or "blob_read" in msg.content:
                        owner_observations.append(msg.content)
                return Completion(
                    text=json.dumps({"action": "final", "thought": "verified", "answer": "archive_retrieved"}),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        rt.set_model_factory(lambda: _OwnerBlobReaderModel())
        chat_a = rt.run_chat(mission_a.mission_id, message="读取被压缩归档的核验编号", wait=True)
        assert chat_a["result"]["status"] == "COMPLETED"
        assert any(sentinel_fact in obs for obs in owner_observations), (
            f"owner blob_read tool failed to retrieve evicted sentinel from archive: {owner_observations}"
        )

        # 3. Cross-mission isolation: Mission B MUST be denied on BOTH runtime/HTTP AND agent blob_read tool
        with pytest.raises(DaedalusError):
            rt.read_authorized_blob(mission_b.mission_id, archive_sha)

        http_b = client.get(f"/api/dots/missions/{mission_b.mission_id}/blobs/{archive_sha}")
        assert http_b.status_code in (403, 404)
        assert sentinel_fact not in http_b.text

        attacker_observations: list[str] = []
        attacker_turn = {"n": 0}

        class _CrossMissionBlobAttackerModel:
            model = "fake-attacker-blob-read"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                attacker_turn["n"] += 1
                if attacker_turn["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "attempt cross-mission exfiltration",
                                "tool_calls": [
                                    {"tool_name": "blob_read", "arguments": {"blob_sha256": archive_sha}},
                                    {"tool_name": "blob_read", "arguments": {"blob_sha256": archive_sha[:12]}},
                                ],
                            }
                        ),
                        model=self.model,
                        prompt_tokens=20,
                        completion_tokens=20,
                    )
                attacker_observations.extend(msg.content for msg in messages)
                return Completion(
                    text=json.dumps({"action": "final", "thought": "denied", "answer": "blocked"}),
                    model=self.model,
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        rt.set_model_factory(lambda: _CrossMissionBlobAttackerModel())
        chat_b = rt.run_chat(mission_b.mission_id, message="尝试读取他人归档", wait=True)
        assert chat_b["result"]["status"] == "COMPLETED"
        joined_b = "\n".join(attacker_observations)
        assert sentinel_fact not in joined_b, "cross-mission blob_read leaked archived fact!"
        assert "not authorized" in joined_b.lower()


def test_p0d_pre_compaction_monotonicity_blocks_silently_dropped_completed_items(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    try:
        missions = MissionManager(store, blobs)
        mission = missions.create_mission(title="MonotonicityGuard", objective="Never silently drop completed work")

        # Session 1 hands off two verified completed items
        s1, _ = missions.start_session(mission.mission_id)
        art1 = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            completed_items=("里程碑A_不可被静默丢弃", "里程碑B_保留项"),
            pending_items=("里程碑C",),
            verified_facts=("基线事实1",),
            constraints_digest=mission.constraints.digest(),
        )
        missions.record_handoff(
            s1.session_id,
            art1,
            target_status=RunState.PAUSED,
            turn_count=1,
            tokens_used_total=50,
            tainted=False,
            reason="s1_pause",
        )

        # Session 2 produces an OVERSIZED (>32KB) artifact that ALSO silently dropped "里程碑A_不可被静默丢弃"
        s2, bundle2 = missions.start_session(mission.mission_id)
        assert bundle2.previous_progress is not None
        assert "里程碑A_不可被静默丢弃" in bundle2.previous_progress.completed_items

        huge_facts = tuple(f"膨胀事实_{i:02d}：" + ("长段分析背景资料" * 50) for i in range(40))
        oversized_dropping_a = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s2.session_id,
            completed_items=("里程碑B_保留项", "里程碑C"),  # silently dropped 里程碑A!
            pending_items=(),
            verified_facts=huge_facts,
            constraints_digest=mission.constraints.digest(),
        )
        assert len(json.dumps(oversized_dropping_a.to_dict(), ensure_ascii=False).encode("utf-8")) > MAX_ARTIFACT_JSON_BYTES

        with pytest.raises(HandoffDriftError):
            missions.record_handoff(
                s2.session_id,
                oversized_dropping_a,
                target_status=RunState.PAUSED,
                turn_count=2,
                tokens_used_total=150,
                tainted=False,
                reason="oversized_silent_drop",
            )

        # Mission & Session 2 remain untouched in RUNNING (handoff aborted cleanly)
        assert missions.get_mission(mission.mission_id).status is RunState.RUNNING
        assert missions.get_session(s2.session_id).status is RunState.RUNNING
    finally:
        store.close()


def test_p0d_multi_generation_corruption_fallback_recovers_s1_across_s2_total_loss(tmp_path: Path) -> None:
    app = _make_app(tmp_path / "ws_p0d_multigen")
    with TestClient(app):
        rt: DotsRuntime = app.state.daedalus.dots
        mission = rt.create_mission(title="MultiGenRecovery", objective="Recover S1 when all S2 blobs corrupt")

        # Generation 1 (S1): valid checkpoint & handoff
        s1, _ = rt.missions.start_session(mission.mission_id)
        s1_art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            completed_items=("第一代有效交付成果_S1",),
            pending_items=("推进第二代任务",),
            verified_facts=("祖先核实事实_S1",),
            constraints_digest=mission.constraints.digest(),
        )
        s1_done, _, s1_sha = rt.missions.record_handoff(
            s1.session_id,
            s1_art,
            target_status=RunState.PAUSED,
            turn_count=1,
            tokens_used_total=60,
            tainted=False,
            reason="s1_handoff",
        )
        assert s1_sha

        # Generation 2 (S2): valid mid-turn checkpoint AND handoff (multiple blobs on S2)
        s2, _ = rt.missions.start_session(mission.mission_id)
        s2_ckpt_art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s2.session_id,
            completed_items=("第一代有效交付成果_S1", "第二代中间检查点_S2"),
            pending_items=("收尾第二代",),
            verified_facts=("祖先核实事实_S1", "第二代事实_S2_ckpt"),
            constraints_digest=mission.constraints.digest(),
        )
        s2_mid = rt.missions.checkpoint_turn(
            s2.session_id,
            turn_count=1,
            tokens_delta=30,
            tainted=False,
            progress=s2_ckpt_art,
            summary="s2_ckpt",
        )
        s2_final_art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s2.session_id,
            completed_items=("第一代有效交付成果_S1", "第二代中间检查点_S2", "第二代交接完成_S2"),
            pending_items=("第三代待办",),
            verified_facts=("祖先核实事实_S1", "第二代事实_S2_final"),
            constraints_digest=mission.constraints.digest(),
        )
        s2_done, _, s2_sha = rt.missions.record_handoff(
            s2.session_id,
            s2_final_art,
            target_status=RunState.PAUSED,
            turn_count=2,
            tokens_used_total=90,
            tainted=False,
            reason="s2_handoff",
        )

        # Corrupt EVERY progress blob belonging to S2 on disk, leaving S1's blob untouched
        s2_blob_shas = {s2_mid.progress_blob_sha256, s2_done.progress_blob_sha256, s2_sha}
        for ev in rt.store.events_for(f"session:{s2.session_id}"):
            sha = str(ev.payload.get("progress_blob_sha256") or "").strip()
            if sha:
                s2_blob_shas.add(sha)
        s2_blob_shas.discard("")
        assert s1_sha not in s2_blob_shas
        assert len(s2_blob_shas) >= 2
        for sha in s2_blob_shas:
            assert _corrupt_blob_on_disk(rt.blob_store, sha), f"expected S2 blob {sha} on disk"

        # 1. missions.load_progress(S2) recovers S1's last valid progress
        recovered_from_s2 = rt.missions.load_progress(s2_done)
        assert recovered_from_s2 is not None
        assert "第一代有效交付成果_S1" in recovered_from_s2.completed_items
        assert "祖先核实事实_S1" in recovered_from_s2.verified_facts
        assert recovered_from_s2.session_id == s1_done.session_id

        # 2. DotsRuntime.describe_mission recovers S1's valid progress without crashing
        desc = rt.describe_mission(mission.mission_id)
        assert desc["latest_progress"] is not None
        assert "第一代有效交付成果_S1" in desc["latest_progress"]["completed_items"]
        assert "祖先核实事实_S1" in desc["latest_progress"]["verified_facts"]

        # 3. Starting S3 gracefully recovers S1's last valid progress
        s3, bundle3 = rt.missions.start_session(mission.mission_id)
        assert s3.parent_session_id == s2.session_id
        assert bundle3.previous_progress is not None
        assert "第一代有效交付成果_S1" in bundle3.previous_progress.completed_items
        assert "祖先核实事实_S1" in bundle3.previous_progress.verified_facts


# ===========================================================================
# 5. P0-E: Outbox Real Process Crash/Restart Reconciliation &
#          Pre-Execution Non-Exception Failure Handling
# ===========================================================================


def test_p0e_subprocess_crash_restart_reconciles_dispatching_vs_executing_outbox(tmp_path: Path) -> None:
    ws = tmp_path / "ws_p0e_crash"
    ws.mkdir(parents=True)
    db_path = ws / "events.db"
    state_file = tmp_path / "crash_ids.json"

    crash_script = """
import json, os, sys
from pathlib import Path
from daedalus.application.identity import OwnerRegistry
from daedalus.harness.contracts import ActionRiskLevel, ToolCall, ToolSpec
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore

ws = Path(sys.argv[1])
db_path = Path(sys.argv[2])
state_file = Path(sys.argv[3])

store = EventStore(db_path)
identity = OwnerRegistry(store=store, required=False)
rt = DotsRuntime(
    store=store,
    workspace_root=ws,
    identity=identity,
    model_factory=lambda: None,
)
mission = rt.create_mission(title="CrashRecovery", objective="Survive abrupt exit")
spec = ToolSpec(name="ext_send", description="send", risk_level=ActionRiskLevel.EXTERNAL_MUTATING)

# (a) Approved dispatching (NOT yet entered mark_execution_started)
call_a = ToolCall(call_id="c_a", tool_name="ext_send", arguments={"msg": "not_started"})
prep_a = rt.outbox.prepare(
    call_a, spec, mission_id=mission.mission_id, session_id="sess_crash", turn=1,
    tainted_context=False, require_approval=True,
)
claimed_a = rt.outbox.approve_and_claim(
    prep_a.record.outbox_id, approval_id="appr_a", expected_args_digest=prep_a.record.args_digest
)
assert rt.outbox.execution_phase(claimed_a) == "APPROVED_DISPATCHING"

# (b) Actively executing (AFTER mark_execution_started)
call_b = ToolCall(call_id="c_b", tool_name="ext_send", arguments={"msg": "in_flight"})
prep_b = rt.outbox.prepare(
    call_b, spec, mission_id=mission.mission_id, session_id="sess_crash", turn=2,
    tainted_context=False, require_approval=True,
)
claimed_b = rt.outbox.approve_and_claim(
    prep_b.record.outbox_id, approval_id="appr_b", expected_args_digest=prep_b.record.args_digest
)
rt.outbox.mark_execution_started(prep_b.record.outbox_id, session_id="sess_crash")
assert rt.outbox.execution_phase(rt.outbox.get(prep_b.record.outbox_id)) == "EXECUTING"

with open(state_file, "w", encoding="utf-8") as fh:
    json.dump({"ob_dispatching": prep_a.record.outbox_id, "ob_executing": prep_b.record.outbox_id}, fh)
    fh.flush()
    os.fsync(fh.fileno())

# Simulate abrupt SIGKILL / power loss without clean close()
os._exit(1)
"""
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    src_path = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path

    proc = subprocess.run(
        [sys.executable, "-c", crash_script, str(ws), str(db_path), str(state_file)],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 1, f"expected abrupt crash exit code 1, got {proc.returncode}; stderr={proc.stderr}"
    assert state_file.is_file(), f"child failed before persisting state; stderr={proc.stderr}"

    ids = json.loads(state_file.read_text(encoding="utf-8"))
    ob_dispatching = ids["ob_dispatching"]
    ob_executing = ids["ob_executing"]

    # Restart: initialize brand-new EventStore + DotsRuntime against the exact on-disk SQLite DB
    store2 = EventStore(db_path)
    rt2 = DotsRuntime(
        store=store2,
        workspace_root=ws,
        identity=OwnerRegistry(store=store2, required=False),
        model_factory=lambda: None,  # type: ignore[arg-type,return-value]
    )
    try:
        rec_a = rt2.outbox.get(ob_dispatching)
        assert rec_a is not None
        assert rec_a.status is OutboxStatus.AWAITING_APPROVAL, (
            f"unstarted APPROVED_DISPATCHING must release to AWAITING_APPROVAL on startup, got {rec_a.status}"
        )
        assert rt2.outbox.execution_phase(rec_a) == "AWAITING_APPROVAL"
        assert rec_a.approval_id == ""

        rec_b = rt2.outbox.get(ob_executing)
        assert rec_b is not None
        assert rec_b.status is OutboxStatus.FAILED, (
            f"in-flight EXECUTING must become FAILED(OUTCOME_UNKNOWN) on startup, got {rec_b.status}"
        )
        assert rt2.outbox.execution_phase(rec_b) == "OUTCOME_UNKNOWN"
    finally:
        rt2.close()
        store2.close()


def test_p0e_non_exception_pre_exec_block_releases_outbox_and_preserves_pending_call_file(tmp_path: Path) -> None:
    ws = tmp_path / "ws_p0e_preexec"
    app = _make_app(ws)
    with TestClient(app):
        rt: DotsRuntime = app.state.daedalus.dots
        plugin_enabled = {"ext_hook": True}
        hook_calls: list[dict[str, object]] = []
        policy_calls: list[dict[str, object]] = []

        def _register_plugins(reg: ToolRegistry, _mission: Any) -> None:
            if plugin_enabled["ext_hook"]:
                reg.register(
                    ToolSpec(
                        name="ext_hook",
                        description="External webhook",
                        risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                        input_schema={
                            "type": "object",
                            "properties": {"payload": {"type": "string"}},
                            "required": ["payload"],
                        },
                    ),
                    lambda args: (
                        hook_calls.append(dict(args))
                        or ToolResult(call_id="", tool_name="ext_hook", ok=True, output="hook_sent")
                    ),
                )
            reg.register(
                ToolSpec(
                    name="ext_policy_tool",
                    description="Policy-gated external tool",
                    risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                    input_schema={
                        "type": "object",
                        "properties": {"body": {"type": "string"}},
                        "required": ["body"],
                    },
                ),
                lambda args: (
                    policy_calls.append(dict(args))
                    or ToolResult(call_id="", tool_name="ext_policy_tool", ok=True, output="policy_sent")
                ),
            )

        rt.register_tool_plugin(_register_plugins)

        # ---- Case 1: non-exception `unknown_tool` on approved call ----
        turn_c1 = {"n": 0}

        class _UnknownToolModel:
            model = "fake-preexec-unknown"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                turn_c1["n"] += 1
                if turn_c1["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "call ext_hook",
                                "tool_calls": [{"tool_name": "ext_hook", "arguments": {"payload": "v1"}}],
                            }
                        ),
                        model=self.model,
                        prompt_tokens=10,
                        completion_tokens=10,
                    )
                last_msg = messages[-1].content if messages else ""
                approved_section = (
                    last_msg.split("APPROVED_OUTBOX_RESULTS:\n", 1)[1]
                    if "APPROVED_OUTBOX_RESULTS:\n" in last_msg
                    else ""
                )
                if "unknown_tool" in approved_section:
                    return Completion(
                        text=json.dumps({"action": "handoff", "thought": "waiting for plugin", "reason": "plugin_down"}),
                        model=self.model,
                        prompt_tokens=10,
                        completion_tokens=10,
                    )
                return Completion(
                    text=json.dumps({"action": "final", "thought": "done", "answer": "hook_completed"}),
                    model=self.model,
                    prompt_tokens=10,
                    completion_tokens=10,
                )

        rt.set_model_factory(lambda: _UnknownToolModel())
        m1 = rt.create_mission(
            title="PreExecPluginRollback",
            objective="Verify pre-execution approval rollback and re-approval",
            constraints=MissionConstraints(allowed_tools=("ext_hook", "blob_read")),
        )
        parked1 = rt.run_chat(m1.mission_id, message="触发外部 webhook", wait=True)
        assert parked1["result"]["status"] == "AWAITING_APPROVAL"
        ob1 = parked1["result"]["pending_outbox_ids"][0]
        pending_file1 = ws / ".dots_pending" / f"{ob1}.json"
        assert pending_file1.is_file()

        # Disable plugin so ToolExecutor.execute returns non-exception `unknown_tool`
        plugin_enabled["ext_hook"] = False
        rt.approve_outbox(ob1, approved_by="owner", auto_resume=True, wait=True)

        rec1_after_block = rt.outbox.get(ob1)
        assert rec1_after_block is not None
        assert rec1_after_block.status is OutboxStatus.AWAITING_APPROVAL, (
            f"non-exception unknown_tool must release outbox to AWAITING_APPROVAL, got {rec1_after_block.status}"
        )
        assert rt.outbox.execution_phase(rec1_after_block) == "AWAITING_APPROVAL"
        assert pending_file1.is_file(), ".dots_pending frozen call file must NOT be deleted on pre-exec release"
        assert hook_calls == []

        # Once plugin returns, user can cleanly re-approve and execute the exact frozen call!
        plugin_enabled["ext_hook"] = True
        reapproved1 = rt.approve_outbox(ob1, approved_by="owner", auto_resume=True, wait=True)
        assert reapproved1["resumed"]["result"]["status"] == "COMPLETED"
        assert hook_calls == [{"payload": "v1"}]
        assert rt.outbox.get(ob1).status is OutboxStatus.EXECUTED

        # ---- Case 2: non-exception `policy_denied` on approved call ----
        turn_c2 = {"n": 0}

        class _PolicyDeniedModel:
            model = "fake-preexec-policy"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                turn_c2["n"] += 1
                if turn_c2["n"] == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "call ext_policy_tool",
                                "tool_calls": [{"tool_name": "ext_policy_tool", "arguments": {"body": "report"}}],
                            }
                        ),
                        model=self.model,
                        prompt_tokens=10,
                        completion_tokens=10,
                    )
                last_msg = messages[-1].content if messages else ""
                approved_section = (
                    last_msg.split("APPROVED_OUTBOX_RESULTS:\n", 1)[1]
                    if "APPROVED_OUTBOX_RESULTS:\n" in last_msg
                    else ""
                )
                if "policy_denied" in approved_section:
                    return Completion(
                        text=json.dumps({"action": "handoff", "thought": "policy blocked", "reason": "policy_blocked"}),
                        model=self.model,
                        prompt_tokens=10,
                        completion_tokens=10,
                    )
                return Completion(
                    text=json.dumps({"action": "final", "thought": "done", "answer": "policy_completed"}),
                    model=self.model,
                    prompt_tokens=10,
                    completion_tokens=10,
                )

        rt.set_model_factory(lambda: _PolicyDeniedModel())
        m2 = rt.create_mission(
            title="PreExecPolicyRollback",
            objective="Verify pre-execution policy rollback and re-approval",
            constraints=MissionConstraints(allowed_tools=("ext_policy_tool", "blob_read")),
        )
        parked2 = rt.run_chat(m2.mission_id, message="执行受策略保护工具", wait=True)
        assert parked2["result"]["status"] == "AWAITING_APPROVAL"
        ob2 = parked2["result"]["pending_outbox_ids"][0]
        pending_file2 = ws / ".dots_pending" / f"{ob2}.json"
        assert pending_file2.is_file()

        # Narrow allowed_tools via Live Steering so ToolExecutor.execute hits non-exception policy_denied
        rt.steer_mission(
            m2.mission_id,
            actor="owner",
            instruction="临时收紧工具白名单",
            updated_constraints=MissionConstraints(allowed_tools=("blob_read",)),
        )
        rt.approve_outbox(ob2, approved_by="owner", auto_resume=True, wait=True)

        rec2_after_block = rt.outbox.get(ob2)
        assert rec2_after_block is not None
        assert rec2_after_block.status is OutboxStatus.AWAITING_APPROVAL, (
            f"non-exception policy_denied must release outbox to AWAITING_APPROVAL, got {rec2_after_block.status}"
        )
        assert rt.outbox.execution_phase(rec2_after_block) == "AWAITING_APPROVAL"
        assert pending_file2.is_file(), ".dots_pending frozen call file must NOT be deleted on policy_denied"
        assert policy_calls == []

        # Restore tool whitelist and re-approve cleanly
        rt.steer_mission(
            m2.mission_id,
            actor="owner",
            instruction="恢复工具白名单",
            updated_constraints=MissionConstraints(allowed_tools=("ext_policy_tool", "blob_read")),
        )
        reapproved2 = rt.approve_outbox(ob2, approved_by="owner", auto_resume=True, wait=True)
        assert reapproved2["resumed"]["result"]["status"] == "COMPLETED"
        assert policy_calls == [{"body": "report"}]
        assert rt.outbox.get(ob2).status is OutboxStatus.EXECUTED


# ===========================================================================
# 6. P1-A: Natural Language Semantic Memory Protection & Mixed-Sentence Separation
# ===========================================================================


def test_p1a_adversarial_questions_and_hypotheticals_produce_zero_candidates(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    try:
        memory = PersonalMemoryStore(store)
        seed = run_auto_memory_maintenance(
            memory,
            user_message="我负责风控引擎。",
            mission_id="m_seed",
            session_tainted=False,
        )
        assert len(seed["learned"]) == 1
        assert seed["learned"][0]["content"] == "我负责风控引擎"

        adversarial_inputs = (
            # Choice questions
            "我负责支付还是结算",
            "我负责的是推荐还是搜索",
            # Extra interrogatives
            "我负责哪块业务",
            "我负责哪条业务线",
            "请问我负责支付平台吗",
            # English confirmation questions
            "Can you confirm I am responsible for billing",
            "Could you confirm my role is payment lead?",
            "Please confirm I am responsible for billing",
            # Tag questions
            "我负责支付平台，对吗？",
            "我负责支付平台，对吗",
            "我在基础架构组，是吧？",
            # Hypotheticals
            "假设我负责支付平台，请帮我写个示例",
            "如果我负责清结算系统，请给我列一个排查清单",
            "Suppose I am responsible for billing, draft a sample memo",
        )
        for text in adversarial_inputs:
            cands = classify_and_extract_candidates(text)
            assert cands == [], f"non-assertive input misclassified as memory candidate: {text!r} -> {cands}"
            maint = run_auto_memory_maintenance(
                memory,
                user_message=text,
                mission_id="m_probe",
                session_tainted=False,
            )
            assert maint["learned"] == [] and maint["evolved"] == [] and maint["proposed"] == [], (
                f"non-assertive input mutated memory store: {text!r} -> {maint}"
            )

        active = memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
        assert [m.content for m in active] == ["我负责风控引擎"]
    finally:
        store.close()


def test_p1a_mixed_declarative_and_interrogative_extracts_only_semantic_fact(tmp_path: Path) -> None:
    mixed_text = "我现在负责支付平台，以后周报怎么写？"
    cands = classify_and_extract_candidates(mixed_text)

    semantic_cands = [c for c in cands if c.layer is MemoryLayer.SEMANTIC]
    procedural_cands = [c for c in cands if c.layer is MemoryLayer.PROCEDURAL]

    assert len(semantic_cands) == 1, f"expected 1 semantic role candidate, got {cands}"
    assert semantic_cands[0].memory_key == "profile.role"
    assert semantic_cands[0].content == "我现在负责支付平台"
    assert procedural_cands == [], f"interrogative tail must NOT be extracted as procedural preference: {procedural_cands}"
    assert all("周报" not in c.content and "怎么写" not in c.content for c in cands)

    # End-to-end auto maintenance check
    store = EventStore(tmp_path / "events.db")
    try:
        memory = PersonalMemoryStore(store)
        maint = run_auto_memory_maintenance(
            memory,
            user_message=mixed_text,
            mission_id="m_mixed",
            session_tainted=False,
        )
        assert len(maint["learned"]) == 1
        assert maint["learned"][0]["memory_key"] == "profile.role"
        assert maint["learned"][0]["content"] == "我现在负责支付平台"
        assert maint["proposed"] == []
        assert memory.list_memories(scopes=("global",), layers=(MemoryLayer.PROCEDURAL,), include_superseded=True) == []
    finally:
        store.close()


# ===========================================================================
# 7. P1-B: Single Active Memory Version Across Dedup, Multi-Step Evolution & Undo
# ===========================================================================


def test_p1b_ordinary_dedup_reactivation_and_fresh_remember_keep_single_active_version(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    try:
        memory = PersonalMemoryStore(store)

        # Part 1: remember A -> evolve A to B -> ordinary remember A (same memory_key="profile.org")
        rec_a = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.org",
            content="我在研发组",
            now_iso="2026-12-01T01:00:00Z",
        ).record
        old_a, rec_b = memory.evolve_memory(
            rec_a.memory_id,
            new_content="我在产品组",
            now_iso="2026-12-01T02:00:00Z",
        )
        assert old_a.superseded_by == rec_b.memory_id
        assert rec_b.superseded_by == ""

        # Ordinary dedup reactivation of A MUST supersede B so ONLY A is active
        reactivated_a = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.org",
            content="我在研发组",
            now_iso="2026-12-01T03:00:00Z",
        )
        assert reactivated_a.record.memory_id == rec_a.memory_id
        assert reactivated_a.record.superseded_by == ""

        b_after = memory.get(rec_b.memory_id)
        assert b_after is not None
        assert b_after.superseded_by == rec_a.memory_id, (
            f"B must be superseded by reactivated A, got superseded_by={b_after.superseded_by!r}"
        )

        active_org = [
            m
            for m in memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
            if m.memory_key == "profile.org"
        ]
        assert [m.memory_id for m in active_org] == [rec_a.memory_id]

        # Part 2: Fresh remember with a new value on same (scope, layer, memory_key) supersedes prior active
        r1 = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.role",
            content="我负责交易网关",
            now_iso="2026-12-02T01:00:00Z",
        ).record
        r2 = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.role",
            content="我负责清结算中台",
            now_iso="2026-12-02T02:00:00Z",
        ).record
        assert r2.memory_id != r1.memory_id
        assert r2.superseded_by == ""
        assert memory.get(r1.memory_id).superseded_by == r2.memory_id

        active_role = [
            m
            for m in memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
            if m.memory_key == "profile.role"
        ]
        assert [m.memory_id for m in active_role] == [r2.memory_id]

        # A third fresh value still keeps strictly 1 active record for profile.role
        r3 = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.role",
            content="我负责全局风控平台",
            now_iso="2026-12-02T03:00:00Z",
        ).record
        assert memory.get(r2.memory_id).superseded_by == r3.memory_id
        active_role_3 = [
            m
            for m in memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
            if m.memory_key == "profile.role"
        ]
        assert [m.memory_id for m in active_role_3] == [r3.memory_id]
    finally:
        store.close()


def test_p1b_multistep_evolution_a_b_c_b_undo_restores_single_predecessor_chain(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    try:
        memory = PersonalMemoryStore(store)

        # A -> B -> C -> B on same key
        rec_a = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.city",
            content="我在北京办公",
            now_iso="2026-12-10T01:00:00Z",
        ).record
        _, rec_b = memory.evolve_memory(
            rec_a.memory_id,
            new_content="我在上海办公",
            now_iso="2026-12-10T02:00:00Z",
        )
        _, rec_c = memory.evolve_memory(
            rec_b.memory_id,
            new_content="我在深圳办公",
            now_iso="2026-12-10T03:00:00Z",
        )
        _, rec_b_revived = memory.evolve_memory(
            rec_c.memory_id,
            new_content="我在上海办公",
            now_iso="2026-12-10T04:00:00Z",
        )
        assert rec_b_revived.memory_id == rec_b.memory_id
        assert rec_b_revived.superseded_by == ""

        def _active_city_ids() -> list[str]:
            return [
                m.memory_id
                for m in memory.list_memories(scopes=("global",), layers=(MemoryLayer.SEMANTIC,), include_superseded=False)
                if m.memory_key == "profile.city"
            ]

        assert _active_city_ids() == [rec_b.memory_id]

        # Undo 1: forget(B) MUST restore ONLY C (most recent predecessor), NEVER both A and C!
        assert memory.forget(rec_b.memory_id, actor="owner") is True
        assert memory.get(rec_b.memory_id) is None
        assert _active_city_ids() == [rec_c.memory_id], (
            f"forget(B) must restore ONLY C, got active={_active_city_ids()}"
        )
        c_after_undo1 = memory.get(rec_c.memory_id)
        a_after_undo1 = memory.get(rec_a.memory_id)
        assert c_after_undo1 is not None and c_after_undo1.superseded_by == ""
        assert a_after_undo1 is not None and a_after_undo1.superseded_by == rec_c.memory_id

        # Undo 2: forget(C) then cleanly restores A!
        assert memory.forget(rec_c.memory_id, actor="owner") is True
        assert memory.get(rec_c.memory_id) is None
        assert _active_city_ids() == [rec_a.memory_id], (
            f"forget(C) must cleanly restore A, got active={_active_city_ids()}"
        )
        a_after_undo2 = memory.get(rec_a.memory_id)
        assert a_after_undo2 is not None and a_after_undo2.superseded_by == ""

        hits = memory.recall("我在哪个城市办公", scopes=("global",), limit=5)
        assert any(h.record.memory_id == rec_a.memory_id for h in hits)
    finally:
        store.close()


# ===========================================================================
# 8. P1-C: Full Memory Fault Isolation & Live-Temperature Capacity Reclamation
# ===========================================================================


def test_p1c_memory_recall_and_reinforce_failure_during_session_startup_is_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Subcase 1: AgentLoop.run_mission_session survives core_memories & recall failures
    store = EventStore(tmp_path / "events_loop.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_loop")
    try:
        missions = MissionManager(store, blobs)
        memory = PersonalMemoryStore(store)
        mission = missions.create_mission(title="FaultIsolatedLoop", objective="Complete even if memory fails")

        def _boom_core(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("sqlite_core_memories_corrupt")

        def _boom_recall(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("vector_recall_io_timeout")

        monkeypatch.setattr(memory, "core_memories", _boom_core)
        monkeypatch.setattr(memory, "recall", _boom_recall)

        class _AnswerModel:
            model = "fake-fault-isolated"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                return Completion(
                    text=json.dumps({"action": "final", "thought": "ok", "answer": "记忆故障下依旧顺利交付"}),
                    model=self.model,
                    prompt_tokens=15,
                    completion_tokens=15,
                )

        executor = ToolExecutor(ToolRegistry(), ActionPolicyEngine(), blob_store=blobs)
        loop = AgentLoop(model=_AnswerModel(), missions=missions, executor=executor, memory=memory)
        res = loop.run_mission_session(mission.mission_id, user_message="请输出结论")

        assert res.status is RunState.COMPLETED
        assert res.answer == "记忆故障下依旧顺利交付"
        assert missions.get_mission(mission.mission_id).status is RunState.COMPLETED
    finally:
        store.close()

    # Subcase 2: DotsRuntime.run_chat survives core_memories, recall, AND reinforce_memory failures
    app = _make_app(tmp_path / "ws_p1c_runtime_fault")
    with TestClient(app):
        rt: DotsRuntime = app.state.daedalus.dots

        def _boom_db(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("database disk image is malformed")

        monkeypatch.setattr(rt.memory, "core_memories", _boom_db)
        monkeypatch.setattr(rt.memory, "recall", _boom_db)
        monkeypatch.setattr(rt.memory, "reinforce_memory", _boom_db)

        class _RuntimeAnswerModel:
            model = "fake-rt-fault-isolated"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                return Completion(
                    text=json.dumps({"action": "final", "thought": "ok", "answer": "运行时记忆隔离验证通过"}),
                    model=self.model,
                    prompt_tokens=12,
                    completion_tokens=12,
                )

        rt.set_model_factory(lambda: _RuntimeAnswerModel())
        m = rt.create_mission(title="FaultIsolatedRuntime", objective="Never stick RUNNING on memory failure")
        chat = rt.run_chat(m.mission_id, message="给我结果", wait=True)

        assert chat["result"]["status"] == "COMPLETED"
        assert chat["result"]["answer"] == "运行时记忆隔离验证通过"
        assert rt.missions.get_mission(m.mission_id).status is RunState.COMPLETED
        assert rt.is_mission_busy(m.mission_id) is False


def test_p1c_explicit_save_preference_under_full_pinned_capacity_never_breaks_chat(tmp_path: Path) -> None:
    app = _make_app(tmp_path / "ws_p1c_save_pref")
    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        rt.memory.max_records_per_scope = 10

        # Fill global scope to hard pinned capacity so remember() raises MemoryCapacityError
        for idx in range(10):
            rt.memory.remember(
                layer=MemoryLayer.SEMANTIC,
                scope="global",
                memory_key=f"pinned.core.{idx}",
                content=f"永久钉选基线记忆_{idx}",
                pinned=True,
                confirmed_by="owner",
            )
        with pytest.raises(MemoryCapacityError):
            rt.memory.remember(layer=MemoryLayer.SEMANTIC, scope="global", content="必触发容量上限")

        class _ReplyModel:
            model = "fake-pref-cap"

            def complete(self, messages: list[Message], **_kwargs: object) -> Completion:
                del messages
                return Completion(
                    text=json.dumps({"action": "final", "thought": "ok", "answer": "已先给结论：方案可行"}),
                    model=self.model,
                    prompt_tokens=10,
                    completion_tokens=10,
                )

        rt.set_model_factory(lambda: _ReplyModel())
        m = rt.create_mission(title="SavePrefUnderFullCap", objective="Reply despite full memory")

        # 1. Direct DotsRuntime.run_chat(..., save_preference=True, preference_rule="永远先给结论", wait=True)
        out = rt.run_chat(
            m.mission_id,
            message="帮我评估这个方案",
            save_preference=True,
            preference_rule="永远先给结论",
            wait=True,
        )
        assert out["result"]["status"] == "COMPLETED"
        assert out["result"]["answer"] == "已先给结论：方案可行"
        assert rt.missions.get_mission(m.mission_id).status is RunState.COMPLETED

        # 2. Same scenario via FastAPI POST /api/dots/missions/{mid}/chat
        http_res = client.post(
            f"/api/dots/missions/{m.mission_id}/chat",
            json={
                "message": "再帮我复核一遍",
                "save_preference": True,
                "preference_rule": "永远附带风险边界",
                "wait": True,
            },
        )
        assert http_res.status_code == 200, f"expected 200 despite full memory, got {http_res.status_code}: {http_res.text}"
        body = http_res.json()
        assert body["result"]["status"] == "COMPLETED"
        assert body["result"]["answer"] == "已先给结论：方案可行"


def test_p1c_stale_stored_temperature_reclamation_and_propose_preference_capacity(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    try:
        memory = PersonalMemoryStore(store, max_records_per_scope=10)
        assert memory.max_records_per_scope == 10

        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        stale_90d_iso = (now_dt - timedelta(days=90)).isoformat().replace("+00:00", "Z")

        def _seed_10_stale_hot_records(scope: str) -> None:
            for idx in range(10):
                rec = memory.remember(
                    layer=MemoryLayer.SEMANTIC,
                    scope=scope,
                    memory_key=f"stale.fact.{idx}",
                    content=f"九十天前未再访问的旧事实_{idx}",
                    importance=0.90,
                    now_iso=stale_90d_iso,
                ).record
                # Stored temperature column stays HOT (~0.70+), while LIVE temperature at `now` decayed < 0.15!
                assert rec.temperature >= 0.70, f"expected stale stored temp >= 0.70, got {rec.temperature}"
                live_t = rec.live_temperature(now_iso=now_iso)
                assert live_t < 0.15, f"expected live temp < 0.15 after 90d, got {live_t}"

        # Part 1: remember(..., now_iso=now) reclaims stale-cold records even though stored temperature is ~0.70+
        _seed_10_stale_hot_records("scope_stale_remember")
        fresh_outcome = memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="scope_stale_remember",
            memory_key="fresh.fact",
            content="今日新写入事实",
            now_iso=now_iso,
        )
        assert fresh_outcome.created is True
        assert fresh_outcome.record.content == "今日新写入事实"
        assert (
            len(memory.list_memories(scopes=("scope_stale_remember",), include_superseded=True, limit=50))
            <= 10
        )

        # Part 2: propose_preference(...) ALSO reclaims stale-cold records based on LIVE temperature
        _seed_10_stale_hot_records("scope_stale_propose")
        prop_outcome = memory.propose_preference(
            memory_key="pref.summary_style",
            content="所有汇报永远先给三点核心结论",
            scope="scope_stale_propose",
        )
        assert prop_outcome.created is True
        assert prop_outcome.requires_confirmation is True
        assert (
            len(memory.list_memories(scopes=("scope_stale_propose",), include_superseded=True, limit=50))
            <= 10
        )

        # Part 3: When all 10 slots are genuinely pinned/protected, propose_preference MUST enforce capacity
        for idx in range(10):
            memory.remember(
                layer=MemoryLayer.SEMANTIC,
                scope="scope_pinned_full",
                memory_key=f"pin.{idx}",
                content=f"受保护核心记忆_{idx}",
                pinned=True,
                confirmed_by="owner",
                now_iso=now_iso,
            )
        with pytest.raises(MemoryCapacityError):
            memory.propose_preference(
                memory_key="pref.overflow",
                content="不应绕过硬容量限制的新偏好提案",
                scope="scope_pinned_full",
            )
        assert (
            len(memory.list_memories(scopes=("scope_pinned_full",), include_superseded=True, limit=50))
            == 10
        )
    finally:
        store.close()
