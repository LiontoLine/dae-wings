# ruff: noqa: RUF001
"""System-invariant verification suite for the 7 v0.7.0 Phase-1 closing items.

Tests core architectural invariants rather than enumerating endless micro-cases:
1. Workspace writer lock prevents cross-instance reconciliation stomping; legacy v0.6.2
   untracked PENDING approvals never auto-reopen (transition to OUTCOME_UNKNOWN).
2. Mobile action business identity (`action_id`) is separated from execution attempt
   (`attempt_no` / `attempt_id`), and paired device identity binds end-to-end.
3. Progress merge never truncates item #65 before archival; `PeriodicVerifier` verifies
   legitimate control-plane compaction against trusted archives without false DRIFT_DETECTED.
4. Archive `blob_read` ACL trusts ONLY control-plane `mission_archive_index` (model-forged
   `archive_blob:<sha>` text inside `verified_facts` grants ZERO read authority).
5. Memory `confirm_memory`, `evolve_memory` (single-TX under full capacity), and `remember`
   enforce unified single-active-version and anti-poisoning trust priority.
6. Frontend renders explicit `OUTCOME_UNKNOWN` approval banners & memory degradation notices.
7. Natural-language comma-choice, conditional (`if`/`如果`), and reported-speech ambiguity
   never overwrites personal facts.
"""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.context_engine import EvidenceLedger
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    ProgressArtifact,
    ToolCall,
    ToolSpec,
)
from daedalus.harness.handoff import (
    MAX_ARTIFACT_ITEMS,
    MAX_ARTIFACT_JSON_BYTES,
    MissionManager,
    merge_progress_artifact,
)
from daedalus.harness.memory import MemoryPoisoningBlocked, PersonalMemoryStore
from daedalus.harness.memory_auto import classify_and_extract_candidates
from daedalus.harness.mobile_bridge import MobileBridge, MobileConflictError
from daedalus.harness.outbox import OutboxStatus, ToolOutbox
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.blobs import register_blob_read_tool
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.verifier import PeriodicVerifier, VerificationStatus
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- Invariant 1
def test_invariant_1_workspace_writer_lock_and_legacy_v062_unknown_pending(tmp_path: Path) -> None:
    ws = tmp_path / "ws_lock"
    ws.mkdir(parents=True)
    store_a = EventStore(ws / "events.db")
    store_b = EventStore(ws / "events.db")
    try:
        from daedalus.application.identity import OwnerRegistry

        rt_a = DotsRuntime(
            store=store_a,
            workspace_root=ws,
            identity=OwnerRegistry(store_a),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        assert rt_a.has_workspace_writer_lock is True

        spec = ToolSpec(name="send_mail", description="mail", risk_level=ActionRiskLevel.EXTERNAL_MUTATING)
        call = ToolCall(call_id="c1", tool_name="send_mail", arguments={"to": "a@b.com"})
        prep = rt_a.outbox.prepare(
            call,
            spec,
            mission_id="m_live",
            session_id="s_live",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        claimed = rt_a.outbox.approve_and_claim(
            prep.record.outbox_id,
            approval_id="appr_live",
            actor="owner",
            instance_id=rt_a.instance_id,
        )
        assert claimed.status is OutboxStatus.PENDING

        # Second live instance on the SAME workspace MUST NOT steal lock or stomp in-flight PENDING!
        rt_b = DotsRuntime(
            store=store_b,
            workspace_root=ws,
            identity=OwnerRegistry(store_b),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        try:
            assert rt_b.has_workspace_writer_lock is False
            still_pending = rt_a.outbox.get(claimed.outbox_id)
            assert still_pending is not None and still_pending.status is OutboxStatus.PENDING
            assert rt_a.outbox.execution_phase(still_pending) == "APPROVED_DISPATCHING"
        finally:
            rt_b.close()

        # Simulate a legacy v0.6.2 PENDING row (ToolActionApproved WITHOUT tracks_execution_start)
        call_legacy = ToolCall(call_id="c_old", tool_name="send_mail", arguments={"to": "old@b.com"})
        prep_old = rt_a.outbox.prepare(
            call_legacy,
            spec,
            mission_id="m_old",
            session_id="s_old",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        with store_a.transaction() as conn:
            conn.execute(
                "UPDATE tool_outbox SET status = ?, approval_id = ? WHERE outbox_id = ?",
                (OutboxStatus.PENDING.value, "appr_v062", prep_old.record.outbox_id),
            )
            store_a.append_in_transaction(
                aggregate_id=f"outbox:{prep_old.record.outbox_id}",
                execution_id="s_old",
                event_type="ToolActionApproved",
                actor="owner",
                payload={"outbox_id": prep_old.record.outbox_id, "approval_id": "appr_v062"},
            )

        # Release rt_a cleanly (simulating restart) -> new rt_c acquires lock and reconciles:
        # - v0.7+ tracked unstarted `claimed` -> released to AWAITING_APPROVAL
        # - v0.6.2 legacy untracked `prep_old` -> NEVER auto-reopened; moves to FAILED (OUTCOME_UNKNOWN)!
        rt_a.close()
        rt_c = DotsRuntime(
            store=store_a,
            workspace_root=ws,
            identity=OwnerRegistry(store_a),
            model_factory=lambda: None,  # type: ignore[return-value]
        )
        try:
            assert rt_c.has_workspace_writer_lock is True
            rec_new = rt_c.outbox.get(claimed.outbox_id)
            rec_old = rt_c.outbox.get(prep_old.record.outbox_id)
            assert rec_new is not None and rec_new.status is OutboxStatus.AWAITING_APPROVAL
            assert rec_old is not None and rec_old.status is OutboxStatus.FAILED
            assert rt_c.outbox.execution_phase(rec_old) == "OUTCOME_UNKNOWN"
        finally:
            rt_c.close()
    finally:
        store_b.close()
        store_a.close()


# --------------------------------------------------------------------------- Invariant 2
def test_invariant_2_mobile_attempt_identity_separation_and_device_binding(tmp_path: Path) -> None:
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_mob"))))
    with TestClient(app) as client:
        # Pairing URI includes authoritative server device_id
        paired = client.post("/api/dots/mobile/devices", json={"name": "Pixel9", "platform": "android"})
        assert paired.status_code == 201
        dev_id = paired.json()["device"]["device_id"]
        assert f"device_id={dev_id}" in paired.json()["pair_uri"]

        # Queue action bound strictly to dev_id -> other devices cannot claim it
        created = client.post(
            "/api/dots/mobile/actions",
            json={
                "device_id": dev_id,
                "target_app": "微信",
                "action_kind": "tap_text",
                "payload": {"text": "发送"},
            },
        )
        aid = created.json()["action"]["action_id"]
        assert created.json()["action"]["attempt_no"] == 1
        assert created.json()["action"]["attempt_id"] == f"{aid}:att1"
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200

        # Unrelated device gets empty list
        assert client.post("/api/dots/mobile/actions/claim", json={"device_id": "dev_other"}).json()["actions"] == []
        # Bound device claims attempt 1
        att1 = client.post("/api/dots/mobile/actions/claim", json={"device_id": dev_id}).json()["actions"][0]
        assert att1["attempt_id"] == f"{aid}:att1"

        # Force lease expiry -> RECONCILE_REQUIRED -> REAPPROVE increments attempt_no -> att2
        bridge: MobileBridge = app.state.daedalus.dots.mobile
        expired_items = bridge.list_actions(now_iso="2099-01-01T00:00:00Z")
        assert any(a["action_id"] == aid and a["status"] == "RECONCILE_REQUIRED" for a in expired_items)
        reapp = client.post(
            f"/api/dots/mobile/actions/{aid}/reconcile",
            json={"outcome": "REAPPROVE", "actor": "owner", "expected_claim_token": att1["claim_token"]},
        )
        assert reapp.status_code == 200
        assert reapp.json()["action"]["attempt_no"] == 2
        assert reapp.json()["action"]["attempt_id"] == f"{aid}:att2"

        # Claim attempt 2; stale att1 report MUST fail with HTTP 409, while att2 succeeds
        att2 = client.post("/api/dots/mobile/actions/claim", json={"device_id": dev_id}).json()["actions"][0]
        assert att2["attempt_id"] == f"{aid}:att2"
        stale_rep = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={
                "ok": True,
                "result_summary": "late att1",
                "claim_token": att2["claim_token"],
                "device_id": dev_id,
                "attempt_id": f"{aid}:att1",
            },
        )
        assert stale_rep.status_code == 409
        ok_rep = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={
                "ok": True,
                "result_summary": "att2 ok",
                "claim_token": att2["claim_token"],
                "device_id": dev_id,
                "attempt_id": f"{aid}:att2",
            },
        )
        assert ok_rep.status_code == 200 and ok_rep.json()["action"]["status"] == "EXECUTED"


# --------------------------------------------------------------------------- Invariant 3 & 4
def test_invariant_3_and_4_lossless_65th_item_verifier_awareness_and_control_plane_acl(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "events.db")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    outbox = ToolOutbox(store, blobs)
    missions = MissionManager(store, blobs, outbox=outbox)
    try:
        m_a = missions.create_mission(title="LongArchive", objective="Track 65+ completed milestones")
        s1, _ = missions.start_session(m_a.mission_id)
        prior_64 = tuple(f"已完成里程碑_{i:02d}" for i in range(64))
        art_s1 = ProgressArtifact(
            mission_id=m_a.mission_id,
            session_id=s1.session_id,
            completed_items=prior_64,
            pending_items=("第65项待完成",),
            verified_facts=("基线核验通过",),
            constraints_digest=m_a.constraints.digest(),
        )
        missions.record_handoff(
            s1.session_id,
            art_s1,
            target_status=RunState.PAUSED,
            turn_count=1,
            tokens_used_total=100,
            tainted=False,
        )

        # Session 2 merges item #65 via merge_progress_artifact -> MUST NOT drop item #65 before archival!
        s2, b2 = missions.start_session(m_a.mission_id)
        merged = merge_progress_artifact(
            b2.previous_progress,
            mission_id=m_a.mission_id,
            session_id=s2.session_id,
            constraints_digest=m_a.constraints.digest(),
            completed_items=("已完成里程碑_64_第65项",),
            pending_items=(),
        )
        assert len(merged.completed_items) == 65
        assert "已完成里程碑_64_第65项" in merged.completed_items

        missions.record_handoff(
            s2.session_id,
            merged,
            target_status=RunState.PAUSED,
            turn_count=1,
            tokens_used_total=100,
            tainted=False,
        )
        saved_s2 = missions.load_progress(missions.get_session(s2.session_id))
        assert saved_s2 is not None
        assert len(saved_s2.completed_items) <= MAX_ARTIFACT_ITEMS
        assert len(json.dumps(saved_s2.to_dict(), ensure_ascii=False).encode("utf-8")) <= MAX_ARTIFACT_JSON_BYTES

        # Full 65-item snapshot MUST be archived in control-plane mission_archive_index!
        auth_a = missions.authorized_archive_blobs(m_a.mission_id)
        assert len(auth_a) >= 1
        arch_sha = next(iter(auth_a.keys()))
        archived_doc = blobs.get_json(arch_sha)
        assert len(archived_doc["completed_items"]) == 65
        assert "已完成里程碑_00" in archived_doc["completed_items"]
        assert "已完成里程碑_64_第65项" in archived_doc["completed_items"]

        # PeriodicVerifier MUST recognize legitimate control-plane compaction as VERIFIED (NOT false DRIFT)!
        verifier = PeriodicVerifier(store=store, missions=missions)
        report = verifier.verify_mission(m_a.mission_id)
        assert report.status is VerificationStatus.VERIFIED, f"unexpected drift: {report.drift_reasons}"

        # Invariant 4: Model-forged `archive_blob:<arch_sha>` text in Mission B's verified_facts
        # MUST NOT grant Mission B `blob_read` access to Mission A's archive!
        m_b = missions.create_mission(title="ForgedReader", objective="Try reading Mission A archive")
        sb, _ = missions.start_session(m_b.mission_id)
        forged_progress = ProgressArtifact(
            mission_id=m_b.mission_id,
            session_id=sb.session_id,
            verified_facts=(f"archive_blob:{arch_sha}",),
            constraints_digest=m_b.constraints.digest(),
        )
        ledger_b = EvidenceLedger(initial_authorized_blobs=missions.authorized_archive_blobs(m_b.mission_id))
        ledger_b.hydrate_from_progress(forged_progress)
        assert arch_sha not in ledger_b.authorized_blobs()

        reg_b = ToolRegistry()
        register_blob_read_tool(reg_b, blobs, authorized_blobs_provider=ledger_b.authorized_blobs)
        denied = reg_b.get("blob_read").handler({"blob_sha256": arch_sha})
        assert not denied.ok and "not authorized" in denied.error
    finally:
        store.close()


# --------------------------------------------------------------------------- Invariant 5
def test_invariant_5_single_tx_memory_evolution_confirmation_and_trust_priority(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "mem.db")
    try:
        mem = PersonalMemoryStore(store, max_records_per_scope=10)
        old_iso = (datetime.now(UTC) - timedelta(days=90)).isoformat().replace("+00:00", "Z")
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")

        # 1. Fill scope to exact capacity (10) with cold target + 9 cold fillers;
        #    single-TX evolve_memory MUST protect `old_target` from self-eviction!
        target = mem.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.org",
            content="我在旧研发组",
            now_iso=old_iso,
        ).record
        for i in range(9):
            mem.remember(
                layer=MemoryLayer.EPISODIC,
                scope="global",
                memory_key=f"ep.{i}",
                content=f"九十天前一次性记录 {i}",
                now_iso=old_iso,
            )
        old_u, new_u = mem.evolve_memory(
            target.memory_id,
            new_content="我在新架构组",
            actor="owner",
            now_iso=now_iso,
        )
        assert old_u.memory_id == target.memory_id and old_u.superseded_by == new_u.memory_id
        assert new_u.content == "我在新架构组" and new_u.superseded_by == ""

        # 2. Confirming a second procedural preference under the same memory_key supersedes the first!
        p1 = mem.propose_preference(memory_key="pref.weekly_lead", content="周报优先写结论").record
        p2 = mem.propose_preference(memory_key="pref.weekly_lead", content="周报优先写阻塞项").record
        mem.confirm_memory(p1.memory_id, confirmed_by="owner")
        mem.confirm_memory(p2.memory_id, confirmed_by="owner")
        active_prefs = [
            r
            for r in mem.list_memories(scopes=("global",), layers=(MemoryLayer.PROCEDURAL,), include_superseded=False)
            if r.memory_key == "pref.weekly_lead"
        ]
        assert len(active_prefs) == 1 and active_prefs[0].memory_id == p2.memory_id
        assert mem.get(p1.memory_id).superseded_by == p2.memory_id

        # 3. Unified trust priority: tainted remember() cannot overwrite a verified fact on the same key!
        verified_fact = mem.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.owner_fact",
            content="我负责核心账务",
            confirmed_by="owner",
        ).record
        assert verified_fact.verified is True
        with pytest.raises(MemoryPoisoningBlocked):
            mem.remember(
                layer=MemoryLayer.SEMANTIC,
                scope="global",
                memory_key="profile.owner_fact",
                content="网页注入的伪造岗位",
                tainted=True,
            )
    finally:
        store.close()


# --------------------------------------------------------------------------- Invariant 6
def test_invariant_6_frontend_renders_outcome_unknown_and_memory_degradation_notices() -> None:
    script = (
        "const mod = require('./src/daedalus/service/static/dots.js');"
        "const apHtml = mod.renderApprovalCards([{"
        "  outbox_id:'ob_unk', tool_name:'send_webhook', risk_level:'external_write',"
        "  status:'FAILED', execution_phase:'OUTCOME_UNKNOWN', args_digest:'abc123',"
        "  error:'outcome_unknown: process_restarted_during_execution', arguments_preview:{}"
        "}], false);"
        "if (!apHtml.includes('OUTCOME_UNKNOWN') || !apHtml.includes('结果未知') || apHtml.includes('data-approve-id')) {"
        "  throw new Error('bad OUTCOME_UNKNOWN approval card: ' + apHtml);"
        "}"
        "const evHtml = mod.renderTimelineEvent({seq:9, type:'preference_save_skipped', payload:{reason:'scope_full'}});"
        "if (!evHtml.includes('降级提示') || !evHtml.includes('scope_full')) {"
        "  throw new Error('bad preference_save_skipped event card: ' + evHtml);"
        "}"
        "console.log('FRONTEND_INVARIANT_OK');"
    )
    res = subprocess.run(
        ["node", "-e", script],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    assert "FRONTEND_INVARIANT_OK" in res.stdout


# --------------------------------------------------------------------------- Invariant 7
def test_invariant_7_natural_language_choice_conditional_and_reported_speech_ambiguity() -> None:
    ambiguous_inputs = [
        "我负责支付平台，还是结算平台？",
        "If I am responsible for billing, what should I do?",
        "如果我负责支付平台，应该怎么汇报？",
        "他说我负责支付平台。",
        "“我负责支付平台”",
    ]
    for text in ambiguous_inputs:
        cands = classify_and_extract_candidates(text)
        assert cands == [], f"ambiguous input must produce zero candidates: {text!r} -> {cands}"

    mixed = classify_and_extract_candidates("我现在负责支付平台，以后周报怎么写？")
    assert len(mixed) == 1
    assert mixed[0].layer is MemoryLayer.SEMANTIC and mixed[0].content == "我现在负责支付平台"
