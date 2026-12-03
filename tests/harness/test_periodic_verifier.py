"""Phase 4 tests: independent PeriodicVerifier drift detection and daily operational digest."""

from __future__ import annotations

from pathlib import Path

from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel, NotificationSeverity
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    ProgressArtifact,
    ToolCall,
    ToolSpec,
)
from daedalus.harness.handoff import MissionManager
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.verifier import PeriodicVerifier, VerificationStatus
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore


def test_periodic_verifier_detects_false_completion_claim_and_auto_pauses(tmp_path: Path) -> None:
    """False completion claim (missing file or pending outbox) yields DRIFT_DETECTED & auto-pause."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)
        alerts = MemoryChannel(name="alerts")
        dispatcher = ChannelDispatcher(channels=(alerts,))
        verifier = PeriodicVerifier(
            store=store,
            missions=missions,
            channels=dispatcher,
        )

        constraints = MissionConstraints(allowed_tools=("fs_write",))
        mission = missions.create_mission(
            title="Weekly Report",
            objective="Write weekly report to report.md",
            workspace_root=str(ws_dir),
            constraints=constraints,
        )
        s1, _ = missions.start_session(mission.mission_id)

        # Model falsely claims `file:report.md` was created, while report.md does NOT exist on disk!
        hallucinated = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            completed_items=("Generated executive summary at file:report.md",),
            pending_items=(),
            verified_facts=("file:report.md is complete",),
            constraints_digest=constraints.digest(),
        )
        missions.checkpoint_turn(
            s1.session_id,
            turn_count=1,
            tokens_delta=300,
            tainted=False,
            progress=hallucinated,
        )

        report = verifier.verify_mission(mission.mission_id, auto_pause_on_drift=True)
        assert report.status is VerificationStatus.DRIFT_DETECTED
        assert report.auto_paused is True
        assert any("does not exist" in reason for reason in report.drift_reasons)
        # Mission must now be PAUSED automatically and an alert pushed!
        updated = missions.get_mission(mission.mission_id)
        assert updated is not None and updated.status is RunState.PAUSED
        assert any(m.severity is NotificationSeverity.ALERT for m in alerts.messages)

        # Now actually write report.md -> re-verification passes VERIFIED!
        (ws_dir / "report.md").write_text("# Weekly Report\nVerified content.\n", encoding="utf-8")
        ok_report = verifier.verify_mission(
            mission.mission_id,
            expected_files=("report.md",),
            invariants=(("has_heading", lambda: (True, "starts with #")),),
        )
        assert ok_report.status is VerificationStatus.VERIFIED
        assert ok_report.drift_reasons == ()

        # Unresolved PENDING mid-flight outbox crash is also caught as DRIFT_DETECTED!
        spec = ToolSpec(
            name="send_email",
            description="Send email",
            risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
        )
        outbox.prepare(
            ToolCall(call_id="c1", tool_name="send_email", arguments={"to": "a@b.com"}),
            spec,
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            turn=2,
            tainted_context=False,
            require_approval=False,
        )
        outbox_drift = verifier.verify_mission(mission.mission_id, auto_pause_on_drift=False)
        assert outbox_drift.status is VerificationStatus.DRIFT_DETECTED
        assert any("PENDING outbox" in r for r in outbox_drift.drift_reasons)
        assert store.verify_sequences() == []


def test_periodic_verifier_generates_and_pushes_daily_digest(tmp_path: Path) -> None:
    """Daily digest aggregates missions, tokens, taint, pending approvals, and memory bands."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        memory = PersonalMemoryStore(store)
        alerts = MemoryChannel(name="digest")
        dispatcher = ChannelDispatcher(channels=(alerts,))
        verifier = PeriodicVerifier(
            store=store,
            missions=missions,
            memory=memory,
            channels=dispatcher,
            kill_switch_probe=lambda: False,
        )

        m = missions.create_mission(title="Digest Test", objective="Check metrics")
        s, _ = missions.start_session(m.mission_id, now_override="2026-12-03T09:00:00Z")
        missions.checkpoint_turn(s.session_id, turn_count=2, tokens_delta=450, tainted=True)
        memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            memory_key="pref.daily",
            content="Send daily summary at 20:00.",
            pinned=True,
            confirmed_by="owner",
            now_iso="2026-12-03T08:00:00Z",
        )

        digest = verifier.push_daily_digest(day_iso="2026-12-03")
        assert digest.day == "2026-12-03"
        assert digest.missions_total == 1
        assert digest.sessions_today == 1
        assert digest.tainted_sessions == 1
        assert digest.memory_bands["hot"] >= 1
        assert digest.kill_switch_active is False
        assert len(alerts.messages) == 1
        assert "2026-12-03" in alerts.messages[0].summary
        assert store.verify_sequences() == []
