"""Phase 2 tests: cross-session Artifact handoff, crash recovery, taint carry, & Live Steering."""

from __future__ import annotations

from pathlib import Path

import pytest

from daedalus.domain.fsm import RunState
from daedalus.harness.contracts import MissionConstraints, ProgressArtifact, WorkspaceKind
from daedalus.harness.handoff import (
    DailyBudgetExhausted,
    HandoffDriftError,
    HandoffError,
    MissionManager,
    merge_progress_artifact,
    validate_progress_artifact,
)
from daedalus.harness.outbox import ToolOutbox
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore


def test_three_session_restart_continuity_and_anti_drift_guards(tmp_path: Path) -> None:
    """Reopening DB/blobs across 3 sessions preserves completed work and rejects silent drift."""
    db_path = tmp_path / "events.db"
    blob_dir = tmp_path / "blobs"
    constraints = MissionConstraints(
        allowed_tools=("fs_read", "fs_write"),
        max_turns_per_session=6,
        max_tokens_per_session=10_000,
        max_daily_tokens=30_000,
    )

    # --- Process 1: create mission and complete Step 1 ---
    with EventStore(db_path) as store:
        blobs = ContentAddressedBlobStore(blob_dir)
        mgr = MissionManager(store, blobs)
        mission = mgr.create_mission(
            title="Quarterly Report",
            objective="Compile Q1-Q3 metrics and write executive summary.",
            workspace_root=str(tmp_path / "ws"),
            workspace_kind=WorkspaceKind.LOCAL_DIR,
            constraints=constraints,
        )
        mission_id = mission.mission_id
        s1, b1 = mgr.start_session(mission_id)
        assert b1.previous_progress is None
        assert not b1.inherited_taint

        art1 = ProgressArtifact(
            mission_id=mission_id,
            session_id=s1.session_id,
            completed_items=("collect Q1 CSV",),
            pending_items=("collect Q2 CSV", "write summary"),
            verified_facts=("Q1 revenue = 1.2M",),
            constraints_digest=constraints.digest(),
        )
        s1_done, m1_done, sha1 = mgr.record_handoff(
            s1.session_id,
            art1,
            target_status=RunState.PAUSED,
            turn_count=2,
            tokens_used_total=1500,
            tainted=False,
            reason="checkpoint_after_q1",
        )
        assert s1_done.status is RunState.PAUSED
        assert m1_done.status is RunState.PAUSED
        assert sha1

    # --- Process 2 (fresh EventStore + BlobStore): resume, verify drift guard, complete Step 2 ---
    with EventStore(db_path) as store:
        blobs = ContentAddressedBlobStore(blob_dir)
        mgr = MissionManager(store, blobs)
        s2, b2 = mgr.start_session(mission_id)
        assert s2.parent_session_id == s1.session_id
        assert b2.previous_progress is not None
        assert b2.previous_progress.completed_items == ("collect Q1 CSV",)
        brief2 = b2.render_system_brief()
        assert "COMPLETED (DO NOT REDO):" in brief2
        assert "collect Q1 CSV" in brief2
        assert len(brief2) <= 8000

        # Drift guard: dropping a previously completed item is rejected!
        drifted_drop = ProgressArtifact(
            mission_id=mission_id,
            session_id=s2.session_id,
            completed_items=("collect Q2 CSV",),  # silently dropped "collect Q1 CSV"
            pending_items=("write summary",),
            constraints_digest=constraints.digest(),
        )
        with pytest.raises(HandoffDriftError, match="dropped silently"):
            mgr.record_handoff(
                s2.session_id,
                drifted_drop,
                target_status=RunState.PAUSED,
                turn_count=1,
                tokens_used_total=800,
                tainted=False,
            )

        # Drift guard: re-queuing an already-completed item in pending_items is rejected!
        drifted_redo = ProgressArtifact(
            mission_id=mission_id,
            session_id=s2.session_id,
            completed_items=("collect Q1 CSV", "collect Q2 CSV"),
            pending_items=("collect Q1 CSV", "write summary"),
            constraints_digest=constraints.digest(),
        )
        with pytest.raises(HandoffDriftError, match="reappeared in pending_items"):
            validate_progress_artifact(
                drifted_redo,
                expected_mission_id=mission_id,
                expected_session_id=s2.session_id,
                expected_constraints_digest=constraints.digest(),
                previous=b2.previous_progress,
            )

        # Valid monotonic merge succeeds and marks session 2 tainted.
        art2 = merge_progress_artifact(
            b2.previous_progress,
            mission_id=mission_id,
            session_id=s2.session_id,
            constraints_digest=constraints.digest(),
            completed_items=("collect Q2 CSV",),
            pending_items=("collect Q1 CSV", "write summary"),  # auto-deduped against completed
            verified_facts=("Q2 revenue = 1.5M",),
        )
        assert art2.completed_items == ("collect Q1 CSV", "collect Q2 CSV")
        assert art2.pending_items == ("write summary",)
        mgr.record_handoff(
            s2.session_id,
            art2,
            target_status=RunState.PAUSED,
            turn_count=2,
            tokens_used_total=1800,
            tainted=True,
            reason="checkpoint_after_q2",
        )

    # --- Process 3: cold restart inherits taint, applies Live Steering, and completes ---
    with EventStore(db_path) as store:
        blobs = ContentAddressedBlobStore(blob_dir)
        mgr = MissionManager(store, blobs)

        # Live Steering updates constraints version without mutating past events.
        new_constraints = MissionConstraints(
            allowed_tools=("fs_read", "fs_write"),
            max_turns_per_session=8,
            max_tokens_per_session=12_000,
            max_daily_tokens=30_000,
        )
        steered_mission, directive = mgr.steer_mission(
            mission_id,
            actor="owner",
            instruction="Keep executive summary under 5 bullet points.",
            updated_constraints=new_constraints,
        )
        assert steered_mission.constraints_version == 2
        assert directive.previous_constraints_digest == constraints.digest()
        assert directive.new_constraints_digest == new_constraints.digest()

        s3, b3 = mgr.start_session(mission_id)
        # Taint persisted across restart until explicitly cleared by a human!
        assert b3.inherited_taint is True
        assert s3.tainted is True
        brief3 = b3.render_system_brief()
        assert "SECURITY_TAINT: ACTIVE" in brief3
        assert "Keep executive summary under 5 bullet points." in brief3

        # Clearing taint requires an explicit non-harness human actor.
        with pytest.raises(HandoffError, match="non-harness"):
            mgr.clear_taint(mission_id, actor="harness")
        mgr.clear_taint(mission_id, actor="owner", reason="verified external CSV values")

        art3 = merge_progress_artifact(
            b3.previous_progress,
            mission_id=mission_id,
            session_id=s3.session_id,
            constraints_digest=new_constraints.digest(),
            completed_items=("write summary",),
            pending_items=(),
            verified_facts=("Summary saved to summary.md",),
        )
        s3_done, m3_done, _sha3 = mgr.record_handoff(
            s3.session_id,
            art3,
            target_status=RunState.COMPLETED,
            turn_count=1,
            tokens_used_total=900,
            tainted=False,
            reason="completed",
        )
        assert s3_done.status is RunState.COMPLETED
        assert m3_done.status is RunState.COMPLETED
        assert len(mgr.list_sessions(mission_id)) == 3
        assert store.verify_sequences() == []


def test_abrupt_crash_recovery_and_daily_budget_rollover(tmp_path: Path) -> None:
    """Mid-session crash reconciles cleanly; daily token limit enforces & rolls over next UTC day."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        mgr = MissionManager(store, blobs, outbox=outbox)

        constraints = MissionConstraints(max_daily_tokens=2000)
        mission = mgr.create_mission(
            objective="Long running daily digest",
            constraints=constraints,
        )
        s1, _ = mgr.start_session(mission.mission_id, now_override="2026-12-03T08:00:00Z")
        art = ProgressArtifact(
            mission_id=mission.mission_id,
            session_id=s1.session_id,
            completed_items=("fetch inbox headers",),
            pending_items=("draft digest",),
            constraints_digest=constraints.digest(),
        )
        mgr.checkpoint_turn(
            s1.session_id,
            turn_count=1,
            tokens_delta=2000,
            tainted=True,
            progress=art,
            summary="turn 1 before simulated crash",
        )

        # Simulate abrupt crash: starting a second session while s1 is still RUNNING is refused.
        with pytest.raises(HandoffError, match="recover_crashed_session"):
            mgr.start_session(mission.mission_id, now_override="2026-12-03T08:05:00Z")

        # Recover crashed session back to PAUSED, preserving checkpointed progress & taint.
        rec_s1, rec_m = mgr.recover_crashed_session(mission.mission_id, reason="sigkill_simulated")
        assert rec_s1.status is RunState.PAUSED
        assert rec_m.status is RunState.PAUSED
        assert rec_s1.tainted is True

        # Same UTC day: daily token limit (2000/2000) blocks starting a new session.
        with pytest.raises(DailyBudgetExhausted):
            mgr.start_session(mission.mission_id, now_override="2026-12-03T09:00:00Z")

        # Next UTC day: daily budget rolls over to 0 and Session 2 resumes with verified progress.
        s2, b2 = mgr.start_session(mission.mission_id, now_override="2026-12-04T00:01:00Z")
        assert b2.remaining_daily_tokens == 2000
        assert b2.inherited_taint is True
        assert b2.previous_progress is not None
        assert b2.previous_progress.completed_items == ("fetch inbox headers",)
        assert s2.parent_session_id == s1.session_id
        assert store.verify_sequences() == []
