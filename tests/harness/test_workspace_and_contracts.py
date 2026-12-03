"""Phase 0 verification: Dots FSM extensions, harness contracts, and ExecutionWorkspace boundaries."""

from __future__ import annotations

from pathlib import Path

import pytest

from daedalus.domain.fsm import RUN_PARKED, RunState, resolve_run_transition
from daedalus.errors import BoundaryViolation, IllegalTransition
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    ProgressArtifact,
    ToolCall,
    WorkspaceKind,
)
from daedalus.harness.workspace import ExecutionWorkspace, GitWorkspace, LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit


def test_run_state_pause_and_waiting_event_transitions() -> None:
    """Dots long-running missions support explicit pause/event-wait without breaking FSM safety."""
    assert RunState.PAUSED in RUN_PARKED
    assert RunState.WAITING_EVENT in RUN_PARKED

    assert resolve_run_transition(RunState.RUNNING, "RunPaused") is RunState.PAUSED
    assert resolve_run_transition(RunState.PAUSED, "RunResumed") is RunState.RUNNING
    assert resolve_run_transition(RunState.RUNNING, "RunWaitingEvent") is RunState.WAITING_EVENT
    assert resolve_run_transition(RunState.WAITING_EVENT, "RunPaused") is RunState.PAUSED
    assert resolve_run_transition(RunState.WAITING_EVENT, "RunResumed") is RunState.RUNNING
    assert resolve_run_transition(RunState.PAUSED, "RunCancelled") is RunState.CANCELLED

    # Terminal states cannot silently reopen via RunPaused or RunResumed.
    with pytest.raises(IllegalTransition):
        resolve_run_transition(RunState.COMPLETED, "RunPaused")
    with pytest.raises(IllegalTransition):
        resolve_run_transition(RunState.FAILED, "RunResumed")


def test_harness_contracts_risk_semantics_and_deterministic_digests() -> None:
    assert not ActionRiskLevel.READ_ONLY.requires_outbox
    assert not ActionRiskLevel.REVERSIBLE_LOCAL.requires_outbox
    assert ActionRiskLevel.EXTERNAL_MUTATING.requires_outbox
    assert ActionRiskLevel.PRIVILEGED_IRREVERSIBLE.requires_outbox
    assert ActionRiskLevel.EXTERNAL_MUTATING.requires_human_approval_when_tainted

    call_a = ToolCall(call_id="c1", tool_name="send_email", arguments={"to": "a@example.com", "n": 1})
    call_b = ToolCall(call_id="c2", tool_name="send_email", arguments={"n": 1, "to": "a@example.com"})
    assert call_a.args_digest() == call_b.args_digest()
    assert call_a.resolved_idempotency_key(session_id="s1", turn=2) == call_b.resolved_idempotency_key(
        session_id="s1", turn=2
    )

    c = MissionConstraints(
        allowed_tools=("fs_read", "web_fetch"),
        allowed_egress_domains=("api.github.com",),
    )
    progress = ProgressArtifact(
        mission_id="m1",
        session_id="s1",
        completed_items=("step-1",),
        pending_items=("step-2",),
        constraints_digest=c.digest(),
    )
    assert len(c.digest()) == 64 and len(progress.digest()) == 64


def test_local_dir_workspace_supports_reversible_snapshots_and_enforces_boundaries(
    tmp_path: Path,
) -> None:
    """Non-Git local workspace allows bounded edits with deduplicated undo and blocks escapes."""
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    ws_root = tmp_path / "notes"
    ws = LocalDirWorkspace(ws_root, blob_store=blobs, writable_globs=("notes/**", "report.md"))
    assert isinstance(ws, ExecutionWorkspace)
    assert ws.kind is WorkspaceKind.LOCAL_DIR

    # 1. Create new file -> rollback deletes it cleanly.
    snap_new = ws.write_text("notes/today.md", "# Draft v1\n")
    assert not snap_new.existed
    assert ws.read_text("notes/today.md") == "# Draft v1\n"

    # 2. Overwrite file -> rollback restores previous content from content-addressed blob store.
    snap_edit = ws.write_text("notes/today.md", "# Draft v2\n")
    assert snap_edit.existed and snap_edit.previous_blob_sha256
    assert ws.read_text("notes/today.md") == "# Draft v2\n"
    ws.rollback_snapshot(snap_edit)
    assert ws.read_text("notes/today.md") == "# Draft v1\n"

    # 3. Delete file -> rollback restores it cleanly.
    snap_del = ws.delete_file("notes/today.md")
    assert not (ws_root / "notes/today.md").exists()
    ws.rollback_snapshot(snap_del)
    assert ws.read_text("notes/today.md") == "# Draft v1\n"

    # Rollback original creation removes file cleanly.
    ws.rollback_snapshot(snap_new)
    assert not (ws_root / "notes/today.md").exists()

    # 4. Boundary refusals: traversal, absolute path, symlink escape, denied platform path, out-of-scope write.
    outside = tmp_path / "secret.txt"
    outside.write_text("do not read", encoding="utf-8")
    escape_link = ws_root / "notes/escape.txt"
    escape_link.parent.mkdir(parents=True, exist_ok=True)
    escape_link.symlink_to(outside)

    for bad_path in ("../secret.txt", "/etc/passwd", "notes/escape.txt", ".env", ".ssh/id_rsa"):
        with pytest.raises(BoundaryViolation):
            ws.resolve_path(bad_path, for_write=False)

    # Read allowed for non-writable path inside root, write denied by writable_globs.
    (ws_root / "readonly.txt").write_text("immutable", encoding="utf-8")
    assert ws.read_text("readonly.txt") == "immutable"
    with pytest.raises(BoundaryViolation):
        ws.write_text("readonly.txt", "mutated")
    assert (ws_root / "readonly.txt").read_text(encoding="utf-8") == "immutable"


def test_git_workspace_adapter_wraps_git_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    init_repo(repo)
    (repo / "hello.txt").write_text("v1\n", encoding="utf-8")
    initial_commit(repo, "init")

    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    sandbox = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt", name="dots-git-ws")
    try:
        ws = GitWorkspace(sandbox, blob_store=blobs)
        assert isinstance(ws, ExecutionWorkspace)
        assert ws.kind is WorkspaceKind.GIT_REPO
        snap = ws.write_text("hello.txt", "v2\n")
        assert ws.read_text("hello.txt") == "v2\n"
        ws.rollback_snapshot(snap)
        assert ws.read_text("hello.txt") == "v1\n"
    finally:
        sandbox.remove()
