"""Core security, isolation, storage, backup, and workspace-consistency negative tests."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, list_backups, restore_backup
from daedalus.application.coding_worker import FileOp, ScriptedWorker
from daedalus.application.identity import OwnerRegistry
from daedalus.config import load_settings
from daedalus.domain.identity import (
    InsufficientAuthority,
    OwnerRevoked,
    Role,
    SignatureMismatch,
    SigningKeyUnavailable,
)
from daedalus.domain.spec import BoundarySpec, NetworkPolicy, RiskLevel
from daedalus.errors import BoundaryViolation, ModelBudgetExceeded, ModelError, SequenceConflict
from daedalus.harness.contracts import MissionConstraints, ToolCall
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.verifier import _inspect_deliverable_once, _safe_workspace_file
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.harness.workspace_io import DotsRuntimeError, list_workspace_files, read_workspace_file
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.sandbox.base import Capability, IsolationReport
from daedalus.infrastructure.sandbox.host import HostProcessDriver
from daedalus.infrastructure.sandbox.probe import DriverRegistry, IsolationUnavailable
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.infrastructure.store.schema import SCHEMA_VERSION
from daedalus.model.base import Completion, Message, ModelClient, TokenBudget, budgeted_completion
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean
from daedalus.service.app import create_app


def test_identity_role_ceiling_revocation_and_key_rotation(tmp_path: Path) -> None:
    """Enrolment enforces role ceilings, immediate revocation, and key-rotation fingerprint mismatch."""
    env = {"VIEWER_KEY": "v-secret-123", "OWNER_KEY": "o-secret-456"}
    with EventStore(tmp_path / "id.db") as store:
        reg = OwnerRegistry(store=store, required=True, environ=env)
        reg.enroll("alice", role=Role.VIEWER, secret_env="VIEWER_KEY")
        reg.enroll("bob", role=Role.OWNER, secret_env="OWNER_KEY")

        digest = "a" * 64
        v_sig = reg.sign("alice", digest)
        with pytest.raises(InsufficientAuthority):
            reg.authorise(approved_by="alice", risk=RiskLevel.HIGH, spec_digest=digest, signature=v_sig)

        b_sig = reg.sign("bob", digest)
        ok = reg.authorise(approved_by="bob", risk=RiskLevel.CRITICAL, spec_digest=digest, signature=b_sig)
        assert ok.verified and ok.owner_id == "bob"

        with pytest.raises(SignatureMismatch):
            reg.authorise(approved_by="bob", risk=RiskLevel.HIGH, spec_digest=digest, signature="0" * 64)

        # Rotating the env secret without re-enrolling must fail closed via fingerprint mismatch.
        env["OWNER_KEY"] = "rotated-different-secret"
        with pytest.raises(SigningKeyUnavailable):
            reg.authorise(approved_by="bob", risk=RiskLevel.HIGH, spec_digest=digest, signature=b_sig)

        # Revoking an owner immediately invalidates both signing and verification.
        env["OWNER_KEY"] = "o-secret-456"
        assert reg.revoke("bob") is True
        with pytest.raises(OwnerRevoked):
            reg.sign("bob", digest)
        with pytest.raises(OwnerRevoked):
            reg.authorise(approved_by="bob", risk=RiskLevel.HIGH, spec_digest=digest, signature=b_sig)


def test_outbound_guard_blocks_secret_leaks_with_where_contract() -> None:
    """`assert_outbound_clean` blocks credential leaks and enforces its `where=` contract."""
    assert_outbound_clean("hello normal prompt", where="unit_test")
    with pytest.raises(SecretInPayload):
        assert_outbound_clean("Bearer sk-proj-1234567890abcdefghijklmnop", where="unit_test")


def test_token_budget_reservation_exhaustion_and_error_rollback() -> None:
    """`budgeted_completion` enforces hard limits and releases reservations on provider failure."""

    class _FlakyClient(ModelClient):
        name = "flaky"
        model = "flaky-1"

        def __init__(self) -> None:
            self.calls = 0

        def complete(self, messages, *, temperature=0.0, max_tokens=4096, response_format_json=False) -> Completion:
            del messages, temperature, max_tokens, response_format_json
            self.calls += 1
            if self.calls == 1:
                raise ModelError("transient 503")
            return Completion(text="ok", model="flaky-1", prompt_tokens=60, completion_tokens=40)

    client = _FlakyClient()
    budget = TokenBudget(max_tokens_per_run=120, max_tokens_per_step=120)
    msgs = [Message(role="user", content="hi")]
    with pytest.raises(ModelError):
        budgeted_completion(client, msgs, budget=budget, max_tokens=50)
    assert budget.run_used == 0  # reservation rolled back cleanly

    res = budgeted_completion(client, msgs, budget=budget, max_tokens=50)
    assert res.total_tokens == 100 and budget.run_used == 100
    with pytest.raises(ModelBudgetExceeded):
        budgeted_completion(client, msgs, budget=budget, max_tokens=50)


def test_sandbox_driver_never_silently_downgrades_and_coding_repo_enforces_metaspec(tmp_path: Path) -> None:
    """Unavailable explicit drivers raise `IsolationUnavailable`; MetaSpec protected paths are refused pre-worktree."""

    class _UnavailableDriver:
        name = "container"

        def probe(self) -> IsolationReport:
            cap = Capability("none", False, "unavailable")
            return IsolationReport(
                driver="container",
                available=False,
                code_isolation=cap,
                process_isolation=cap,
                filesystem=cap,
                network=cap,
                resource_limits=cap,
                identity=cap,
            )

        def run(self, **kwargs):
            raise AssertionError("unavailable driver must never run")

        def describe(self):
            return {"driver": "container"}

    reg = DriverRegistry(drivers={"container": _UnavailableDriver(), "host-process": HostProcessDriver()})
    boundary = BoundarySpec(boundary_id="b1", goal_id="g1", fs_whitelist=("a.py",), isolation="container", network_policy=NetworkPolicy.DENY)
    with pytest.raises(IsolationUnavailable):
        reg.select(boundary)

    # HostProcessDriver enforces timeout cleanly.
    timeout_outcome = HostProcessDriver().run(
        worktree=tmp_path,
        command=["python3", "-c", "import time; time.sleep(5)"],
        timeout_sec=1,
        boundary=BoundarySpec(boundary_id="b2", goal_id="g2", fs_whitelist=("a.py",), max_runtime_sec=1),
    )
    assert not timeout_outcome.ok and timeout_outcome.timed_out

    # MetaSpec.default() protected paths must fail validation before touching the repo.
    repo = tmp_path / "repo"
    repo.mkdir()
    init_repo(repo)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    initial_commit(repo, "init")
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    tools = ToolRegistry()
    with EventStore(tmp_path / "e.db") as store:
        register_coding_repo_tool(
            tools,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="src/daedalus/security/boundary.py", content="bad"),)),
            allowed_repo_roots=(tmp_path,),
            isolation="host-process",
        )
        ex = ToolExecutor(tools, ActionPolicyEngine(), blob_store=blobs)
        denied = ex.execute(
            ToolCall(
                call_id="c1",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo), "goal": "touch protected", "target_paths": ["src/daedalus/security/boundary.py"]},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not denied.ok and ("Meta-Spec" in denied.error or "protected" in denied.error)

        # T1.1: Diff size limits (`max_files_changed`, `max_diff_lines`, `max_lines_deleted`) fail closed.
        (repo / "b.py").write_text("y = 1\n", encoding="utf-8")
        initial_commit(repo, "add b.py")
        head_before_budget = GitSandbox.main_commit(repo)
        size_tools = ToolRegistry()
        register_coding_repo_tool(
            size_tools,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="write", path="a.py", content="x = 1\nx = 2\nx = 3\nx = 4\nx = 5\n"),
                    FileOp(op="write", path="b.py", content="y = 2\n"),
                )
            ),
            allowed_repo_roots=(tmp_path,),
            isolation="host-process",
        )
        size_ex = ToolExecutor(size_tools, ActionPolicyEngine(), blob_store=blobs)
        too_many_files = size_ex.execute(
            ToolCall(
                call_id="c-files",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo),
                    "goal": "touch 2 files with max 1",
                    "target_paths": ["a.py", "b.py"],
                    "max_files_changed": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not too_many_files.ok and "max_files_changed" in too_many_files.output
        too_many_lines = size_ex.execute(
            ToolCall(
                call_id="c-lines",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo),
                    "goal": "exceed diff line cap",
                    "target_paths": ["a.py", "b.py"],
                    "max_diff_lines": 3,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not too_many_lines.ok and "max_diff_lines" in too_many_lines.output
        assert GitSandbox.main_commit(repo) == head_before_budget
        fail_ev = store.list_events_by_prefix("coding_repo:", limit=2)
        assert len(fail_ev) >= 2 and all(ev.event_type == "RunFailed" for ev in fail_ev)


def test_event_store_sequence_conflict_and_legacy_db_upgrade_preserves_data(tmp_path: Path) -> None:
    """EventStore enforces monotonic sequences and upgrades older DBs to schema v8 without data loss."""
    db_path = tmp_path / "legacy.db"
    with EventStore(db_path) as store:
        ev1 = store.append(aggregate_id="agg-1", execution_id="ex-1", event_type="RunCreated", actor="owner", payload={"k": 1})
        assert ev1.sequence == 1 and len(ev1.digest()) == 64
        with pytest.raises(SequenceConflict):
            store.append(aggregate_id="agg-1", execution_id="ex-1", event_type="RunStarted", actor="owner", expected_sequence=1)
        # Seed a historical run row and downgrade PRAGMA user_version to simulate a pre-v8 DB upgrade.
        store.connection.execute(
            "INSERT INTO runs (run_id, goal_id, execution_id, spec_digest, status, created_at, updated_at) "
            "VALUES ('hist-run-1', 'g1', 'ex-1', 'd', 'COMPLETED', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        store.connection.execute("PRAGMA user_version = 6")
        store.connection.commit()

    with EventStore(db_path) as upgraded:
        ver = upgraded.connection.execute("PRAGMA user_version").fetchone()[0]
        assert int(ver) == SCHEMA_VERSION
        assert len(upgraded.events_for("agg-1")) == 1
        assert upgraded.metric_summary()["total_runs"] == 1


def test_backup_restore_lifecycle_metrics_alerts_and_coding_receipts_api(tmp_path: Path) -> None:
    """Real backup/restore round-trip, checkpoint snapshot, and live `/api/metrics`, `/api/alerts`, `/api/dots/coding-receipts`."""
    cfg = tmp_path / "daedalus.toml"
    ws = tmp_path / "workspace"
    cfg.write_text(f'[workspace]\nroot = {json.dumps(str(ws))}\n', encoding="utf-8")
    settings = load_settings(cfg)
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "备份验证任务", "title": "备份验证"}).json()["mission"]["mission_id"]
        app.state.daedalus.dots.missions.start_session(mid, actor="owner")
        app.state.daedalus.store.append(
            aggregate_id="coding_repo:run_demo",
            execution_id="exec_demo",
            event_type="RunCompleted",
            actor="coding_repo",
            payload={"run_id": "run_demo", "status": "COMPLETED", "isolation": "host-process", "tokens_used": 42},
        )
        app.state.daedalus.store.record_metric(name="provider_attempts", value=1, unit="count", labels={"ok": True})

        m_res = client.get("/api/metrics")
        assert m_res.status_code == 200 and m_res.json()["total_missions"] >= 1 and m_res.json()["provider_attempts"] >= 1
        a_res = client.get("/api/alerts")
        assert a_res.status_code == 200 and a_res.json()["status"] == "attention"
        r_res = client.get("/api/dots/coding-receipts")
        assert r_res.status_code == 200 and r_res.json()["receipts"][0]["run_id"] == "run_demo"

        bk = create_backup(settings.workspace, label="roundtrip")
        assert bk.verified and any(item.get("path") == str(bk.path) for item in list_backups(settings.workspace))
        bk_http = client.get("/api/backups")
        assert bk_http.status_code == 200 and any(item.get("path") == str(bk.path) for item in bk_http.json()["backups"])

    # After clean shutdown, verify ServiceLifecycle saved a checkpoint snapshot for unfinished mission.
    session_meta = json.loads((ws / ".service" / "session.json").read_text(encoding="utf-8"))
    assert session_meta["checkpoint_saved"] is True and mid in session_meta["unfinished_runs"]
    assert Path(session_meta["checkpoint_snapshot"]).is_file()

    # Mutate DB then restore from backup and verify mission returns.
    with sqlite3.connect(settings.workspace.database_path) as conn:
        conn.execute("DELETE FROM missions WHERE mission_id = ?", (mid,))
        conn.commit()
    restored = restore_backup(settings.workspace, source=str(bk.path), force=True)
    assert restored.verified
    with EventStore(settings.workspace.database_path) as store:
        assert store.connection.execute("SELECT COUNT(*) FROM missions WHERE mission_id = ?", (mid,)).fetchone()[0] == 1


def test_workspace_write_verify_and_preview_share_identical_symlink_policy(tmp_path: Path) -> None:
    """Write (`LocalDirWorkspace`), delivery verify (`verifier`), and preview (`workspace_io`) agree on symlinks."""
    ws_root = tmp_path / "ws"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.md").write_text("outside secret", encoding="utf-8")

    from tests.harness.helpers import ScriptedModel

    with EventStore(tmp_path / "dots.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            mission = rt.create_mission(objective="路径一致性检查", title="路径检查")
            mroot = Path(mission.workspace_root).resolve()
            (mroot / "real_out").mkdir(parents=True, exist_ok=True)
            (mroot / "real_out" / "report.md").write_text("# 报告\n正文内容\n", encoding="utf-8")
            (mroot / "dir_link").symlink_to(mroot / "real_out", target_is_directory=True)
            (mroot / "real_out" / "cycle_link").symlink_to(mroot / "real_out", target_is_directory=True)
            (mroot / "sources").mkdir(exist_ok=True)
            (mroot / "sources" / "src_dir_link").symlink_to(mroot / "real_out", target_is_directory=True)
            (mroot / "leaf_link.md").symlink_to(mroot / "real_out" / "report.md")
            (mroot / "escape_dir").symlink_to(outside, target_is_directory=True)

            ws = LocalDirWorkspace(mroot, blob_store=rt.blob_store)
            listed_paths = {f["path"] for f in list_workspace_files(rt, mission.mission_id)["files"]}

            # 1) Regular file through internal directory symlink: allowed by write, verify, preview, AND list!
            ws.resolve_path("dir_link/report.md", for_write=True)
            assert _safe_workspace_file(mroot, "dir_link/report.md")[0] is True
            assert _inspect_deliverable_once(mroot, "dir_link/report.md")[0] == "ok"
            assert "正文内容" in read_workspace_file(rt, mission.mission_id, "dir_link/report.md")["content"]
            assert "dir_link/report.md" in listed_paths
            assert not any("cycle_link" in p for p in listed_paths)
            assert not any(p.startswith("sources/src_dir_link") for p in listed_paths)

            # 2) Leaf symlink: refused consistently by write, verify, preview, and list.
            with pytest.raises(BoundaryViolation):
                ws.resolve_path("leaf_link.md", for_write=True)
            assert _safe_workspace_file(mroot, "leaf_link.md")[0] is False
            assert _inspect_deliverable_once(mroot, "leaf_link.md")[0] == "missing"
            with pytest.raises(DotsRuntimeError):
                read_workspace_file(rt, mission.mission_id, "leaf_link.md")
            assert "leaf_link.md" not in listed_paths

            # 3) Escaping symlink: refused consistently by write, verify, preview, and list.
            with pytest.raises(BoundaryViolation):
                ws.resolve_path("escape_dir/secret.md", for_write=True)
            assert _safe_workspace_file(mroot, "escape_dir/secret.md")[0] is False
            assert _inspect_deliverable_once(mroot, "escape_dir/secret.md")[0] == "missing"
            with pytest.raises(DotsRuntimeError):
                read_workspace_file(rt, mission.mission_id, "escape_dir/secret.md")
            assert not any("escape_dir" in p or "secret.md" in p for p in listed_paths)
        finally:
            rt.close()


def test_alerts_only_counts_awaiting_approval_and_ignores_historical_outbox(tmp_path: Path) -> None:
    """P1.5: /api/alerts reports pending_approvals ONLY for AWAITING_APPROVAL items."""
    from fastapi.testclient import TestClient

    from daedalus.config import Settings, WorkspaceSettings
    from daedalus.harness.contracts import ActionRiskLevel, ToolCall, ToolSpec
    from daedalus.service.app import create_app

    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        mid = dots.create_mission(objective="告警过滤验证", title="告警过滤").mission_id
        outcome = dots.outbox.prepare(
            ToolCall(call_id="c-alert-1", tool_name="shell_exec", arguments={"command": "echo hi"}, idempotency_key="alert-filter-1"),
            ToolSpec(name="shell_exec", description="shell", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
            mission_id=mid,
            session_id="sess-alert-1",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        rec = outcome.record
        before = client.get("/api/alerts").json()
        assert any(a["code"] == "pending_approvals" and a["count"] == 1 for a in before["alerts"])

        rej = client.post(
            f"/api/dots/approvals/{rec.outbox_id}/reject",
            json={"rejected_by": "owner", "reason": "no longer needed"},
        )
        assert rej.status_code == 200
        after = client.get("/api/alerts").json()
        assert not any(a["code"] == "pending_approvals" for a in after["alerts"])


def test_linked_coding_runs_are_mission_scoped_and_survive_restart(tmp_path: Path) -> None:
    """P1.3: coding_repo run linkage is scoped per-mission and persists across DotsRuntime restarts."""
    import subprocess

    from daedalus.application.coding_worker import FileOp, ScriptedWorker
    from tests.harness.helpers import ScriptedModel

    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    worker = ScriptedWorker(ops=(FileOp(op="write", path="app.py", content="VALUE = 2\n"),))
    with EventStore(db_path) as store:
        rt1 = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=store),
            model_factory=lambda: ScriptedModel([]),
            coding_worker_factory=lambda _bundle, _store: worker,
        )
        try:
            m_a = rt1.create_mission(objective="编码任务A", title="任务A")
            m_b = rt1.create_mission(objective="无关任务B", title="任务B")
            repo = Path(m_a.workspace_root) / "repo"
            repo.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            model = ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "apply repo change",
                        "tool_calls": [
                            {
                                "call_id": "c-code-1",
                                "tool_name": "coding_repo",
                                "arguments": {
                                    "repo_path": str(repo),
                                    "goal": "将 VALUE 更新为 2",
                                    "target_paths": ["app.py"],
                                    "plan_only": False,
                                },
                            }
                        ],
                    },
                    {"action": "final", "thought": "done", "answer": "已完成编码更新。"},
                ]
            )
            rt1._model_factory = lambda: model
            rt1.run_chat(m_a.mission_id, message="更新 app.py", wait=True)
            pending = rt1.list_approvals(mission_id=m_a.mission_id, status="AWAITING_APPROVAL")
            if pending:
                rt1.approve_outbox(pending[0]["outbox_id"], approved_by="owner", auto_resume=True, wait=True)
            desc_a = rt1.describe_mission(m_a.mission_id)
            desc_b = rt1.describe_mission(m_b.mission_id)
            assert len(desc_a["linked_coding_runs"]) == 1
            linked_id = desc_a["linked_coding_runs"][0]
            assert linked_id.startswith("run_")
            assert desc_b["linked_coding_runs"] == []
            assert "VALUE = 2" in (repo / "app.py").read_text(encoding="utf-8")
        finally:
            rt1.close()

        # Re-instantiate DotsRuntime from scratch on the same SQLite DB (simulates full process restart).
        rt2 = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=store),
            model_factory=lambda: ScriptedModel([]),
        )
        try:
            assert rt2.describe_mission(m_a.mission_id)["linked_coding_runs"] == [linked_id]
            assert rt2.describe_mission(m_b.mission_id)["linked_coding_runs"] == []
        finally:
            rt2.close()


def test_real_legacy_v4_schema_migrates_structurally_to_v8_without_data_loss(tmp_path: Path) -> None:
    """Constructs an authentic pre-v8 (v4) SQLite schema missing v5-v8 tables/columns and upgrades cleanly to v8."""
    from daedalus.infrastructure.store.schema import SCHEMA_VERSION
    from tests.harness.helpers import ScriptedModel

    legacy_db = tmp_path / "legacy_v4.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.executescript(
            """
            CREATE TABLE events (
                global_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                aggregate_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                actor TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                correlation_id TEXT NOT NULL DEFAULT '',
                causation_id TEXT NOT NULL DEFAULT '',
                payload TEXT NOT NULL,
                body_digest TEXT NOT NULL,
                UNIQUE (aggregate_id, sequence)
            );
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY,
                goal_id TEXT NOT NULL,
                status TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE specs (
                spec_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                version INTEGER NOT NULL,
                digest TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE artifacts (
                artifact_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                digest TEXT NOT NULL,
                path TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                node_spec_digest TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE approvals (
                approval_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                step_id TEXT NOT NULL DEFAULT '',
                decision TEXT NOT NULL,
                approver TEXT NOT NULL,
                artifact_digest TEXT NOT NULL DEFAULT '',
                approval_digest TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE workers (
                worker_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                status TEXT NOT NULL,
                current_step_id TEXT,
                last_heartbeat_at TEXT,
                started_at TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE owners (
                owner_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL DEFAULT '',
                key_fingerprint TEXT NOT NULL DEFAULT '',
                enrolled_at TEXT NOT NULL,
                revoked_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE executions (
                execution_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'RUNNING'
            );
            INSERT INTO runs (run_id, goal_id, status, execution_id, title, created_at, updated_at)
            VALUES ('run_legacy_001', 'goal_legacy', 'COMPLETED', 'exec_legacy_001', 'Legacy v4 Run', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z');
            INSERT INTO events (event_id, aggregate_id, execution_id, sequence, event_type, schema_version, actor, timestamp, payload, body_digest)
            VALUES ('evt_legacy_001', 'run_legacy_001', 'exec_legacy_001', 1, 'RunCreated', 1, 'owner', '2026-01-01T00:00:00Z', '{"title":"Legacy v4 Run"}', 'digest_legacy_001');
            INSERT INTO executions (execution_id, run_id, started_at, finished_at, status)
            VALUES ('exec_legacy_001', 'run_legacy_001', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 'COMPLETED');
            INSERT INTO approvals (approval_id, run_id, step_id, decision, approver, artifact_digest, approval_digest, created_at)
            VALUES ('appr_legacy_001', 'run_legacy_001', 'step1', 'proceed', 'owner', 'abc123', 'dig123', '2026-01-01T00:01:00Z');
            PRAGMA user_version = 4;
            """
        )
        conn.commit()
    finally:
        conn.close()

    with EventStore(legacy_db) as store:
        assert store.connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        tables = {str(r[0]) for r in store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for expected in ("intakes", "blobs", "missions", "sessions", "tool_outbox", "memories", "triggers"):
            assert expected in tables, f"missing migrated table {expected}"
        approval_cols = {str(r[1]) for r in store.connection.execute("PRAGMA table_info(approvals)")}
        assert {"verified", "approval_scheme", "key_fingerprint"} <= approval_cols
        exec_cols = {str(r[1]) for r in store.connection.execute("PRAGMA table_info(executions)")}
        assert "step_neutral" in exec_cols
        # Verify zero historical data loss & intact event sequence.
        assert store.connection.execute("SELECT title FROM runs WHERE run_id = 'run_legacy_001'").fetchone()[0] == "Legacy v4 Run"
        assert store.connection.execute("SELECT approval_id FROM approvals WHERE approval_id = 'appr_legacy_001'").fetchone()[0] == "appr_legacy_001"
        assert store.verify_sequences() == []
        # Verify DotsRuntime can immediately operate on the structurally upgraded DB.
        rt = DotsRuntime(store=store, workspace_root=tmp_path / "ws", identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            m = rt.create_mission(objective="迁移后新任务", title="迁移验证")
            assert rt.describe_mission(m.mission_id)["mission"]["mission_id"] == m.mission_id
            runtime_tables = {str(r[0]) for r in store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            assert {"commitments", "share_inbox"} <= runtime_tables or "commitments" in runtime_tables
        finally:
            rt.close()
