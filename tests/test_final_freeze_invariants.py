# ruff: noqa: RUF001
"""Final pre-freeze closure invariants: mission-level cancel exclusivity, restore crash journal,
structured Git operation acceptance, and cross-session long-instruction fidelity."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import (
    RESTORE_JOURNAL_NAME,
    BackupError,
    create_backup,
    reconcile_interrupted_restore,
    restore_backup,
)
from daedalus.application.coding_worker import FileOp, ScriptedWorker
from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    OutboxStatus,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.handoff import MissionManager
from daedalus.harness.outbox import OutboxError, ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    init_repo(repo)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    initial_commit(repo, "init")


# =============================================================================
# Stage 1: Mission-level Cancel Exclusivity (`P0.1`) & Restore Crash Journal (`P0.2`)
# =============================================================================


def test_p01_mission_cancel_blocks_both_outbox_and_local_write_tools_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0.1:
    1. Cancelling a mission at `MissionManager.cancel_mission()` immediately blocks BOTH Outbox L3 tools
       AND non-outbox local write tools (`REVERSIBLE_LOCAL`) inside the SQLite transaction — even BEFORE
       per-row outbox cleanup runs!
    2. A stale session that lost ownership of its mission cannot dispatch tools.
    3. An unexpected `OutboxError` during `record_outcome()` is NEVER silently swallowed.
    """
    with EventStore(tmp_path / "mission_cancel_race.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)

        # Part A: Deterministic check — cancel mission ONLY (do NOT touch outbox rows yet!).
        # Neither an approved PENDING L3 outbox tool NOR a non-outbox L1 local write tool may execute.
        m1 = missions.create_mission(objective="测试任务级取消", title="取消互斥")
        s1, _ = missions.start_session(m1.mission_id, actor="owner")
        invocations = {"l3": 0, "l1": 0}

        reg = ToolRegistry()
        l3_spec = ToolSpec(
            name="ext_notify",
            description="L3 external notify",
            risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
            input_schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
        )
        l1_spec = ToolSpec(
            name="local_write",
            description="L1 local write",
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        )
        reg.register(
            l3_spec,
            lambda _a: (invocations.__setitem__("l3", invocations["l3"] + 1) or ToolResult(call_id="", tool_name="ext_notify", ok=True, output="ok")),
        )
        reg.register(
            l1_spec,
            lambda _a: (invocations.__setitem__("l1", invocations["l1"] + 1) or ToolResult(call_id="", tool_name="local_write", ok=True, output="ok")),
        )
        executor = ToolExecutor(reg, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

        l3_call = ToolCall(call_id="c-l3", tool_name="ext_notify", arguments={"msg": "should-not-send"})
        prep = outbox.prepare(
            l3_call,
            l3_spec,
            mission_id=m1.mission_id,
            session_id=s1.session_id,
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        outbox.approve_and_claim(
            prep.record.outbox_id,
            approval_id="appr-m1",
            expected_args_digest=l3_call.args_digest(),
        )

        # Cancel ONLY the mission (simulating the window BEFORE per-row outbox cleanup runs!).
        missions.cancel_mission(m1.mission_id, actor="owner", reason="user_stop")

        res_l3 = executor.execute(
            l3_call,
            constraints=MissionConstraints(allowed_tools=("ext_notify", "local_write")),
            mission_id=m1.mission_id,
            session_id=s1.session_id,
            turn=1,
            approved_outbox_id=prep.record.outbox_id,
        )
        assert not res_l3.ok and "CANCELLED" in res_l3.error
        assert invocations["l3"] == 0

        res_l1 = executor.execute(
            ToolCall(call_id="c-l1", tool_name="local_write", arguments={"path": "drafts/x.md"}),
            constraints=MissionConstraints(allowed_tools=("ext_notify", "local_write")),
            mission_id=m1.mission_id,
            session_id=s1.session_id,
            turn=1,
        )
        assert not res_l1.ok and "mission_not_executable" in res_l1.error and "CANCELLED" in res_l1.error
        assert invocations["l1"] == 0

        # Part B: Stale session ownership rejection (s_old tries to run after s_new owns the mission).
        m2 = missions.create_mission(objective="所有权校验", title="会话所有权")
        s_old, _ = missions.start_session(m2.mission_id, actor="owner")
        missions.pause_mission(m2.mission_id, actor="owner", reason="pause")
        s_new, _ = missions.start_session(m2.mission_id, actor="owner")
        assert s_old.session_id != s_new.session_id
        res_stale = executor.execute(
            ToolCall(call_id="c-stale", tool_name="local_write", arguments={"path": "drafts/y.md"}),
            constraints=MissionConstraints(allowed_tools=("local_write",)),
            mission_id=m2.mission_id,
            session_id=s_old.session_id,
            turn=1,
        )
        assert not res_stale.ok and "no longer owns mission" in res_stale.error
        assert invocations["l1"] == 0

        # Part C: Real 2-thread race between MissionManager.cancel_mission() and local_write dispatch.
        for idx in range(15):
            mr = missions.create_mission(objective=f"并发取消 {idx}", title=f"并发 {idx}")
            sr, _ = missions.start_session(mr.mission_id, actor="owner")
            ran = {"n": 0}
            rr = ToolRegistry()
            rr.register(
                l1_spec,
                lambda _a, _ran=ran: (
                    _ran.__setitem__("n", _ran["n"] + 1)
                    or time.sleep(0.001)
                    or ToolResult(call_id="", tool_name="local_write", ok=True, output="wrote")
                ),
            )
            exr = ToolExecutor(rr, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
            bar = threading.Barrier(2)
            out_r: list[ToolResult] = []
            errs: list[Exception] = []

            def _do_tool(
                _b: threading.Barrier = bar,
                _ex: ToolExecutor = exr,
                _mid: str = mr.mission_id,
                _sid: str = sr.session_id,
                _out: list[ToolResult] = out_r,
                _errs: list[Exception] = errs,
            ) -> None:
                try:
                    _b.wait()
                    _out.append(
                        _ex.execute(
                            ToolCall(call_id="c-race", tool_name="local_write", arguments={"path": "a.md"}),
                            constraints=MissionConstraints(allowed_tools=("local_write",)),
                            mission_id=_mid,
                            session_id=_sid,
                            turn=1,
                        )
                    )
                except (RuntimeError, ValueError, OSError, DaedalusError) as exc:  # pragma: no cover
                    _errs.append(exc)

            def _do_cancel(
                _b: threading.Barrier = bar,
                _mid: str = mr.mission_id,
                _errs: list[Exception] = errs,
            ) -> None:
                try:
                    _b.wait()
                    missions.cancel_mission(_mid, actor="owner", reason="race_cancel")
                except (RuntimeError, ValueError, OSError, DaedalusError) as exc:  # pragma: no cover
                    _errs.append(exc)

            t1 = threading.Thread(target=_do_tool)
            t2 = threading.Thread(target=_do_cancel)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            assert not errs
            assert len(out_r) == 1
            if not out_r[0].ok:
                assert ran["n"] == 0
                assert "mission_not_executable" in out_r[0].error
            else:
                assert ran["n"] == 1

        # Part D: Unexpected OutboxError on record_outcome() MUST surface explicitly (never silent pass).
        m3 = missions.create_mission(objective="持久化失败告警", title="Outbox持久化")
        s3, _ = missions.start_session(m3.mission_id, actor="owner")
        c3 = ToolCall(call_id="c-persist", tool_name="ext_notify", arguments={"msg": "persist-check"})
        p3 = outbox.prepare(
            c3,
            l3_spec,
            mission_id=m3.mission_id,
            session_id=s3.session_id,
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        outbox.approve_and_claim(p3.record.outbox_id, approval_id="appr-p3", expected_args_digest=c3.args_digest())
        monkeypatch.setattr(outbox, "record_outcome", lambda *_a, **_kw: (_ for _ in ()).throw(OutboxError("simulated_db_readonly")))
        res_p3 = executor.execute(
            c3,
            constraints=MissionConstraints(allowed_tools=("ext_notify",)),
            mission_id=m3.mission_id,
            session_id=s3.session_id,
            turn=1,
            approved_outbox_id=p3.record.outbox_id,
        )
        monkeypatch.undo()
        assert not res_p3.ok
        assert "outbox_persist_failed" in res_p3.error
        assert "simulated_db_readonly" in res_p3.extra.get("outbox_persist_error", "")


def test_p02_interrupted_restore_crash_journal_auto_recovers_and_incomplete_rollback_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0.2:
    1. A process crash mid-swap leaving `.restore-journal.json` in `phase='swapping'` is AUTOMATICALLY rolled back
       to the original live DB when the app/runtime starts up (`reconcile_interrupted_restore`).
    2. A post-swap `_verify(target)` failure automatically rolls back instead of leaving a broken DB live.
    3. If rollback itself hits an `OSError`, `restore_backup()` MUST NOT claim 'rolled back cleanly'; it preserves
       `.restore-journal.json` with `phase='rollback_incomplete'` and blocks subsequent runtime startup (fail-closed).
    """
    from daedalus.application import backup as backup_mod

    ws_root = tmp_path / "ws_crash_restore"
    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    app = create_app(settings)
    with TestClient(app) as client:
        client.post("/api/dots/missions", json={"objective": "备份前原始任务", "title": "原始任务"})
        bk = create_backup(settings.workspace, label="before-crash")
        assert bk.verified
        # Add a post-backup mission to the LIVE workspace so we can distinguish LIVE vs BACKUP bytes!
        client.post("/api/dots/missions", json={"objective": "备份后新增活数据", "title": "活数据任务"})

    live_db = settings.workspace.database_path
    with sqlite3.connect(str(live_db)) as conn:
        live_titles_before = {r[0] for r in conn.execute("SELECT title FROM missions").fetchall()}
    assert {"原始任务", "活数据任务"} <= live_titles_before

    # 1. Simulate a sudden process crash midway through swap: daedalus.db swapped, journal stuck at `phase="swapping"`.
    stamp = "20261219T999999"
    aside_db = live_db.with_name(f"daedalus.db.replaced-{stamp}")
    staging_dir = ws_root / f".restore-staging-{stamp}"
    staging_dir.mkdir(parents=True, exist_ok=True)
    # Move live DB to aside and put backup DB at live path (half-completed swap!)
    live_db.rename(aside_db)
    live_db.write_bytes((Path(bk.path) / "daedalus.db").read_bytes())
    journal_path = ws_root / RESTORE_JOURNAL_NAME
    journal_path.write_text(
        json.dumps(
            {
                "stamp": stamp,
                "phase": "swapping",
                "staging_root": str(staging_dir),
                "entries": [
                    {"live": str(live_db), "aside": str(aside_db), "staged": str(staging_dir / "daedalus.db"), "had_live": True}
                ],
            }
        ),
        encoding="utf-8",
    )

    # Booting the app MUST automatically detect & roll back the interrupted restore BEFORE opening EventStore!
    app_recovered = create_app(settings)
    with TestClient(app_recovered) as client2:
        missions_after = {m["title"] for m in client2.get("/api/dots/missions").json().get("missions", [])}
        assert "活数据任务" in missions_after
    assert not journal_path.exists()
    assert not staging_dir.exists()

    # 2. Simulate post-swap `_verify(target)` failure -> MUST auto-rollback live workspace cleanly!
    real_verify = backup_mod._verify
    verify_calls = {"n": 0}

    def _fail_final_verify(path: Path) -> Any:
        verify_calls["n"] += 1
        # Call 1 = candidate verify, Call 2 = staged verify, Call 3 = post-swap target verify!
        res = real_verify(path)
        if verify_calls["n"] == 3:
            return backup_mod._Verification(
                events=res.events,
                last_event_id=res.last_event_id,
                schema_version=res.schema_version,
                integrity="simulated_post_swap_corruption",
                sequence_ok=False,
            )
        return res

    monkeypatch.setattr(backup_mod, "_verify", _fail_final_verify)
    with pytest.raises(BackupError, match="rolled back cleanly"):
        restore_backup(settings.workspace, source=bk.path, force=True)
    monkeypatch.undo()
    with sqlite3.connect(str(live_db)) as conn:
        live_titles_after_post_verify = {r[0] for r in conn.execute("SELECT title FROM missions").fetchall()}
    assert "活数据任务" in live_titles_after_post_verify
    assert not journal_path.exists()

    # 3. Simulate rollback ITSELF failing -> MUST NOT claim 'rolled back cleanly' AND MUST block startup (fail-closed)!
    real_rename = Path.rename

    def _fail_swap_and_rollback(self_p: Path, dst_p: Path) -> Path:
        if ".restore-staging-" in str(self_p) and self_p.name == "blobs":
            raise OSError("disk full during swap")
        if ".replaced-" in self_p.name and dst_p.name == "daedalus.db":
            raise OSError("read-only filesystem during rollback")
        return real_rename(self_p, dst_p)

    monkeypatch.setattr(Path, "rename", _fail_swap_and_rollback)
    with pytest.raises(BackupError, match="rollback was incomplete"):
        restore_backup(settings.workspace, source=bk.path, force=True)
    monkeypatch.undo()

    assert journal_path.is_file()
    jdata = json.loads(journal_path.read_text(encoding="utf-8"))
    assert jdata["phase"] == "rollback_incomplete"
    assert jdata["rollback_errors"]

    # Runtime / app startup MUST refuse to boot until operator resolves the incomplete rollback journal!
    with pytest.raises(BackupError, match="incomplete restore rollback"):
        reconcile_interrupted_restore(ws_root)
    with pytest.raises(BackupError, match="incomplete restore rollback"):
        create_app(settings)


# =============================================================================
# Stage 2: Full Structured Operation Acceptance, File Mode & Spec Digest (`P1.1`)
# =============================================================================


def test_p11_structured_operations_full_acceptance_file_mode_and_spec_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1.1:
    1. Every structured operation (`create`/`modify`/`delete`/`rename_from`/`rename_to`) MUST match actual Git tree changes:
       - `create` overwriting an existing file -> REJECTED!
       - `modify` creating a brand-new file -> REJECTED!
       - `delete` / `rename_from` leaving the old file behind -> REJECTED!
       - `rename_to` overwriting an existing file -> REJECTED!
    2. `target_operations` is cryptographically bound into `SpecBundle.digest()` (different ops -> different `spec_digest`).
    3. File executable mode drift (`100644` -> `100755`) during commit is caught BEFORE `sandbox.integrate()`.
    """
    with EventStore(tmp_path / "stage2_ops.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")

        # 1a. `create` overwriting an existing file -> REJECTED
        repo_ov = tmp_path / "projects/create_overwrite"
        _init_git_repo(repo_ov, {"existing.py": "V = 1\n"})
        head_ov = GitSandbox.main_commit(repo_ov)
        reg_ov = ToolRegistry()
        register_coding_repo_tool(
            reg_ov,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="existing.py", content="V = 2\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_ov = ToolExecutor(reg_ov, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="op-create-ov",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo_ov),
                    "goal": "create existing.py",
                    "target_paths": ["existing.py"],
                    "target_operations": [{"path": "existing.py", "operation": "create"}],
                    "max_attempts": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_ov.ok and "declared 'create' but overwrote existing file" in res_ov.output
        assert GitSandbox.main_commit(repo_ov) == head_ov

        # 1b. `modify` creating a brand-new file -> REJECTED
        repo_mc = tmp_path / "projects/modify_creates"
        _init_git_repo(repo_mc, {"kept.py": "K = 1\n"})
        head_mc = GitSandbox.main_commit(repo_mc)
        reg_mc = ToolRegistry()
        register_coding_repo_tool(
            reg_mc,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="brand_new.py", content="N = 1\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_mc = ToolExecutor(reg_mc, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="op-mod-new",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo_mc),
                    "goal": "modify brand_new.py",
                    "target_paths": ["brand_new.py"],
                    "target_operations": [{"path": "brand_new.py", "operation": "modify"}],
                    "max_attempts": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_mc.ok and "declared 'modify' but created a brand-new file" in res_mc.output
        assert GitSandbox.main_commit(repo_mc) == head_mc

        # 1c. `rename_from` leaving old file intact while creating new file -> REJECTED
        repo_rf = tmp_path / "projects/rename_leftover"
        _init_git_repo(repo_rf, {"old.py": "O = 1\n"})
        head_rf = GitSandbox.main_commit(repo_rf)
        reg_rf = ToolRegistry()
        register_coding_repo_tool(
            reg_rf,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="new.py", content="O = 1\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_rf = ToolExecutor(reg_rf, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="op-ren-leftover",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo_rf),
                    "goal": "rename old.py to new.py",
                    "target_paths": ["old.py", "new.py"],
                    "target_operations": [
                        {"path": "old.py", "operation": "rename_from"},
                        {"path": "new.py", "operation": "rename_to"},
                    ],
                    "max_attempts": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_rf.ok and "declared 'rename_from' but file was not deleted" in res_rf.output
        assert GitSandbox.main_commit(repo_rf) == head_rf

        # 1d. `rename_to` overwriting an existing file -> REJECTED
        repo_rt = tmp_path / "projects/rename_to_overwrite"
        _init_git_repo(repo_rt, {"old.py": "O = 1\n", "existing_dst.py": "D = 1\n"})
        head_rt = GitSandbox.main_commit(repo_rt)
        reg_rt = ToolRegistry()
        register_coding_repo_tool(
            reg_rt,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(FileOp(op="delete", path="old.py"), FileOp(op="write", path="existing_dst.py", content="O = 1\n"))
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_rt = ToolExecutor(reg_rt, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="op-ren-to-ov",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo_rt),
                    "goal": "rename old.py to existing_dst.py",
                    "target_paths": ["old.py", "existing_dst.py"],
                    "target_operations": [
                        {"path": "old.py", "operation": "rename_from"},
                        {"path": "existing_dst.py", "operation": "rename_to"},
                    ],
                    "max_attempts": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_rt.ok and "declared 'rename_to' but overwrote existing file" in res_rt.output
        assert GitSandbox.main_commit(repo_rt) == head_rt

        # 2. `SpecBundle.digest()` MUST differ when `target_operations` differs (same goal & target_paths).
        from daedalus.harness.tools.coding_repo import _build_bundle

        b_mod = _build_bundle(
            goal_id="g-same",
            goal="update file",
            target_paths=("app.py",),
            target_operations=(("app.py", "modify"),),
            test_command="",
            isolation="host-process",
        )
        b_del = _build_bundle(
            goal_id="g-same",
            goal="update file",
            target_paths=("app.py",),
            target_operations=(("app.py", "delete"),),
            test_command="",
            isolation="host-process",
        )
        assert b_mod.digest() != b_del.digest()

        # 3. File mode drift (`100644` -> `100755`) introduced during commit MUST block promotion!
        repo_mode = tmp_path / "projects/mode_drift"
        _init_git_repo(repo_mode, {"run.py": "print('v1')\n"})
        head_mode = GitSandbox.main_commit(repo_mode)
        reg_mode = ToolRegistry()
        register_coding_repo_tool(
            reg_mode,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="run.py", content="print('v2')\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        real_commit = GitSandbox.commit

        def _chmod_during_commit(self_sb: GitSandbox, message: str) -> str:
            (self_sb.worktree_path / "run.py").chmod(0o755)
            return real_commit(self_sb, message)

        monkeypatch.setattr(GitSandbox, "commit", _chmod_during_commit)
        res_mode = ToolExecutor(reg_mode, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="op-mode-drift",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo_mode), "goal": "update run.py", "target_paths": ["run.py"], "max_attempts": 1},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        monkeypatch.undo()
        assert not res_mode.ok and "committed blob digest mismatch (mode/content)" in res_mode.output
        assert GitSandbox.main_commit(repo_mode) == head_mode


# =============================================================================
# Stage 3: Cross-Session Long Instruction Fidelity (`P1.2`) & Custom LoopConfig Preservation
# =============================================================================


def test_p12_long_instruction_8000_chars_and_custom_loop_config_survive_pause_and_resume(
    tmp_path: Path,
) -> None:
    """P1.2 + P2:
    1. An 8,000-char user instruction with a critical tail constraint AND `attached_sources` is persisted
       in full via content-addressed blob storage.
    2. After pausing mid-session AND resuming in a fresh `DotsRuntime` instance (simulating restart),
       the model in the resumed session STILL receives BOTH the opening intent, the tail constraint
       past char 7,900, AND the attached source references!
    3. Custom `LoopConfig` overrides (`max_turns`, `max_tokens`) survive pause/resume without resetting to defaults.
    """
    from daedalus.harness.loop import LoopConfig

    ws_root = tmp_path / "ws_p12"
    db_path = tmp_path / "p12.db"
    tail_sentinel = "TAIL_CONSTRAINT_8000_MUST_SURVIVE_RESUME"
    head_sentinel = "HEAD_OBJECTIVE_START_MARKER"
    attached_ref = "[已挂载只读素材: sources/policy.md @99aa88bb · 小标题: 禁止自动外发]"
    full_8000 = head_sentinel + ("中" * (8000 - len(head_sentinel) - len(tail_sentinel))) + tail_sentinel
    assert len(full_8000) == 8000

    # Session 1: Run with custom LoopConfig(max_turns=1, max_tokens=18_500) -> pauses after 1 tool turn!
    with EventStore(db_path) as store1:
        rt1 = DotsRuntime(
            store=store1,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=store1),
            model_factory=lambda: ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "inspect workspace before finishing",
                        "tool_calls": [{"call_id": "ls-1", "tool_name": "fs_list", "arguments": {"path": "."}}],
                    }
                ]
            ),
        )
        try:
            mission = rt1.create_mission(objective="长指令跨会话保真测试", title="长指令保真")
            r1 = rt1.run_chat(
                mission.mission_id,
                message=full_8000,
                user_text=full_8000,
                attached_sources=[attached_ref],
                wait=True,
                config=LoopConfig(max_turns=1, max_tokens=18_500, max_wall_sec=120.0),
            )
            assert r1["result"]["status"] == RunState.PAUSED.value
            # Verify full blob was persisted while timeline summary remained bounded at 4,000 chars
            user_evts = [e for e in rt1.events.events_after(mission.mission_id, 0) if e.event_type == "user_message"]
            assert len(user_evts) == 1
            assert len(user_evts[0].payload["message"]) == 4000
            assert user_evts[0].payload.get("message_blob_sha256")
            assert user_evts[0].payload.get("message_full_chars", 0) > 8000
        finally:
            rt1.close()

    # Session 2: Fresh runtime instance (restart!) resumes the paused mission -> inspect exact prompt sent to model!
    resumed_prompts: list[str] = []

    class _InspectingModel(ScriptedModel):
        def complete(self, messages, **kwargs):
            for m in messages:
                content = m["content"] if isinstance(m, dict) else getattr(m, "content", "")
                resumed_prompts.append(str(content))
            return super().complete(messages, **kwargs)

    with EventStore(db_path) as store2:
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=store2),
            model_factory=lambda: _InspectingModel(
                [{"action": "final", "thought": "done", "answer": "已严格遵循首尾全部约束完成任务。"}]
            ),
        )
        try:
            # Verify persisted custom LoopConfig overrides survived restart
            snap = rt2._latest_session_auth_snapshot(mission.mission_id)
            assert snap.get("loop_overrides", {}).get("max_turns") == 1
            assert snap.get("loop_overrides", {}).get("max_tokens") == 18_500

            # Verify conversation_history() hydrates FULL prompt (> 8000 chars) from blob_store!
            hist = rt2.events.conversation_history(mission.mission_id)
            user_hist = "\n".join(text for role, text in hist if role == "user")
            assert head_sentinel in user_hist
            assert tail_sentinel in user_hist
            assert attached_ref in user_hist

            # Verify the actual model call during resume_mission() receives head, tail constraint, AND attached source!
            r2 = rt2.resume_mission(mission.mission_id, actor="owner", wait=True)
            assert r2["result"]["status"] == RunState.COMPLETED.value
            all_seen = "\n".join(resumed_prompts)
            assert head_sentinel in all_seen, "Resumed session lost opening instruction!"
            assert tail_sentinel in all_seen, "Resumed session lost 8,000-char tail constraint!"
            assert attached_ref in all_seen, "Resumed session lost attached_sources reference!"
        finally:
            rt2.close()


