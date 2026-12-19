# ruff: noqa: RUF001
"""Realistic, non-redundant cross-chain integration invariants covering Chains A, B, C, and D."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, restore_backup
from daedalus.application.coding_worker import FileOp, ModelWorker, ScriptedWorker
from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.domain.identity import Role
from daedalus.errors import DaedalusError, ModelBudgetExceeded, ModelTimeout
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, OutboxStatus, ToolCall, ToolResult, ToolSpec, TriggerKind
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.workspace_io import mount_shared_sources_to_mission
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, TokenBudget
from daedalus.service import legacy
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


def test_chain_a_clear_taint_then_approve_coding_repo_enforces_outbox_receipt_blob_and_no_double_exec_after_restart(
    tmp_path: Path,
) -> None:
    """P0-A1 + P1-A5: Clearing taint before approving coding_repo MUST still settle ToolOutbox, authorize receipt blob, and prevent double execution on restart."""
    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    exec_count = {"n": 0}

    class _CountingWorker:
        name = "counting-worker"

        def implement(self, sandbox: GitSandbox, context) -> object:
            exec_count["n"] += 1
            return ScriptedWorker(ops=(FileOp(op="write", path="app.py", content="VALUE = 42\n"),)).implement(sandbox, context)

    with EventStore(db_path) as store:
        identity = OwnerRegistry(store=store, required=True, environ={"OWNER_KEY": "owner-test-secret"})
        identity.enroll("owner", role=Role.OWNER, secret_env="OWNER_KEY")
        rt1 = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=identity,
            model_factory=lambda: ScriptedModel([]),
            coding_worker_factory=lambda _repo, _goal: _CountingWorker(),
        )
        try:
            # Generation-intent objective verifies coding_repo artifacts_written prevents false DRIFT_DETECTED.
            mission = rt1.create_mission(
                objective="写入文件 repo/app.py 并更新常量",
                title="污点清除后审批编码",
                constraints=MissionConstraints(allowed_tools=("taint_probe", "coding_repo", "fs_read", "fs_list", "fs_write")),
            )
            repo = Path(mission.workspace_root) / "repo"
            _init_git_repo(repo, {"app.py": "VALUE = 1\n"})

            # Force mission into tainted state via a tainted tool plugin, then invoke coding_repo so it parks AWAITING_APPROVAL.
            def _reg_taint_tool(registry: ToolRegistry, _m) -> None:
                registry.register(
                    ToolSpec(
                        name="taint_probe",
                        description="returns tainted text",
                        risk_level=ActionRiskLevel.READ_ONLY,
                        produces_tainted_output=True,
                        input_schema={"type": "object", "properties": {}},
                    ),
                    lambda _args: ToolResult(
                        call_id="",
                        tool_name="taint_probe",
                        ok=True,
                        output="external untrusted web payload",
                        tainted=True,
                    ),
                )

            rt1.register_tool_plugin(_reg_taint_tool)
            rt1._model_factory = lambda: ScriptedModel(
                [
                    {"action": "tool_calls", "thought": "read external", "tool_calls": [{"call_id": "t1", "tool_name": "taint_probe", "arguments": {}}]},
                    {
                        "action": "tool_calls",
                        "thought": "edit repo",
                        "tool_calls": [
                            {
                                "call_id": "c1",
                                "tool_name": "coding_repo",
                                "arguments": {"repo_path": str(repo), "goal": "update VALUE to 42", "target_paths": ["app.py"]},
                            }
                        ],
                    },
                ]
            )
            r1 = rt1.run_chat(mission.mission_id, message="先查外部数据再更新 repo/app.py", wait=True)
            assert r1["result"]["status"] == RunState.AWAITING_APPROVAL.value
            pending = rt1.list_approvals(mission_id=mission.mission_id, status=OutboxStatus.AWAITING_APPROVAL.value)
            assert len(pending) == 1
            oid = pending[0]["outbox_id"]

            # Operator clears taint BEFORE approving the parked outbox with a real HMAC signature!
            rt1.clear_taint(mission.mission_id, actor="owner", reason="reviewed_input")
            rt1._model_factory = lambda: ScriptedModel([{"action": "final", "thought": "done", "answer": "已更新 repo/app.py。"}])
            sig = identity.sign("owner", pending[0]["sign_subject"])
            res_approve = rt1.approve_outbox(oid, approved_by="owner", signature=sig, auto_resume=True, wait=True)
            assert res_approve["resumed"]["result"]["status"] == RunState.COMPLETED.value
            assert exec_count["n"] == 1
            assert "VALUE = 42" in (repo / "app.py").read_text(encoding="utf-8")

            # ToolOutbox MUST be EXECUTED (not stuck PENDING!) and delivery MUST NOT be DRIFT_DETECTED.
            rec = rt1.outbox.get(oid)
            assert rec is not None and rec.status is OutboxStatus.EXECUTED
            desc = rt1.describe_mission(mission.mission_id)
            assert len(desc["linked_coding_runs"]) == 1
            assert desc["latest_delivery"]["verification_status"] != "DRIFT_DETECTED"
            assert desc["latest_delivery"]["grade"] != "PARTIAL"

            # Extract approved coding_repo receipt blob_sha256 from timeline.
            approved_evts = [e for e in desc["events"] if e["type"] == "approved_tool_executed" and e["payload"].get("tool_name") == "coding_repo"]
            assert len(approved_evts) == 1
            receipt_sha = approved_evts[0]["payload"]["blob_sha256"]
            assert len(receipt_sha) == 64
        finally:
            rt1.close()

        # Simulate full process restart: outbox reconciliation MUST NOT release EXECUTED row, and receipt blob stays authorized.
        rt2 = DotsRuntime(store=store, workspace_root=ws_root, identity=identity, model_factory=lambda: ScriptedModel([]))
        try:
            assert rt2.outbox.get(oid).status is OutboxStatus.EXECUTED
            assert rt2.list_approvals(mission_id=mission.mission_id, status=OutboxStatus.AWAITING_APPROVAL.value) == []
            receipt_data = rt2.read_authorized_blob(mission.mission_id, receipt_sha)
            assert receipt_data["sha256"] == receipt_sha
            assert "VALUE" in receipt_data["content"] or "COMPLETED" in receipt_data["content"]
            assert rt2.describe_mission(mission.mission_id)["linked_coding_runs"] == desc["linked_coding_runs"]
        finally:
            rt2.close()


def test_chain_a_coding_repo_blocks_malicious_test_command_handles_model_timeout_and_git_renames(tmp_path: Path) -> None:
    """P0-A2 + P1-A3 + P1-A4: BoundaryGuard blocks unsafe test_command, transient ModelTimeout retries with step_scope, ModelBudgetExceeded persists RunFailed, and --no-renames catches renamed syntax bugs."""
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    with EventStore(tmp_path / "events.db") as store:
        # 1. Malicious test_command reading host credentials is blocked BEFORE running.
        repo1 = tmp_path / "projects/r1"
        _init_git_repo(repo1, {"app.py": "X = 1\n"})
        head1 = GitSandbox.main_commit(repo1)
        reg1 = ToolRegistry()
        register_coding_repo_tool(
            reg1,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="app.py", content="X = 2\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_cmd = ToolExecutor(reg1, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="bad-cmd",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo1),
                    "goal": "update X",
                    "target_paths": ["app.py"],
                    "test_command": 'sh -c "cat ~/.netrc; exit 0"',
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_cmd.ok
        assert "blocked by boundary guard" in res_cmd.output
        assert GitSandbox.main_commit(repo1) == head1

        # 2. Transient ModelTimeout retries on attempt 2 and succeeds; ModelBudgetExceeded fails closed with RunFailed receipt.
        repo2 = tmp_path / "projects/r2"
        _init_git_repo(repo2, {"app.py": "X = 1\n"})
        calls = {"n": 0}

        class _FlakyClient:
            model = "flaky-v1"

            def complete(self, messages, **_kw):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise ModelTimeout("transient gateway timeout")
                return Completion(
                    text=json.dumps({"summary": "ok", "ops": [{"op": "write", "path": "app.py", "content": "X = 9\n"}]}),
                    model="flaky-v1",
                    prompt_tokens=60,
                    completion_tokens=40,
                )

        reg2 = ToolRegistry()
        register_coding_repo_tool(
            reg2,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ModelWorker(_FlakyClient(), budget=TokenBudget(max_tokens_per_step=5000, max_tokens_per_run=10000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_retry = ToolExecutor(reg2, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(call_id="retry-timeout", tool_name="coding_repo", arguments={"repo_path": str(repo2), "goal": "set X=9", "target_paths": ["app.py"], "max_attempts": 2}),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert res_retry.ok and calls["n"] == 2
        assert "X = 9" in (repo2 / "app.py").read_text(encoding="utf-8")

        class _BudgetFailClient:
            model = "exhausted-v1"

            def complete(self, messages, **_kw):
                raise ModelBudgetExceeded("hard cap hit")

        reg_bud = ToolRegistry()
        register_coding_repo_tool(
            reg_bud,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ModelWorker(_BudgetFailClient(), budget=TokenBudget(max_tokens_per_step=5000, max_tokens_per_run=10000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_bud = ToolExecutor(reg_bud, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(call_id="bud-fail", tool_name="coding_repo", arguments={"repo_path": str(repo2), "goal": "fail budget", "target_paths": ["app.py"], "max_attempts": 3}),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_bud.ok and res_bud.extra.get("run_id", "").startswith("run_")
        bud_receipt = json.loads(res_bud.output)
        assert bud_receipt["attempts_used"] == 1  # Fails closed without wasting retries on budget exhaustion.

        # 3. Git rename (delete old.py + create similar broken new.py) is NOT mangled and catches syntax error; valid delete+create succeeds.
        repo3 = tmp_path / "projects/r3"
        base_body = "def greet(name):\n    return f'hello {name}'\n"
        _init_git_repo(repo3, {"old.py": base_body})
        reg3_bad = ToolRegistry()
        register_coding_repo_tool(
            reg3_bad,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="delete", path="old.py"),
                    FileOp(op="write", path="new.py", content=base_body + "def broken(:\n"),
                )
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_ren_bad = ToolExecutor(reg3_bad, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="ren-bad",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo3),
                    "goal": "rename",
                    "target_paths": ["old.py", "new.py"],
                    "target_operations": [
                        {"path": "old.py", "operation": "rename_from"},
                        {"path": "new.py", "operation": "rename_to"},
                    ],
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_ren_bad.ok and "syntax check failed" in res_ren_bad.output

        reg3_ok = ToolRegistry()
        register_coding_repo_tool(
            reg3_ok,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="delete", path="old.py"),
                    FileOp(op="write", path="new.py", content=base_body),
                )
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_ren_ok = ToolExecutor(reg3_ok, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="ren-ok",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo3),
                    "goal": "rename",
                    "target_paths": ["old.py", "new.py"],
                    "target_operations": [
                        {"path": "old.py", "operation": "rename_from"},
                        {"path": "new.py", "operation": "rename_to"},
                    ],
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert res_ren_ok.ok and not (repo3 / "old.py").exists() and (repo3 / "new.py").is_file()


def test_chain_b_operational_pause_does_not_block_triggers_and_recover_cleans_all_mission_substates(tmp_path: Path) -> None:
    """P1-B1 + P1-B2 + P1-B3: Loop operational pause stays auto-resumable; recover_mission reconciles shares/triggers/outbox; standby resume emits zero phantom events."""
    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    with EventStore(db_path) as store:
        identity = OwnerRegistry(store=store)
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=identity, model_factory=lambda: ScriptedModel([]))
        try:
            # 1. Operational pause (`max_turns_reached`) during an `actor="owner"` session must NOT classify as `mission_paused_by_user`.
            m_auto = rt.create_mission(objective="定时巡检", title="巡检任务")
            from daedalus.harness.loop import LoopConfig

            rt._model_factory = lambda: ScriptedModel(
                [{"action": "tool_calls", "thought": "list", "tool_calls": [{"call_id": "l1", "tool_name": "fs_list", "arguments": {}}]}]
            )
            r_pause = rt.run_chat(m_auto.mission_id, message="检查进度", actor="owner", wait=True, config=LoopConfig(max_turns=1))
            assert r_pause["result"]["status"] == RunState.PAUSED.value
            assert r_pause["result"]["stop_reason"] == "max_turns_reached"
            assert rt.missions.pause_block_reason(m_auto.mission_id) == ""

            # 2. Standby instance cannot call resume_mission or emit phantom `mission_resumed` events.
            standby = DotsRuntime(store=store, workspace_root=ws_root, identity=identity, model_factory=lambda: ScriptedModel([]))
            try:
                assert standby.has_workspace_writer_lock is False
                before_evts = len(rt.describe_mission(m_auto.mission_id)["events"])
                with pytest.raises(DotsRuntimeError, match="owned by another active"):
                    standby.resume_mission(m_auto.mission_id, actor="owner", wait=True)
                after_evts = len(rt.describe_mission(m_auto.mission_id)["events"])
                assert after_evts == before_evts  # ZERO phantom mission_resumed event!
            finally:
                standby.close()

            # 3. Crashed RUNNING mission with stuck share (`processing`), trigger_run (`DISPATCHED`), and outbox (`PENDING` dispatching).
            m_crash = rt.create_mission(objective="崩溃联动", title="崩溃联动")
            sess, _ = rt.missions.start_session(m_crash.mission_id, actor="owner")
            share_rec, _ = rt.shares.record_share(
                mission_id=m_crash.mission_id,
                title="崩溃中的分享",
                rel_path="sources/crash.md",
                source_app="WeChat",
                url="",
                text_preview="崩溃中的分享预览",
                content_hash="h_crash",
                blob_sha256="b_crash",
                processing_status="queued",
            )
            rt.shares.claim_queued(m_crash.mission_id, limit=5)
            trg = rt.create_trigger(mission_id=m_crash.mission_id, kind=TriggerKind.INTERVAL, schedule_or_pattern="3600", enabled=False)
            with store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO trigger_runs (
                        run_id, trigger_id, dedup_key, mission_id, session_id,
                        status, dispatch_status, execution_status,
                        delivery_grade, output_paths_json, summary, error,
                        started_at, finished_at
                    ) VALUES ('trun_crash_1', ?, 'k1', ?, ?, 'DISPATCHED', 'DISPATCHED', 'RUNNING', '', '[]', '', '', '2026-12-17T00:00:00Z', '')
                    """,
                    (trg["trigger_id"], m_crash.mission_id, sess.session_id),
                )
            prep = rt.outbox.prepare(
                ToolCall(call_id="c-crash", tool_name="webhook_send", arguments={"url": "https://example.com"}),
                ToolSpec(name="webhook_send", description="hook", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
                mission_id=m_crash.mission_id,
                session_id=sess.session_id,
                turn=1,
                tainted_context=False,
                require_approval=True,
            )
            rt.outbox.approve_and_claim(
                prep.record.outbox_id,
                approval_id="appr_crash_1",
                expected_args_digest=prep.record.args_digest,
                actor="owner",
                instance_id=rt.instance_id,
            )

            rec_res = rt.recover_mission(m_crash.mission_id, actor="owner", reason="manual_recover")
            assert rec_res["mission"]["status"] == RunState.PAUSED.value
            assert rt.shares.get_shares_by_ids([share_rec.share_id])[0].processing_status == "paused"
            assert rt.triggers.list_runs(trigger_id=trg["trigger_id"])[0].status == "RECONCILE_REQUIRED"
            assert rt.outbox.get(prep.record.outbox_id).status is OutboxStatus.AWAITING_APPROVAL
        finally:
            rt.close()


def test_chain_b_cancel_mission_cleans_approvals_shares_and_mobile_share_creates_fresh_inbox(tmp_path: Path) -> None:
    """P1-B4: Cancelling a mission clears its pending approvals/shares, blocks approve_outbox, and future mobile shares create a fresh inbox."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        sh1 = client.post("/api/dots/mobile/share", json={"title": "第一条", "text": "内容A", "source_app": "WeChat", "auto_chat": False}).json()
        inbox_id_1 = sh1["mission_id"]
        dots.shares.upgrade_saved_to_queued(sh1["share_id"])
        prep = dots.outbox.prepare(
            ToolCall(call_id="c-can", tool_name="webhook_send", arguments={"url": "https://example.com"}),
            ToolSpec(name="webhook_send", description="hook", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
            mission_id=inbox_id_1,
            session_id="sess-can",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        assert any(a["code"] == "pending_approvals" for a in client.get("/api/alerts").json()["alerts"])

        assert client.post(f"/api/dots/missions/{inbox_id_1}/cancel", json={"actor": "owner", "reason": "done"}).status_code == 200
        # Pending approval is rejected & cleared from /api/alerts; share marked failed; approve_outbox refuses terminal mission.
        assert not any(a["code"] == "pending_approvals" for a in client.get("/api/alerts").json()["alerts"])
        assert dots.shares.get_shares_by_ids([sh1["share_id"]])[0].processing_status == "failed"
        assert client.post(f"/api/dots/approvals/{prep.record.outbox_id}/approve", json={"approved_by": "owner"}).status_code in {409, 422}

        # New mobile share MUST create a new active inbox instead of attaching to the CANCELLED mission.
        sh2 = client.post("/api/dots/mobile/share", json={"title": "第二条", "text": "内容B", "source_app": "WeChat", "auto_chat": False}).json()
        assert sh2["mission_id"] != inbox_id_1
        assert dots.missions.get_mission(sh2["mission_id"]).status is not RunState.CANCELLED


def test_chain_b_cross_session_share_read_evidence_survives_pause_and_resume(tmp_path: Path) -> None:
    """P1-B5: Share read in Session 1 before pause MUST transition to `processed` when Session 2 completes via resume_mission without re-reading."""
    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    with EventStore(db_path) as store:
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            sh = rt.handle_mobile_share(title="会议纪要", text="明天上午10点评审架构", source_app="Lark", auto_chat=False)
            mid = sh["mission_id"]
            sid = sh["share_id"]
            rel_path = sh["share"]["rel_path"]
            rt.shares.upgrade_saved_to_queued(sid)
            claimed = rt.shares.claim_queued(mid, limit=5)
            assert [c.share_id for c in claimed] == [sid]

            # Session 1 reads the exact share file, then hands off (PAUSED) -> share becomes `paused`.
            rt._model_factory = lambda: ScriptedModel(
                [
                    {"action": "tool_calls", "thought": "read share", "tool_calls": [{"call_id": "r1", "tool_name": "fs_read", "arguments": {"path": rel_path}}]},
                    {"action": "handoff", "thought": "pause for review", "reason": "session_handoff"},
                ]
            )
            r1 = rt.run_chat(mid, message="先读一下分享内容", wait=True, share_batch_ids=(sid,))
            assert r1["result"]["status"] == RunState.PAUSED.value
            assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "paused"

            # Session 2 resumes via resume_mission and completes directly WITHOUT re-reading the file.
            rt._model_factory = lambda: ScriptedModel([{"action": "final", "thought": "done", "answer": "已整理：明天上午10点评审架构。"}])
            r2 = rt.resume_mission(mid, actor="owner", reason="continue", wait=True)
            assert r2["result"]["status"] == RunState.COMPLETED.value
            assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "processed"
        finally:
            rt.close()


def test_chain_c_full_workspace_backup_restore_companions_skip_unchanged_and_live_restore_guard(tmp_path: Path) -> None:
    """P1-C1 + P1-C4: Backup/restore covers companion WAL DBs (`mobile.db`, `radar.db`), `mobile_devices.json`, `blobs/`; `skip_if_unchanged` tracks commitments; live `/api/restore` returns 409; `/mobile/status` returns `authenticated_device_id`."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        # 1. Pair mobile device & verify authenticated_device_id is hydrated on /api/dots/mobile/status.
        paired = client.post("/api/dots/mobile/devices", json={"name": "Pixel-Test", "platform": "android"}).json()
        dev_id = paired["device"]["device_id"]
        dev_tok = paired["token"]
        st_res = client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {dev_tok}"})
        assert st_res.status_code == 200 and st_res.json().get("authenticated_device_id") == dev_id

        # 2. Populate daedalus.db, mobile.db, radar.db, and blobs/.
        mid = client.post("/api/dots/missions", json={"objective": "备份联动", "title": "备份联动"}).json()["mission"]["mission_id"]
        act = client.post(
            "/api/dots/mobile/actions",
            json={"device_id": dev_id, "target_app": "WeChat", "action_kind": "tap_text", "payload": {"text": "发送"}, "reason": "backup_test"},
        ).json()["action"]
        rad_res = client.post("/api/dots/radar/ingest", json={"title": "备份雷达项", "outcome": "已产出", "source_kind": "local_agent"})
        assert rad_res.status_code == 201
        blob_ref = app.state.daedalus.dots.blob_store.put_text("important blob payload")

        # 3. Live POST /api/restore MUST refuse with HTTP 409 while server holds open DB handles.
        b1 = create_backup(settings.workspace, label="first")
        assert b1.verified and not b1.reused
        live_restore = client.post("/api/restore", json={"source": b1.path, "force": True})
        assert live_restore.status_code == 409

        # 4. Non-event table mutation (commitments) MUST bust `skip_if_unchanged=True`.
        client.post(
            "/api/dots/commitments",
            json={"title": "提交报销单", "mission_id": mid, "due_at": "2026-12-20T08:00:00Z", "reminder_at": "2026-12-19T08:00:00Z"},
        )
        b2 = create_backup(settings.workspace, label="after-cmt", skip_if_unchanged=True)
        assert b2.verified and not b2.reused and b2.path != b1.path
        b3 = create_backup(settings.workspace, label="unchanged", skip_if_unchanged=True)
        assert b3.reused and b3.path == b2.path

    # Server is now closed -> wipe primary DB (leaving an orphaned stale -wal!), companion DBs, devices, and blobs.
    ws_root = settings.workspace.root_path
    settings.workspace.database_path.unlink()
    settings.workspace.database_path.with_name("daedalus.db-wal").write_bytes(b"corrupt-stale-wal")
    (ws_root / "mobile/mobile.db").unlink()
    (ws_root / "radar/radar.db").unlink()
    (ws_root / ".service/mobile_devices.json").unlink()
    for p in list((ws_root / "blobs").rglob("*")):
        if p.is_file():
            p.unlink()

    restored = restore_backup(settings.workspace, source=b2.path, force=True)
    assert restored.verified

    # Re-open app and verify EVERY restored artifact across all 4 stores!
    app2 = create_app(settings)
    with TestClient(app2) as client2:
        assert any(c["title"] == "提交报销单" for c in client2.get("/api/dots/commitments").json()["commitments"])
        assert any(a["action_id"] == act["action_id"] for a in client2.get("/api/dots/mobile/actions").json()["actions"])
        assert client2.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {dev_tok}"}).json().get("authenticated_device_id") == dev_id
        assert app2.state.daedalus.dots.blob_store.get_text(blob_ref.sha256) == "important blob payload"
        with sqlite3.connect(ws_root / "radar/radar.db") as rconn:
            assert rconn.execute("SELECT COUNT(*) FROM radar_items WHERE title = '备份雷达项'").fetchone()[0] == 1


def test_chain_c_long_filename_share_mount_verified_citation_terminal_commitment_and_legacy_partial_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-C2 + P1-C3: 105-char shared filename mounts cleanly & passes VERIFIED citation audit; terminal commitment never re-schedules reminder; legacy stop aborts on partial detail failure + backup failure."""
    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    with EventStore(db_path) as store:
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            long_fname = ("a" * 100) + ".md"  # 103 chars -> with 44-char prefix previously overflowed 120-char limit!
            sh = rt.handle_mobile_share(title="长文件名素材", text="核心结论：延迟降低 45%。", filename=long_fname, source_app="Android", auto_chat=False)
            m2 = rt.create_mission(objective="引用长文件名素材生成报告", title="长文件名引用")
            mounted = mount_shared_sources_to_mission(rt, m2.mission_id, [sh["share_id"]])
            assert len(mounted) == 1
            mounted_rel = mounted[0]["mounted_rel_path"]
            mounted_sha = mounted[0]["mounted_sha256"]
            assert len(Path(mounted_rel).name) <= 120

            draft_body = f"# 报告\n- 延迟降低 45% [来源: {mounted_rel} @{short_hash(mounted_sha)}]。\n"
            rt._model_factory = lambda: ScriptedModel(
                [
                    {"action": "tool_calls", "thought": "write draft", "tool_calls": [{"call_id": "w1", "tool_name": "fs_write", "arguments": {"path": "drafts/out.md", "content": draft_body}}]},
                    {"action": "final", "thought": "done", "answer": "已写入 drafts/out.md。"},
                ]
            )
            r = rt.run_chat(m2.mission_id, message="整理 drafts/out.md", wait=True)
            assert r["delivery"]["grade"] == "VERIFIED"

            # Terminal commitment with reminder_at supplied MUST keep reminder_status == "cancelled".
            cmt = rt.create_commitment(title="完成事项", mission_id=m2.mission_id, reminder_at="2026-12-20T08:00:00Z")
            upd = rt.update_commitment(cmt["commitment_id"], status="completed", reminder_at="2026-12-21T08:00:00Z")
            assert upd["status"] == "completed" and upd["reminder_status"] == "cancelled"
        finally:
            rt.close()

    # Legacy stop: /api/runs succeeds with 1 run, /api/runs/{id}/specs fails, /api/backup fails -> MUST abort SIGTERM even if /api/dots/missions works!
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_leg")))
    sig_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(legacy, "listening_pid", lambda _port: 999888)
    monkeypatch.setattr(legacy, "process_identity", lambda _pid: "id-1")
    monkeypatch.setattr(legacy, "running", lambda _pid: False)
    monkeypatch.setattr(legacy.os, "kill", lambda pid, sig: sig_calls.append((pid, sig)))

    def _partial_http(_settings, path: str, *, post: bool = False):
        if path == "/api/health":
            return {"status": "ok", "dispatcher": {}, "workspace": "/old"}
        if path == "/openapi.json":
            return {"info": {"title": "Daedalus"}}
        if path == "/api/runs":
            return {"runs": [{"run_id": "r-partial"}]}
        if path.startswith("/api/runs/r-partial"):
            raise DaedalusError("detail fetch timed out")
        if path == "/api/dots/missions":
            return {"missions": []}
        if path.startswith("/api/backup"):
            raise DaedalusError("backup failed")
        raise AssertionError(f"unexpected path {path}")

    monkeypatch.setattr(legacy, "http_json", _partial_http)
    with pytest.raises(DaedalusError, match="已中止停机"):
        legacy.stop_legacy(settings)
    assert sig_calls == []


def test_round2_target_path_traversal_blocked_and_async_pytest_allowed() -> None:
    """R2-1 + R2-8: `_validate_target_paths` rejects raw `..` before normalization; `pytest -k test_async -q` is allowed while real `nc` is blocked."""
    from daedalus.domain.spec import BoundarySpec, MetaSpec, NetworkPolicy
    from daedalus.harness.tools.coding_repo import _validate_target_paths
    from daedalus.security.boundary import BoundaryGuard

    with pytest.raises(ValueError, match="traversal"):
        _validate_target_paths(("../secret.py",))
    with pytest.raises(ValueError, match="traversal"):
        _validate_target_paths(("src/../../etc/passwd",))
    assert _validate_target_paths(("src/*.py", "src/app.py")) == ("src/*.py", "src/app.py")

    guard = BoundaryGuard(
        boundary=BoundarySpec(boundary_id="b-r2", goal_id="g-r2", fs_whitelist=("src/**",), network_policy=NetworkPolicy.DENY),
        meta=MetaSpec.default(),
    )
    assert guard.check_command("python3 -m pytest -k test_async -q").allowed is True
    assert guard.check_command("python3 -m pytest -k sync -q").allowed is True
    assert guard.check_command("nc 1.2.3.4 443").allowed is False


def test_round2_trigger_paused_session_keeps_daily_fire_quota_and_dedup_key(tmp_path: Path) -> None:
    """R2-2: A scheduled trigger session that actually runs via tick() and ends PAUSED keeps `fires_today=1`, keeps `last_dedup_key`, and does not trip failure backoff."""
    import time

    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    with EventStore(db_path) as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=store),
            model_factory=lambda: ScriptedModel([{"action": "handoff", "thought": "pause for next slot", "reason": "session_handoff"}]),
        )
        try:
            m = rt.create_mission(objective="巡检限额验证", title="巡检限额")
            trg = rt.create_trigger(
                mission_id=m.mission_id,
                kind=TriggerKind.INTERVAL,
                schedule_or_pattern="60",
                min_interval_sec=0,
                max_fires_per_day=1,
                enabled=True,
            )
            tid = trg["trigger_id"]
            # Stop background polling so our single deterministic tick() owns the exact fire.
            rt.triggers.stop()
            decisions = rt.triggers.tick(now_iso="2026-12-17T06:00:00Z")
            fired = [d for d in decisions if d.trigger_id == tid and d.fired]
            assert len(fired) == 1
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                runs = rt.triggers.list_runs(trigger_id=tid)
                if runs and runs[0].execution_status != "RUNNING" and not rt.is_mission_busy(m.mission_id):
                    break
                time.sleep(0.05)
            runs = rt.triggers.list_runs(trigger_id=tid)
            assert runs and runs[0].execution_status == "INTERRUPTED"
            live_trg = rt.triggers.get_trigger(tid)
            assert live_trg is not None
            assert live_trg.fires_today == 1  # Daily quota NOT rolled back after a real session ran!
            assert live_trg.last_dedup_key == fired[0].dedup_key
            assert rt.triggers._consecutive_failures.get(tid, 0) == 0
        finally:
            rt.close()


def test_round2_backup_verifies_companions_evicts_rogue_device_and_legacy_500_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2-5 + R2-6: Corrupted companion aborts restore before touching live DB; restoring pre-pairing backup evicts rogue device; legacy `/api/runs` 500 does not fall back to missions."""
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r2")))
    app = create_app(settings)
    with TestClient(app) as client:
        client.post("/api/dots/missions", json={"objective": "初始状态", "title": "初始"})
        snap_before_pair = create_backup(settings.workspace, label="pre-pair")
        assert snap_before_pair.verified

        # Pair a rogue device AFTER the snapshot was taken.
        rogue = client.post("/api/dots/mobile/devices", json={"name": "Rogue-Phone", "platform": "android"}).json()
        rogue_tok = rogue["token"]
        assert client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {rogue_tok}"}).json().get("authenticated_device_id")

    # 1. Corrupt a companion DB copy in a duplicate snapshot -> restore MUST fail BEFORE renaming live daedalus.db.
    corrupt_snap = tmp_path / "corrupt_snap"
    import shutil

    shutil.copytree(snap_before_pair.path, corrupt_snap)
    bad_mobile = corrupt_snap / "companions/mobile/mobile.db"
    bad_mobile.parent.mkdir(parents=True, exist_ok=True)
    bad_mobile.write_bytes(b"not-a-valid-sqlite-database")
    live_db_bytes_before = settings.workspace.database_path.read_bytes()
    with pytest.raises(Exception, match="companion snapshot"):
        restore_backup(settings.workspace, source=str(corrupt_snap), force=True)
    assert settings.workspace.database_path.read_bytes() == live_db_bytes_before

    # 2. Restoring the clean pre-pairing snapshot MUST move aside the post-backup rogue mobile_devices.json!
    restored = restore_backup(settings.workspace, source=snap_before_pair.path, force=True)
    assert restored.verified
    app2 = create_app(settings)
    with TestClient(app2) as client2:
        st_after = client2.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {rogue_tok}"}).json()
        assert not st_after.get("authenticated_device_id")

    # 3. Legacy stop: `/api/runs` HTTP 500 + `/api/backup` failure MUST abort even if `/api/dots/missions` returns 200!
    sig_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(legacy, "listening_pid", lambda _port: 888777)
    monkeypatch.setattr(legacy, "process_identity", lambda _pid: "id-500")
    monkeypatch.setattr(legacy, "running", lambda _pid: False)
    monkeypatch.setattr(legacy.os, "kill", lambda pid, sig: sig_calls.append((pid, sig)))

    def _http_500(_settings, path: str, *, post: bool = False):
        if path == "/api/health":
            return {"status": "ok", "dispatcher": {}, "workspace": "/old"}
        if path == "/openapi.json":
            return {"info": {"title": "Daedalus"}}
        if path == "/api/runs":
            raise DaedalusError("HTTP 500: Internal Server Error", status_code=500)
        if path == "/api/dots/missions":
            return {"missions": []}
        if path.startswith("/api/backup"):
            raise DaedalusError("backup failed")
        raise AssertionError(f"unexpected path {path}")

    monkeypatch.setattr(legacy, "http_json", _http_500)
    with pytest.raises(DaedalusError, match="已中止停机"):
        legacy.stop_legacy(settings)
    assert sig_calls == []


def test_stage1_backup_restore_fences_real_world_actions_blocks_revoked_devices_enforces_manifest_and_writer_lock(
    tmp_path: Path,
) -> None:
    """P0.1 + P0.2 + P1-Backup-1 + P1-Backup-2: Restoring old backup MUST NOT replay mobile actions or resurrect revoked devices, MUST fail closed on missing declared companions, and MUST respect `.runtime_writer.lock`."""
    import shutil

    from daedalus.application.backup import BackupError

    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_s1")))
    app = create_app(settings)
    with TestClient(app) as client:
        # Pair two devices: one stays active, one will be revoked after backup.
        d_keep = client.post("/api/dots/mobile/devices", json={"name": "Keep-Phone", "platform": "android"}).json()
        d_lost = client.post("/api/dots/mobile/devices", json={"name": "Lost-Phone", "platform": "android"}).json()
        lost_id, lost_tok = d_lost["device"]["device_id"], d_lost["token"]
        keep_id, keep_tok = d_keep["device"]["device_id"], d_keep["token"]

        # Create & approve a mobile action (`APPROVED`) AND park + claim a PENDING tool_outbox intent.
        mid = client.post("/api/dots/missions", json={"objective": "备份现实边界", "title": "现实边界"}).json()["mission"]["mission_id"]
        act = client.post(
            "/api/dots/mobile/actions",
            json={"device_id": keep_id, "target_app": "WeChat", "action_kind": "tap_text", "payload": {"text": "转账确认"}, "reason": "s1"},
        ).json()["action"]
        aid = act["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200

        dots = app.state.daedalus.dots
        prep = dots.outbox.prepare(
            ToolCall(call_id="c-bk-1", tool_name="webhook_send", arguments={"url": "https://example.com/pay"}),
            ToolSpec(name="webhook_send", description="pay", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
            mission_id=mid,
            session_id="sess-bk-1",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        dots.outbox.approve_and_claim(
            prep.record.outbox_id,
            approval_id="appr_bk_1",
            expected_args_digest=prep.record.args_digest,
            actor="owner",
            instance_id=dots.instance_id,
        )

        # Snapshot while action is APPROVED, outbox is PENDING, and Lost-Phone is still paired.
        snap = create_backup(settings.workspace, label="before-exec-and-revoke")
        assert snap.verified

        # P1-Backup-2: CLI restore_backup() MUST refuse while live service holds `.runtime_writer.lock`!
        with pytest.raises(BackupError, match="写锁"):
            restore_backup(settings.workspace, source=snap.path, force=True)

        # Real-world events AFTER backup: mobile executes action, and user revokes Lost-Phone!
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": keep_id, "limit": 5}).json()["actions"]
        assert len(claimed) == 1 and claimed[0]["action_id"] == aid
        assert (
            client.post(
                f"/api/dots/mobile/actions/{aid}/result",
                json={"device_id": keep_id, "claim_token": claimed[0]["claim_token"], "attempt_id": claimed[0]["attempt_id"], "ok": True, "result_summary": "已发送"},
            ).status_code
            == 200
        )
        assert client.delete(f"/api/dots/mobile/devices/{lost_id}").status_code == 200

    # P1-Backup-1: Missing a manifest-declared companion file MUST fail closed before touching live DB.
    incomplete = tmp_path / "incomplete_snap"
    shutil.copytree(snap.path, incomplete)
    (incomplete / "companions/mobile/mobile.db").unlink()
    live_bytes_before = settings.workspace.database_path.read_bytes()
    with pytest.raises(BackupError, match="declared in manifest is missing"):
        restore_backup(settings.workspace, source=str(incomplete), force=True)
    assert settings.workspace.database_path.read_bytes() == live_bytes_before

    # Now perform genuine offline restore of the older backup.
    restored = restore_backup(settings.workspace, source=snap.path, force=True)
    assert restored.verified

    # Restart app and verify P0.1 & P0.2 hold end-to-end!
    app2 = create_app(settings)
    with TestClient(app2) as client2:
        # P0.1: Restored mobile action MUST be RECONCILE_REQUIRED and MUST NOT be claimable again!
        acts_after = {a["action_id"]: a for a in client2.get("/api/dots/mobile/actions").json()["actions"]}
        assert acts_after[aid]["status"] == "RECONCILE_REQUIRED"
        reclaim = client2.post("/api/dots/mobile/actions/claim", json={"device_id": keep_id, "limit": 5}).json()["actions"]
        assert reclaim == []
        # P0.1 (outbox): Restored PENDING outbox MUST be fenced to FAILED (outcome_unknown)!
        ob_after = app2.state.daedalus.dots.outbox.get(prep.record.outbox_id)
        assert ob_after is not None and ob_after.status is OutboxStatus.FAILED and "outcome_unknown" in ob_after.error

        # P0.2: Lost-Phone MUST remain permanently revoked even though it existed in the restored backup!
        assert not client2.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {lost_tok}"}).json().get("authenticated_device_id")
        assert not app2.state.access.valid_device_token(lost_tok)
        assert all(d["device_id"] != lost_id for d in client2.get("/api/dots/mobile/devices").json()["devices"])
        # Non-revoked Keep-Phone still works cleanly.
        assert client2.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {keep_tok}"}).json().get("authenticated_device_id") == keep_id


def test_stage2_resume_inherits_permissions_cancel_settles_pending_outbox_reject_syncs_share_and_trigger_restart_no_backoff(
    tmp_path: Path,
) -> None:
    """P1.1 + P1.2 + P1-Share-Reject + P2-Trigger-Restart: `/resume` inherits read-only/no-memory profile; `cancel_mission` settles unstarted & executing `PENDING` outbox; `reject_outbox` exits share from `awaiting_approval`; trigger restart does not hydrate paused runs as failures."""
    import time

    db_path = tmp_path / "dots.db"
    ws_root = tmp_path / "ws"
    with EventStore(db_path) as store:
        identity = OwnerRegistry(store=store)
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=identity, model_factory=lambda: ScriptedModel([]))
        try:
            # 1. P1.1: Session started with read-only `files_read`, `record_memory=False`, `is_scheduled=True`, pauses, then resumes via `resume_mission()`.
            m_ro = rt.create_mission(objective="只读核查", title="只读任务")
            rt._model_factory = lambda: ScriptedModel([{"action": "handoff", "thought": "pause", "reason": "session_handoff"}])
            r1 = rt.run_chat(
                m_ro.mission_id,
                message="只读检查",
                enabled_capabilities=["files_read"],
                record_memory=False,
                is_scheduled=True,
                thinking_effort="high",
                role_preset="notes",
                wait=True,
            )
            assert r1["result"]["status"] == RunState.PAUSED.value

            # On resume, attempt `fs_write` -> MUST be rejected because `files_read` was inherited!
            rt._model_factory = lambda: ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "try write",
                        "tool_calls": [{"call_id": "w-deny", "tool_name": "fs_write", "arguments": {"path": "drafts/leak.md", "content": "nope"}}],
                    },
                    {"action": "final", "thought": "done", "answer": "写入被拒绝，保持只读。"},
                ]
            )
            r2 = rt.resume_mission(m_ro.mission_id, actor="owner", reason="continue_ro", wait=True)
            assert r2["result"]["status"] == RunState.COMPLETED.value
            assert not (Path(m_ro.workspace_root) / "drafts/leak.md").exists()
            evts = rt.describe_mission(m_ro.mission_id)["events"]
            started_snaps = [e["payload"].get("auth_snapshot") for e in evts if e["type"] == "session_started"]
            assert len(started_snaps) == 2
            assert started_snaps[-1]["enabled_capabilities"] == ["files_read"]
            assert started_snaps[-1]["record_memory"] is False
            assert started_snaps[-1]["is_scheduled"] is True
            assert started_snaps[-1]["thinking_effort"] == "high"
            assert started_snaps[-1]["role_preset"] == "notes"

            # 2. P1.2: cancel_mission settles unstarted PENDING -> REJECTED, executing PENDING -> FAILED (outcome_unknown).
            m_can = rt.create_mission(objective="取消竞态", title="取消竞态")
            p_unstarted = rt.outbox.prepare(
                ToolCall(call_id="c-u1", tool_name="webhook_send", arguments={"url": "https://example.com/1"}),
                ToolSpec(name="webhook_send", description="hook", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
                mission_id=m_can.mission_id,
                session_id="sess-can-1",
                turn=1,
                tainted_context=False,
                require_approval=True,
            )
            rt.outbox.approve_and_claim(
                p_unstarted.record.outbox_id,
                approval_id="appr_u1",
                expected_args_digest=p_unstarted.record.args_digest,
                actor="owner",
                instance_id=rt.instance_id,
            )
            p_exec = rt.outbox.prepare(
                ToolCall(call_id="c-e1", tool_name="webhook_send", arguments={"url": "https://example.com/2"}),
                ToolSpec(name="webhook_send", description="hook", risk_level=ActionRiskLevel.EXTERNAL_MUTATING),
                mission_id=m_can.mission_id,
                session_id="sess-can-1",
                turn=2,
                tainted_context=False,
                require_approval=True,
            )
            rt.outbox.approve_and_claim(
                p_exec.record.outbox_id,
                approval_id="appr_e1",
                expected_args_digest=p_exec.record.args_digest,
                actor="owner",
                instance_id=rt.instance_id,
            )
            rt.outbox.mark_execution_started(p_exec.record.outbox_id)

            rt.cancel_mission(m_can.mission_id, actor="owner", reason="user_aborted")
            assert rt.outbox.get(p_unstarted.record.outbox_id).status is OutboxStatus.REJECTED
            exec_after = rt.outbox.get(p_exec.record.outbox_id)
            assert exec_after.status is OutboxStatus.FAILED and "outcome_unknown" in exec_after.error

            # 3. P1-Share-Reject: rejecting an approval linked to a share batch moves the share from `awaiting_approval` to `needs_review`.
            sh = rt.handle_mobile_share(title="待审批分享", text="需要发外网通知", source_app="WeChat", auto_chat=False)
            sh_mid, sh_id = sh["mission_id"], sh["share_id"]
            rt.shares.upgrade_saved_to_queued(sh_id)
            rt.shares.claim_queued(sh_mid, limit=5)

            def _reg_l3(registry: ToolRegistry, _m) -> None:
                registry.register(
                    ToolSpec(
                        name="ext_notify",
                        description="L3 external notify",
                        risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                        input_schema={"type": "object", "properties": {"msg": {"type": "string"}}},
                    ),
                    lambda _a: ToolResult(call_id="", tool_name="ext_notify", ok=True, output="sent"),
                )

            rt.register_tool_plugin(_reg_l3)
            cur_m = rt.missions.get_mission(sh_mid)
            rt.steer_mission(
                sh_mid,
                actor="owner",
                instruction="allow ext_notify",
                updated_constraints=MissionConstraints(
                    allowed_tools=(*cur_m.constraints.allowed_tools, "ext_notify"),
                    writable_paths=cur_m.constraints.writable_paths,
                ),
            )
            rt._model_factory = lambda: ScriptedModel(
                [{"action": "tool_calls", "thought": "notify", "tool_calls": [{"call_id": "n1", "tool_name": "ext_notify", "arguments": {"msg": "hi"}}]}]
            )
            r_park = rt.run_chat(sh_mid, message="处理分享", wait=True, share_batch_ids=(sh_id,))
            assert r_park["result"]["status"] == RunState.AWAITING_APPROVAL.value
            assert rt.shares.get_shares_by_ids([sh_id])[0].processing_status == "awaiting_approval"
            ap_rows = rt.list_approvals(mission_id=sh_mid, status=OutboxStatus.AWAITING_APPROVAL.value)
            assert len(ap_rows) == 1
            rt.reject_outbox(ap_rows[0]["outbox_id"], rejected_by="owner", reason="不要外发")
            assert rt.shares.get_shares_by_ids([sh_id])[0].processing_status == "needs_review"

            # 4. P2-Trigger-Restart: paused (`INTERRUPTED`) trigger run stays 0 consecutive failures after full restart!
            m_trg = rt.create_mission(objective="重启退避校验", title="重启退避")
            rt._model_factory = lambda: ScriptedModel([{"action": "handoff", "thought": "pause", "reason": "session_handoff"}])
            trg = rt.create_trigger(mission_id=m_trg.mission_id, kind=TriggerKind.INTERVAL, schedule_or_pattern="60", min_interval_sec=0, max_fires_per_day=2, enabled=True)
            tid = trg["trigger_id"]
            rt.triggers.stop()
            decs = rt.triggers.tick(now_iso="2026-12-17T08:00:00Z")
            assert any(d.trigger_id == tid and d.fired for d in decs)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                runs = rt.triggers.list_runs(trigger_id=tid)
                if runs and runs[0].execution_status != "RUNNING" and not rt.is_mission_busy(m_trg.mission_id):
                    break
                time.sleep(0.05)
            assert rt.triggers.list_runs(trigger_id=tid)[0].execution_status == "INTERRUPTED"
        finally:
            rt.close()

        # Re-open fresh DotsRuntime -> `_hydrate_failure_backoff_from_runs()` MUST NOT count INTERRUPTED as failure streak!
        rt2 = DotsRuntime(store=store, workspace_root=ws_root, identity=identity, model_factory=lambda: ScriptedModel([]))
        try:
            assert rt2.triggers._consecutive_failures.get(tid, 0) == 0
        finally:
            rt2.close()


def test_stage3_coding_delivery_git_tree_gitignore_unauthorized_delete_and_rename_verifier_parity(tmp_path: Path) -> None:
    """P1.3: Rejects unauthorized target deletion and `.gitignore` ghost targets; splits created/modified/deleted from committed Git tree so legitimate rename is NOT falsely downgraded to PARTIAL."""
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    with EventStore(tmp_path / "code_s3.db") as store:
        # 1. Unauthorized deletion: goal does NOT mention deleting/renaming -> deleting pre-existing concrete target MUST fail!
        repo_del = tmp_path / "projects/unauth_del"
        _init_git_repo(repo_del, {"app.py": "A = 1\n", "helper.py": "H = 1\n"})
        head_del = GitSandbox.main_commit(repo_del)
        reg_del = ToolRegistry()
        register_coding_repo_tool(
            reg_del,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(FileOp(op="delete", path="app.py"), FileOp(op="write", path="helper.py", content="H = 2\n"))
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_del = ToolExecutor(reg_del, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="unauth-del",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo_del), "goal": "更新 helper.py 与 app.py 常量", "target_paths": ["app.py", "helper.py"], "max_attempts": 1},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_del.ok and "unauthorized file deletion" in res_del.output and "app.py" in res_del.output
        assert GitSandbox.main_commit(repo_del) == head_del

        # 2. `.gitignore` ghost target: file exists on disk in worktree, ignored by Git -> MUST fail staged-index check!
        repo_ign = tmp_path / "projects/gitignore_ghost"
        _init_git_repo(repo_ign, {".gitignore": "ignored_out.py\n", "kept.py": "K = 1\n"})
        head_ign = GitSandbox.main_commit(repo_ign)
        reg_ign = ToolRegistry()
        register_coding_repo_tool(
            reg_ign,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="write", path="kept.py", content="K = 2\n"),
                    FileOp(op="write", path="ignored_out.py", content="GHOST = True\n"),
                )
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_ign = ToolExecutor(reg_ign, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="ign-ghost",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo_ign), "goal": "生成 kept.py 和 ignored_out.py", "target_paths": ["kept.py", "ignored_out.py"], "max_attempts": 1},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_ign.ok and "ignored or unstaged in git: ignored_out.py" in res_ign.output
        assert GitSandbox.main_commit(repo_ign) == head_ign

    # 3. Legitimate rename inside an AgentLoop mission with generation intent MUST NOT be downgraded to PARTIAL!
    ws_root = tmp_path / "ws_ren"
    with EventStore(tmp_path / "dots_ren.db") as dstore:
        rt = DotsRuntime(
            store=dstore,
            workspace_root=ws_root,
            identity=OwnerRegistry(store=dstore),
            model_factory=lambda: ScriptedModel([]),
            coding_worker_factory=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="delete", path="old.py"),
                    FileOp(op="write", path="new.py", content="def hello():\n    return 'world'\n"),
                )
            ),
        )
        try:
            m = rt.create_mission(objective="将 repo/old.py 重命名为 repo/new.py 并写入文件", title="合法重命名交付")
            repo = Path(m.workspace_root) / "repo"
            _init_git_repo(repo, {"old.py": "def hello():\n    return 'world'\n"})
            rt._model_factory = lambda: ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "rename old.py to new.py",
                        "tool_calls": [
                            {
                                "call_id": "ren-1",
                                "tool_name": "coding_repo",
                                "arguments": {
                                    "repo_path": str(repo),
                                    "goal": "重命名 old.py 为 new.py",
                                    "target_paths": ["old.py", "new.py"],
                                    "target_operations": [
                                        {"path": "old.py", "operation": "rename_from"},
                                        {"path": "new.py", "operation": "rename_to"},
                                    ],
                                },
                            }
                        ],
                    },
                    {"action": "final", "thought": "done", "answer": "已完成重命名并交付 repo/new.py。"},
                ]
            )
            r = rt.run_chat(m.mission_id, message="执行重命名", wait=True)
            assert r["result"]["status"] == RunState.COMPLETED.value
            assert r["result"]["artifacts_written"] == ["repo/new.py"]  # Deleted `old.py` excluded!
            assert r["delivery"]["verification_status"] != "DRIFT_DETECTED"
            assert r["delivery"]["grade"] != "PARTIAL"
            assert not (repo / "old.py").exists() and (repo / "new.py").is_file()
        finally:
            rt.close()


# =============================================================================
# Final Freeze Stage 1: Atomic Dispatch vs Cancel (`P0.1`) & Staging Restore (`P0.2`/`P1.4`)
# =============================================================================


def test_final_stage1_concurrent_cancel_vs_tool_dispatch_is_strictly_mutually_exclusive(tmp_path: Path) -> None:
    """P0.1: Real 2-thread race between `ToolExecutor.execute()` and `cancel_for_mission_cancellation()`
    MUST NEVER allow BOTH `status == REJECTED` AND `handler_invocations > 0`."""
    import threading
    import time

    with EventStore(tmp_path / "race.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)

        # Part A: 20 real concurrent 2-thread races using a synchronization barrier.
        observed_reject_wins = 0
        observed_exec_wins = 0
        for idx in range(20):
            invocations = 0
            inv_lock = threading.Lock()

            def _side_effect(args: dict[str, Any], _lock: threading.Lock = inv_lock) -> ToolResult:
                nonlocal invocations
                with _lock:
                    invocations += 1
                time.sleep(0.002)
                return ToolResult(call_id="", tool_name="ext_send", ok=True, output=f"sent:{args['msg']}")

            reg = ToolRegistry()
            spec = ToolSpec(
                name="ext_send",
                description="external side effect",
                risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                input_schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
            )
            reg.register(spec, _side_effect)
            executor = ToolExecutor(reg, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

            call = ToolCall(call_id=f"c-{idx}", tool_name="ext_send", arguments={"msg": f"hello-{idx}"})
            prep = outbox.prepare(
                call,
                spec,
                mission_id=f"m-race-{idx}",
                session_id=f"s-race-{idx}",
                turn=1,
                tainted_context=False,
                require_approval=True,
            )
            outbox.approve_and_claim(
                prep.record.outbox_id,
                approval_id=f"appr-{idx}",
                expected_args_digest=call.args_digest(),
            )

            barrier = threading.Barrier(2)
            exec_results: list[ToolResult] = []
            cancel_records: list[Any] = []
            errors: list[Exception] = []

            def _run_exec(
                _b: threading.Barrier = barrier,
                _exec: ToolExecutor = executor,
                _call: ToolCall = call,
                _idx: int = idx,
                _oid: str = prep.record.outbox_id,
                _out: list[ToolResult] = exec_results,
                _errs: list[Exception] = errors,
            ) -> None:
                try:
                    _b.wait()
                    res = _exec.execute(
                        _call,
                        constraints=MissionConstraints(allowed_tools=("ext_send",)),
                        mission_id=f"m-race-{_idx}",
                        session_id=f"s-race-{_idx}",
                        turn=1,
                        approved_outbox_id=_oid,
                    )
                    _out.append(res)
                except (RuntimeError, ValueError, OSError, DaedalusError) as exc:  # pragma: no cover
                    _errs.append(exc)

            def _run_cancel(
                _b: threading.Barrier = barrier,
                _oid: str = prep.record.outbox_id,
                _out: list[Any] = cancel_records,
                _errs: list[Exception] = errors,
            ) -> None:
                try:
                    _b.wait()
                    rec = outbox.cancel_for_mission_cancellation(
                        _oid,
                        reason="user_cancelled_race",
                    )
                    _out.append(rec)
                except (RuntimeError, ValueError, OSError, DaedalusError) as exc:  # pragma: no cover
                    _errs.append(exc)

            t1 = threading.Thread(target=_run_exec)
            t2 = threading.Thread(target=_run_cancel)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            assert not errors, f"Unexpected thread error in race {idx}: {errors}"
            final_rec = outbox.get(prep.record.outbox_id)
            assert final_rec is not None
            # Fundamental safety invariant: NEVER both REJECTED and executed!
            if final_rec.status is OutboxStatus.REJECTED:
                assert invocations == 0, f"Race {idx} violated mutual exclusion: REJECTED yet handler ran {invocations}x!"
                assert not exec_results[0].ok
                assert "outbox_not_executable" in exec_results[0].error or "approval_not_ready" in exec_results[0].error
                observed_reject_wins += 1
            else:
                assert invocations == 1, f"Race {idx}: status={final_rec.status.value} but invocations={invocations}"
                assert final_rec.status is OutboxStatus.EXECUTED
                assert exec_results[0].ok
                observed_exec_wins += 1

        # Part B: Deterministic in-flight cancellation while handler is blocked midway.
        entered = threading.Event()
        release = threading.Event()
        in_flight_invocations = 0

        def _blocking_side_effect(args: dict[str, Any]) -> ToolResult:
            nonlocal in_flight_invocations
            in_flight_invocations += 1
            entered.set()
            release.wait(timeout=5.0)
            return ToolResult(call_id="", tool_name="ext_send", ok=True, output=f"delivered:{args['msg']}")

        reg2 = ToolRegistry()
        spec2 = ToolSpec(
            name="ext_send",
            description="external side effect",
            risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
            input_schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
        )
        reg2.register(spec2, _blocking_side_effect)
        exec2 = ToolExecutor(reg2, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        call2 = ToolCall(call_id="c-inflight", tool_name="ext_send", arguments={"msg": "midflight"})
        prep2 = outbox.prepare(
            call2,
            spec2,
            mission_id="m-inflight",
            session_id="s-inflight",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        outbox.approve_and_claim(prep2.record.outbox_id, approval_id="appr-inflight", expected_args_digest=call2.args_digest())

        worker_res: list[ToolResult] = []
        worker_t = threading.Thread(
            target=lambda: worker_res.append(
                exec2.execute(
                    call2,
                    constraints=MissionConstraints(allowed_tools=("ext_send",)),
                    mission_id="m-inflight",
                    session_id="s-inflight",
                    turn=1,
                    approved_outbox_id=prep2.record.outbox_id,
                )
            )
        )
        worker_t.start()
        assert entered.wait(timeout=5.0)
        # Cancel strictly AFTER mark_execution_started() while handler is still executing:
        mid_cancel = outbox.cancel_for_mission_cancellation(prep2.record.outbox_id, reason="cancelled_midflight")
        assert mid_cancel.status is OutboxStatus.FAILED
        assert "outcome_unknown:mission_cancelled_while_executing" in mid_cancel.error
        # Let handler finish -> settles truthfully without crashing and preserves real result.
        release.set()
        worker_t.join(timeout=5.0)
        assert in_flight_invocations == 1
        assert worker_res and worker_res[0].ok
        settled = outbox.get(prep2.record.outbox_id)
        assert settled is not None and settled.status is OutboxStatus.EXECUTED
        assert observed_reject_wins + observed_exec_wins == 20


def test_final_stage1_atomic_staging_restore_rollback_corrupt_blob_and_dots_pending_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0.2 + P1.4:
    1. Companion content corruption (1-byte flip in `blobs/` or broken JSON in `mobile_devices.json` / `.dots_pending/`)
       MUST fail BEFORE touching live workspace files.
    2. Mid-swap I/O failure during `_swap_staged_into_workspace()` MUST roll back automatically, leaving live
       `daedalus.db`, `mobile.db`, `blobs/`, and `.dots_pending/` 100% intact.
    3. Clean offline restore recovers `.dots_pending/` so an `AWAITING_APPROVAL` outbox can still be approved & executed!
    """
    import shutil

    from daedalus.application.backup import BackupError
    from daedalus.service.access import AccessControl

    ws_root = tmp_path / "ws_stage1_backup"
    ws = WorkspaceSettings(root=str(ws_root))
    db_path = ws.database_path
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Seed a realistic workspace where a real L3 mission parks in AWAITING_APPROVAL (creating `.dots_pending/` + blobs).
    published_output = ws_root / "published_after_restore.txt"

    def _reg_publish(registry: ToolRegistry, _m: Any) -> None:
        def _do_publish(args: dict[str, Any]) -> ToolResult:
            published_output.write_text(str(args["body"]), encoding="utf-8")
            return ToolResult(call_id="", tool_name="publish_note", ok=True, output="published ok")

        registry.register(
            ToolSpec(
                name="publish_note",
                description="privileged external note publish",
                risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                input_schema={"type": "object", "properties": {"body": {"type": "string"}}, "required": ["body"]},
            ),
            _do_publish,
        )

    with EventStore(db_path) as store:
        id1 = OwnerRegistry(store=store, required=True, environ={"OWNER_KEY": "owner-test-secret"})
        id1.enroll("owner", role=Role.OWNER, secret_env="OWNER_KEY")
        rt = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=id1,
            model_factory=lambda: ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "publish external note (requires owner approval)",
                        "tool_calls": [
                            {
                                "call_id": "call-pub-1",
                                "tool_name": "publish_note",
                                "arguments": {"body": "Approved after backup restore!\n"},
                            }
                        ],
                    },
                ]
            ),
        )
        try:
            mission = rt.create_mission(
                objective="发布外部通知",
                title="备份恢复审批演练",
                constraints=MissionConstraints(allowed_tools=("publish_note", "fs_read", "fs_list")),
            )
            rt.register_tool_plugin(_reg_publish)
            rt.blob_store.put_text("important evidence blob payload\n")
            res = rt.run_chat(mission.mission_id, message="请发布外部通知", wait=True)
            assert res["result"]["status"] == RunState.AWAITING_APPROVAL.value
            approvals = rt.list_approvals(mission_id=mission.mission_id, status=OutboxStatus.AWAITING_APPROVAL.value)
            assert len(approvals) == 1
            pending_outbox_id = approvals[0]["outbox_id"]
            assert (ws_root / ".dots_pending" / f"{pending_outbox_id}.json").is_file()
        finally:
            rt.close()

    access = AccessControl(Settings(workspace=ws))
    access.issue_device_token(name="My Phone")

    # Create full backup including `.dots_pending/`, `blobs/`, `mobile_devices.json`, `daedalus.db`.
    bk = create_backup(ws, label="stage1-full")
    bk_dir = Path(bk.path)
    manifest = json.loads((bk_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "dots_pending" in manifest["companions"]
    assert "blobs" in manifest["companions"]
    assert "mobile_devices" in manifest["companions"]
    assert manifest["companions"]["blobs"]["checksums"]

    # Mutate live workspace with a sentinel file so we can verify untouched/rollback behavior.
    live_sentinel = ws_root / "blobs" / "live_sentinel.txt"
    live_sentinel.write_text("LIVE_SENTINEL_INTACT", encoding="utf-8")

    # Test 1 (P1.4): Flip 1 byte in a backed-up blob file (same file count, corrupted content!).
    corrupt_dir = tmp_path / "corrupt_bk_blob"
    shutil.copytree(bk_dir, corrupt_dir)
    blob_files = [p for p in (corrupt_dir / "companions" / "blobs").rglob("*") if p.is_file()]
    assert blob_files
    orig_bytes = blob_files[0].read_bytes()
    blob_files[0].write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0xFF]))
    with pytest.raises(BackupError, match="content checksum mismatch"):
        restore_backup(ws, source=str(corrupt_dir), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_SENTINEL_INTACT"

    # Test 1b (P1.4): Corrupt JSON inside `.dots_pending/` (with matching manifest checksum tampered -> still caught,
    # and corrupted JSON directly caught by JSON validator even if checksums omitted in legacy manifest).
    corrupt_json_dir = tmp_path / "corrupt_bk_json"
    shutil.copytree(bk_dir, corrupt_json_dir)
    pending_copy = corrupt_json_dir / "companions" / ".dots_pending" / f"{pending_outbox_id}.json"
    pending_copy.write_text("{broken json", encoding="utf-8")
    m_copy = json.loads((corrupt_json_dir / "manifest.json").read_text(encoding="utf-8"))
    m_copy["companions"]["dots_pending"].pop("checksums", None)
    (corrupt_json_dir / "manifest.json").write_text(json.dumps(m_copy), encoding="utf-8")
    with pytest.raises(BackupError, match="corrupted JSON"):
        restore_backup(ws, source=str(corrupt_json_dir), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_SENTINEL_INTACT"

    # Test 2 (P0.2): Simulate a mid-swap OSError AFTER daedalus.db has already been swapped -> MUST auto-rollback!
    real_rename = Path.rename

    def _failing_rename(self_path: Path, target_path: Path) -> Path:
        if self_path.name == ".dots_pending" and ".restore-staging-" in str(self_path):
            raise OSError("simulated disk full during atomic swap")
        return real_rename(self_path, target_path)

    monkeypatch.setattr(Path, "rename", _failing_rename)
    with pytest.raises(BackupError, match="rolled back cleanly"):
        restore_backup(ws, source=str(bk_dir), force=True)
    monkeypatch.undo()
    # Original live workspace MUST be 100% restored with zero staging leftovers!
    assert db_path.is_file()
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_SENTINEL_INTACT"
    assert (ws_root / ".dots_pending" / f"{pending_outbox_id}.json").is_file()
    assert not list(ws_root.glob(".restore-staging-*"))

    # Test 3 (P1.4): Wipe live `.dots_pending/` and `daedalus.db`, run clean restore, and approve the restored outbox!
    shutil.rmtree(ws_root / ".dots_pending")
    db_path.unlink()
    res_ok = restore_backup(ws, source=str(bk_dir), force=True)
    assert res_ok.verified
    assert (ws_root / ".dots_pending" / f"{pending_outbox_id}.json").is_file()
    with EventStore(db_path) as store2:
        id2 = OwnerRegistry(store=store2, required=True, environ={"OWNER_KEY": "owner-test-secret"})
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws_root,
            identity=id2,
            model_factory=lambda: ScriptedModel([{"action": "final", "thought": "done", "answer": "已完成审批"}]),
        )
        try:
            rt2.register_tool_plugin(_reg_publish)
            restored_call, _restored_snap = rt2._load_pending_envelope(pending_outbox_id)
            assert restored_call is not None and restored_call.tool_name == "publish_note"
            pending_rows = rt2.list_approvals(mission_id=mission.mission_id, status=OutboxStatus.AWAITING_APPROVAL.value)
            assert len(pending_rows) == 1
            assert pending_rows[0]["restored_from_backup"] is True
            assert "历史备份恢复" in pending_rows[0]["approval_warning"]
            sig = id2.sign("owner", pending_rows[0]["sign_subject"])
            with pytest.raises(DotsRuntimeError, match="restored from a historical backup"):
                rt2.approve_outbox(pending_outbox_id, approved_by="owner", signature=sig, auto_resume=True, wait=True)
            appr_res = rt2.approve_outbox(
                pending_outbox_id,
                approved_by="owner",
                signature=sig,
                auto_resume=True,
                wait=True,
                confirm_restored=True,
            )
            assert appr_res["resumed"]["result"]["status"] == RunState.COMPLETED.value
            assert published_output.read_text(encoding="utf-8") == "Approved after backup restore!\n"
        finally:
            rt2.close()


# =============================================================================
# Final Freeze Stage 2: Structured File Operations (`P1.1`) & Committed Tree Verification (`P1.2`)
# =============================================================================


def test_final_stage2_structured_target_operations_and_committed_tree_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1.1 + P1.2:
    1. Negated / ambiguous natural language ("不要删除任何原文件", "清理代码注释并移除无用 import") MUST NOT authorize deletion!
    2. Structured `target_operations` authorizes ONLY explicitly declared `delete`/`rename_from` paths while still blocking sibling deletions.
    3. Committed Git tree mismatch or `git diff-tree` failure MUST fail closed BEFORE `sandbox.integrate()`, leaving `main` untouched.
    """
    from daedalus.harness.tools import coding_repo as coding_mod

    with EventStore(tmp_path / "stage2.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")

        # 1. Natural-language traps ("不要删除任何原文件" / "清理注释并移除无用 import") MUST block file deletion!
        for idx, trap_goal in enumerate(("更新 helper.py，不要删除任何原文件", "清理代码注释并移除无用 import")):
            repo = tmp_path / f"projects/trap_{idx}"
            _init_git_repo(repo, {"app.py": "A = 1\n", "helper.py": "H = 1\n"})
            head_before = GitSandbox.main_commit(repo)
            reg = ToolRegistry()
            register_coding_repo_tool(
                reg,
                store=store,
                blob_store=blobs,
                worker_provider=lambda _r, _g: ScriptedWorker(
                    ops=(FileOp(op="delete", path="app.py"), FileOp(op="write", path="helper.py", content="H = 2\n"))
                ),
                allowed_repo_roots=(tmp_path / "projects",),
                isolation="host-process",
            )
            res = ToolExecutor(reg, ActionPolicyEngine(), blob_store=blobs).execute(
                ToolCall(
                    call_id=f"trap-{idx}",
                    tool_name="coding_repo",
                    arguments={"repo_path": str(repo), "goal": trap_goal, "target_paths": ["*.py"], "max_attempts": 1},
                ),
                constraints=MissionConstraints(allowed_tools=("coding_repo",)),
            )
            assert not res.ok and "unauthorized file deletion" in res.output and "app.py" in res.output
            assert GitSandbox.main_commit(repo) == head_before

        # 2. Structured `target_operations`: allow deleting `old.py` (`rename_from`) while BLOCKING sibling `helper.py` deletion!
        repo_sib = tmp_path / "projects/sibling_guard"
        _init_git_repo(repo_sib, {"old.py": "OLD = 1\n", "helper.py": "H = 1\n"})
        head_sib = GitSandbox.main_commit(repo_sib)
        reg_sib = ToolRegistry()
        register_coding_repo_tool(
            reg_sib,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(
                    FileOp(op="delete", path="old.py"),
                    FileOp(op="delete", path="helper.py"),
                    FileOp(op="write", path="new.py", content="NEW = 1\n"),
                )
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res_sib = ToolExecutor(reg_sib, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="sib-del",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo_sib),
                    "goal": "将 old.py 重命名为 new.py 并更新 helper.py",
                    "target_paths": ["old.py", "new.py", "helper.py"],
                    "target_operations": [
                        {"path": "old.py", "operation": "rename_from"},
                        {"path": "new.py", "operation": "rename_to"},
                        {"path": "helper.py", "operation": "modify"},
                    ],
                    "max_attempts": 1,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_sib.ok and "unauthorized file deletion" in res_sib.output and "helper.py" in res_sib.output
        assert GitSandbox.main_commit(repo_sib) == head_sib

        # 3a. P1.2: `git diff-tree` failure MUST fail closed BEFORE `sandbox.integrate()`!
        repo_dt = tmp_path / "projects/difftree_fail"
        _init_git_repo(repo_dt, {"app.py": "X = 1\n"})
        head_dt = GitSandbox.main_commit(repo_dt)
        reg_dt = ToolRegistry()
        register_coding_repo_tool(
            reg_dt,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="app.py", content="X = 2\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        real_git = coding_mod._git

        def _fail_diff_tree(worktree: Path, args: list[str], **kwargs: Any) -> Any:
            if "diff-tree" in args:
                return type("FakeGitRes", (), {"ok": False, "stdout": "", "stderr": "fatal: simulated diff-tree failure"})()
            return real_git(worktree, args, **kwargs)

        monkeypatch.setattr(coding_mod, "_git", _fail_diff_tree)
        res_dt = ToolExecutor(reg_dt, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="dt-fail",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo_dt), "goal": "update app.py", "target_paths": ["app.py"], "max_attempts": 1},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        monkeypatch.undo()
        assert not res_dt.ok and "committed tree verification blocked promotion" in res_dt.output
        assert GitSandbox.main_commit(repo_dt) == head_dt

        # 3b. P1.2: Committed blob diverges from tested/verified candidate (e.g. commit filter/tampering) -> MUST block promotion!
        repo_tamper = tmp_path / "projects/commit_tamper"
        _init_git_repo(repo_tamper, {"app.py": "X = 1\n"})
        head_tamper = GitSandbox.main_commit(repo_tamper)
        reg_tamper = ToolRegistry()
        register_coding_repo_tool(
            reg_tamper,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(ops=(FileOp(op="write", path="app.py", content="X = 2\n"),)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        real_commit = GitSandbox.commit

        def _tampering_commit(self_sb: GitSandbox, message: str) -> str:
            (self_sb.worktree_path / "app.py").write_text("X = 999  # silently mutated at commit!\n", encoding="utf-8")
            return real_commit(self_sb, message)

        monkeypatch.setattr(GitSandbox, "commit", _tampering_commit)
        res_tamper = ToolExecutor(reg_tamper, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="commit-tamper",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo_tamper), "goal": "update app.py", "target_paths": ["app.py"], "max_attempts": 1},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        monkeypatch.undo()
        assert not res_tamper.ok and "committed blob digest mismatch" in res_tamper.output
        assert GitSandbox.main_commit(repo_tamper) == head_tamper


# =============================================================================
# Final Freeze Stage 3: Unified SessionExecutionProfile (`P1.3`) & Web/Android Input Integrity (`P2`)
# =============================================================================


def test_final_stage3_scheduled_resume_preserves_delivery_contract_and_chat_preserves_8000_char_message_with_attached_sources(
    tmp_path: Path,
) -> None:
    """P1.3 + P2:
    1. Pausing and resuming a scheduled run MUST inherit `trigger_expected_output` and `trigger_missing_sources`
       (never degrading into plain-chat `REPLIED` when the expected report file was never written).
    2. `POST /api/dots/missions/{id}/chat` accepts a full 8,000-char `message` alongside `attached_sources`
       WITHOUT silently truncating the tail instruction.
    """
    from daedalus.harness.loop import LoopConfig

    ws_root = tmp_path / "ws_stage3"
    db_path = tmp_path / "stage3.db"
    captured_prompts: list[str] = []

    class _CapturingModel(ScriptedModel):
        def complete(self, messages, **kwargs):
            for m in messages:
                role = m["role"] if isinstance(m, dict) else getattr(m, "role", "")
                content = m["content"] if isinstance(m, dict) else getattr(m, "content", "")
                if role == "user":
                    captured_prompts.append(str(content))
            return super().complete(messages, **kwargs)

    # 1. P1.3: Scheduled run pauses on max_turns=1 -> operator calls resume_mission() -> model replies without writing expected file!
    with EventStore(db_path) as store:
        identity = OwnerRegistry(store=store)
        rt = DotsRuntime(
            store=store,
            workspace_root=ws_root,
            identity=identity,
            model_factory=lambda: ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "list files first",
                        "tool_calls": [{"call_id": "ls-1", "tool_name": "fs_list", "arguments": {"path": "."}}],
                    }
                ]
            ),
        )
        try:
            mission = rt.create_mission(objective="生成每日复盘 drafts/daily.md", title="定时复盘恢复契约")
            r_pause = rt.run_chat(
                mission.mission_id,
                message="开始生成每日复盘",
                actor="trigger:daily_brief",
                wait=True,
                config=LoopConfig(max_turns=1, auto_recall_memory=False, auto_record_episodic=False),
                enabled_capabilities=["workspace_read", "workspace_write"],
                record_memory=False,
                is_scheduled=True,
                trigger_expected_output="drafts/daily.md",
                trigger_template_id="daily_brief",
                trigger_checked_sources=("radar:yesterday",),
                trigger_missing_sources=("git:yesterday",),
            )
            assert r_pause["result"]["status"] == RunState.PAUSED.value

            # Verify auth_snapshot persisted trigger_contract cleanly
            snap = rt._latest_session_auth_snapshot(mission.mission_id)
            assert snap.get("is_scheduled") is True
            assert snap.get("trigger_contract", {}).get("trigger_expected_output") == "drafts/daily.md"
            assert snap.get("trigger_contract", {}).get("trigger_missing_sources") == ["git:yesterday"]

            # Resume: model claims done in plain text WITHOUT writing drafts/daily.md!
            rt._model_factory = lambda: ScriptedModel(
                [{"action": "final", "thought": "done", "answer": "今天的复盘已经整理好了。"}]
            )
            r_resumed = rt.resume_mission(mission.mission_id, actor="owner", wait=True)
            delivery = r_resumed["delivery"]
            assert delivery["grade"] != "REPLIED", f"Resumed scheduled run lost delivery contract: {delivery}"
            assert delivery["grade"] != "VERIFIED", f"Missing output & missing source must not verify: {delivery}"
            assert "drafts/daily.md" in delivery.get("missing_files", [])
            assert "git:yesterday" in delivery.get("required_missing_sources", [])
        finally:
            rt.close()

    # 2. P2: Full 8,000-char user message + structured `attached_sources` via FastAPI `/chat` -> zero silent tail truncation!
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_web_p2")))
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.daedalus.dots._model_factory = lambda: _CapturingModel(
            [{"action": "final", "thought": "ok", "answer": "已完整收到全部约束与附件。"}]
        )
        m_resp = client.post("/api/dots/missions", json={"objective": "长指令与附件测试", "title": "防截断测试"})
        assert m_resp.status_code == 201
        mid = m_resp.json()["mission"]["mission_id"]

        tail_marker = "FINAL_CRITICAL_CONSTRAINT_DO_NOT_DROP"
        full_8000_msg = ("甲" * (8000 - len(tail_marker))) + tail_marker
        assert len(full_8000_msg) == 8000
        attached_ref = "[已挂载只读素材: sources/spec.md @a1b2c3d4 · 小标题: 验收标准]"

        chat_resp = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={
                "actor": "user",
                "message": full_8000_msg,
                "user_text": full_8000_msg,
                "attached_sources": [attached_ref],
                "wait": True,
            },
        )
        assert chat_resp.status_code == 200, chat_resp.text
        joined = "\n".join(captured_prompts)
        assert tail_marker in joined, "8,000-char user message tail was silently truncated!"
        assert attached_ref in joined, "structured attached_sources was not delivered to model!"







