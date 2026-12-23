"""Regression & adversarial tests for Round 2 high-intensity dogfooding fixes (v0.7.3)."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, restore_backup
from daedalus.application.coding_worker import _CODER_SYSTEM, FileOp, ModelWorker
from daedalus.application.identity import OwnerRegistry
from daedalus.config import ServiceSettings, Settings, WorkspaceSettings
from daedalus.domain.spec import BoundarySpec, NetworkPolicy
from daedalus.harness.context_engine import EvidenceLedger
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, ToolCall, ToolResult, ToolSpec
from daedalus.harness.handoff import MissionManager
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.radar import ActivityRadar
from daedalus.harness.runtime import DotsRuntime
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.filesystem import SnapshotLedger, register_filesystem_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, _git
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, TokenBudget
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel


def _make_settings(tmp_path: Path, *, auth_required: bool = False) -> Settings:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=WorkspaceSettings(root=str(ws)),
        service=ServiceSettings(host="127.0.0.1", port=13475, auth_required=auth_required),
    )


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-b", "main"], check=True)
    _git(repo, ["config", "user.email", "test@example.com"], check=True)
    _git(repo, ["config", "user.name", "Test User"], check=True)
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    _git(repo, ["add", "."], check=True)
    _git(repo, ["commit", "-m", "init"], check=True)


def test_p0_s1_revoked_and_forged_dwdev_token_fail_closed_in_loopback_mode(tmp_path: Path) -> None:
    """Revoked, expired, or forged `Bearer dwdev_` tokens MUST return 401 even when `auth_required=False`."""
    app = create_app(_make_settings(tmp_path, auth_required=False))
    with TestClient(app) as client:
        # Local operator without Bearer header succeeds in loopback mode.
        assert client.get("/api/model").status_code == 200

        # Pair a mobile companion device.
        pair = client.post(
            "/api/dots/mobile/devices",
            json={"name": "Pixel 9", "platform": "android", "capabilities": ["share"]},
        )
        assert pair.status_code == 201
        raw_token = pair.json()["token"]
        dev_id = pair.json()["device"]["device_id"]
        hdr = {"Authorization": f"Bearer {raw_token}"}

        # Active device token is allowed on mobile status, confined (403) on operator admin routes.
        assert client.get("/api/dots/mobile/status", headers=hdr).status_code == 200
        assert client.get("/api/model", headers=hdr).status_code == 403
        assert client.get("/api/dots/memories", headers=hdr).status_code == 403

        # Forged dwdev_ tokens (mixed case too) MUST fail closed with 401 — NEVER escalate to 200!
        for fake in ("dwdev_fake_invalid_token_12345", "DWDEV_UPPERCASE_BYPASS_ATTEMPT"):
            fake_hdr = {"Authorization": f"Bearer {fake}"}
            r_model = client.get("/api/model", headers=fake_hdr)
            assert r_model.status_code == 401
            assert r_model.json()["detail"] == "invalid_or_revoked_device_token"
            r_mem = client.get("/api/dots/memories", headers=fake_hdr)
            assert r_mem.status_code == 401
            r_mob = client.get("/api/dots/mobile/status", headers=fake_hdr)
            assert r_mob.status_code == 401

        # Revoke the device -> reusing the old token MUST return 401 (never escalate 403 -> 200!).
        assert client.delete(f"/api/dots/mobile/devices/{dev_id}").status_code == 200
        for path in ("/api/model", "/api/dots/memories", "/api/dots/mobile/status"):
            res = client.get(path, headers=hdr)
            assert res.status_code == 401, f"revoked token escalated on {path}: {res.status_code}"
            assert res.json()["detail"] == "invalid_or_revoked_device_token"

        # Expired device token MUST also return 401 in loopback mode.
        pair2 = client.post(
            "/api/dots/mobile/devices",
            json={"name": "Old Phone", "platform": "android", "capabilities": ["share"]},
        )
        assert pair2.status_code == 201
        tok2 = pair2.json()["token"]
        dev2_id = pair2.json()["device"]["device_id"]
        dev_file = tmp_path / "workspace" / ".service" / "mobile_devices.json"
        rows = json.loads(dev_file.read_text(encoding="utf-8"))
        past = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for row in rows:
            if row.get("device_id") == dev2_id:
                row["expires_at"] = past
        dev_file.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
        exp_res = client.get("/api/model", headers={"Authorization": f"Bearer {tok2}"})
        assert exp_res.status_code == 401
        assert exp_res.json()["detail"] == "invalid_or_revoked_device_token"


def test_p0_s2_and_p1_s2_coding_repo_schema_json_mode_retry_detail_and_context_paths(tmp_path: Path) -> None:
    """`coding_repo` exposes explicit op schemas, JSON mode, detailed retry errors, and read-only `context_paths`."""
    assert "old_text" in _CODER_SYSTEM and "new_text" in _CODER_SYSTEM and '"content"' in _CODER_SYSTEM

    # Alias tolerance in FileOp.from_dict
    op_alias = FileOp.from_dict({"op": "replace", "path": "a.py", "target": "x", "replacement": "y"})
    assert op_alias.old_text == "x" and op_alias.new_text == "y"
    op_short = FileOp.from_dict({"op": "replace", "path": "a.py", "old": "m", "new": "n"})
    assert op_short.old_text == "m" and op_short.new_text == "n"

    repo = tmp_path / "projects" / "pricing_repo"
    _init_git_repo(
        repo,
        {
            "src/calc.py": "def price(x):\n    return x + 1\n",
            "tests/test_calc.py": "import sys; sys.path.insert(0, '.')\nfrom src.calc import price\nassert price(10) == 20\n",
            ".env": "TOP_SECRET=should_never_enter_prompt\n",
        },
    )

    seen_calls: list[dict[str, Any]] = []

    class _RecordingClient:
        model = "test-coder"

        def complete(self, messages: list[Any], **options: Any) -> Completion:
            seen_calls.append({"messages": messages, "options": dict(options)})
            if len(seen_calls) == 1:
                # Emit malformed replace missing old_text/new_text to test detailed retry feedback.
                return Completion(
                    text=json.dumps({"summary": "bad attempt", "ops": [{"op": "replace", "path": "src/calc.py"}]}),
                    model="test-coder",
                    prompt_tokens=80,
                    completion_tokens=30,
                )
            return Completion(
                text=json.dumps(
                    {
                        "summary": "fix price formula",
                        "ops": [
                            {
                                "op": "replace",
                                "path": "src/calc.py",
                                "old_text": "return x + 1",
                                "new_text": "return x * 2",
                            }
                        ],
                    }
                ),
                model="test-coder",
                prompt_tokens=100,
                completion_tokens=40,
            )

    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    with EventStore(tmp_path / "events.db") as store:
        reg = ToolRegistry()
        register_coding_repo_tool(
            reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ModelWorker(_RecordingClient(), budget=TokenBudget(max_tokens_per_step=8000, max_tokens_per_run=20000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        res = ToolExecutor(reg, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="c1",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo),
                    "goal": "Fix price(x) so test passes",
                    "target_paths": ["src/calc.py"],
                    "context_paths": ["tests/test_calc.py", ".env"],
                    "test_command": "python3 tests/test_calc.py",
                    "max_attempts": 2,
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert res.ok, res.output
        assert len(seen_calls) == 2
        # Attempt 1 used JSON mode and received read_only_files (excluding .env!) and test_command.
        assert seen_calls[0]["options"].get("response_format_json") is True
        p1 = json.loads(seen_calls[0]["messages"][1].content)
        assert "tests/test_calc.py" in p1["read_only_files"]
        assert ".env" not in p1["read_only_files"]
        assert p1["test_command"] == "python3 tests/test_calc.py"
        # Attempt 2 received concrete validation error details, not opaque 'invalid_worker_payload' alone.
        p2 = json.loads(seen_calls[1]["messages"][1].content)
        assert "old_text" in p2["previous_failure"]
        assert "return x * 2" in (repo / "src/calc.py").read_text(encoding="utf-8")

        # Verify context_paths CANNOT be edited by worker (boundary remains strictly target_paths).
        class _BoundaryProbeClient:
            model = "probe"

            def complete(self, messages: list[Any], **options: Any) -> Completion:
                return Completion(
                    text=json.dumps(
                        {
                            "summary": "try editing read-only test",
                            "ops": [{"op": "write", "path": "tests/test_calc.py", "content": "assert True\n"}],
                        }
                    ),
                    model="probe",
                    prompt_tokens=50,
                    completion_tokens=20,
                )

        reg2 = ToolRegistry()
        register_coding_repo_tool(
            reg2,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ModelWorker(_BoundaryProbeClient(), budget=TokenBudget(max_tokens_per_step=5000, max_tokens_per_run=10000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        head_before = GitSandbox.main_commit(repo)
        res_ro = ToolExecutor(reg2, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(
                call_id="c2",
                tool_name="coding_repo",
                arguments={
                    "repo_path": str(repo),
                    "goal": "attempt illegal edit of context_paths",
                    "target_paths": ["src/calc.py"],
                    "context_paths": ["tests/test_calc.py"],
                },
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not res_ro.ok
        assert GitSandbox.main_commit(repo) == head_before


def test_p1_s1_cold_start_handoff_includes_sandbox_summary(tmp_path: Path) -> None:
    """`COLD START HANDOFF` exposes active sandbox driver when shell/coding tools are enabled."""
    with EventStore(tmp_path / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=tmp_path / "ws",
            identity=OwnerRegistry(store=store),
            model_factory=lambda: ScriptedModel([]),
        )
        try:
            m_code = rt.create_mission(
                objective="code mission",
                title="Code",
                constraints=MissionConstraints(allowed_tools=("fs_read", "safe_shell")),
            )
            m_chat = rt.create_mission(
                objective="chat mission",
                title="Chat",
                constraints=MissionConstraints(allowed_tools=("fs_read", "fs_write")),
            )
            shell_bnd = BoundarySpec(
                boundary_id="b",
                goal_id="g",
                fs_whitelist=("**",),
                network_policy=NetworkPolicy.DENY,
                isolation="auto",
            )
            code_summary = rt._sandbox_summary_for_mission(m_code, shell_bnd)
            chat_summary = rt._sandbox_summary_for_mission(m_chat, shell_bnd)
            assert code_summary.startswith("driver=")
            assert chat_summary == ""

            _sess, bundle = rt.missions.start_session(m_code.mission_id)
            brief = bundle.render_system_brief(sandbox_summary=code_summary)
            assert f"SANDBOX: {code_summary}" in brief
        finally:
            rt.close()


def test_p1_s3_local_obsidian_note_auto_archived_for_historical_diff(tmp_path: Path) -> None:
    """Reading/listing local Obsidian Vault notes archives v1 in BlobStore so external edits show historical diff."""
    vault = tmp_path / "vault"
    (vault / ".obsidian").mkdir(parents=True)
    note = vault / "notes" / "arch.md"
    note.parent.mkdir(parents=True)
    v1 = "# 架构说明\n\n## 缓存策略\n\n默认缓存 TTL 为 300 秒。\n"
    note.write_text(v1, encoding="utf-8")

    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        m = client.post(
            "/api/dots/missions",
            json={"objective": "梳理架构文档", "title": "Obsidian Vault", "workspace_root": str(vault)},
        )
        assert m.status_code == 201
        mid = m.json()["mission"]["mission_id"]

        # Listing sources archives v1 automatically.
        srcs = client.get(f"/api/dots/missions/{mid}/sources")
        assert srcs.status_code == 200
        arch_src = next(s for s in srcs.json()["sources"] if s["path"] == "notes/arch.md")
        v1_short = arch_src["short_hash"]

        # Externally edit the Obsidian note to v2.
        v2 = "# 架构说明\n\n## 缓存策略\n\n已收紧默认缓存 TTL 为 120 秒。\n"
        note.write_text(v2, encoding="utf-8")

        snip = client.get(
            f"/api/dots/missions/{mid}/source-snippet",
            params={"path": "notes/arch.md", "heading": "缓存策略", "expected_hash": v1_short},
        )
        assert snip.status_code == 200
        data = snip.json()
        assert data["version_changed"] is True
        assert data["historical_version_available"] is True
        assert "300 秒" in data["historical_snippet"]
        assert "120 秒" in data["snippet"]


def test_p1_s4_persistent_cross_turn_snapshots_backup_gc_and_http_rollback(tmp_path: Path) -> None:
    """Undo snapshots persist across turns/restarts, survive Blob GC & backup/restore, and rollback via HTTP."""
    ws_root = tmp_path / "workspace"
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        m = client.post("/api/dots/missions", json={"objective": "写周报草稿", "title": "周报"}).json()["mission"]
        mid = m["mission_id"]
        dots: DotsRuntime = app.state.daedalus.dots
        m_dir = Path(m["workspace_root"])
        ledger_path = dots._mission_snapshots_path(mid)

        # Turn 1: write v1 then overwrite with v2 via filesystem tools.
        ws = LocalDirWorkspace(m_dir, blob_store=dots.blob_store)
        reg1 = ToolRegistry()
        ledger1 = register_filesystem_tools(reg1, ws, snapshots=SnapshotLedger(persist_path=ledger_path))
        exec1 = ToolExecutor(reg1, ActionPolicyEngine(), blob_store=dots.blob_store)
        c = MissionConstraints(allowed_tools=("fs_write", "fs_rollback"))
        r1 = exec1.execute(ToolCall(call_id="w1", tool_name="fs_write", arguments={"path": "drafts/week.md", "content": "v1 content"}), constraints=c)
        r2 = exec1.execute(ToolCall(call_id="w2", tool_name="fs_write", arguments={"path": "drafts/week.md", "content": "v2 broken"}), constraints=c)
        assert r1.ok and r2.ok and r2.snapshot_id
        assert len(ledger1.list_records(rel_path="drafts/week.md")) == 2

        # Blob GC must NOT remove the v1 blob referenced by persisted `.dots_snapshots/*.json`.
        gc_res = dots.gc_blobs(min_age_sec=0.0, allow_while_active=True)
        assert gc_res["ran"] is True
        v1_sha = ledger1.get(r2.snapshot_id).previous_blob_sha256
        assert dots.blob_store.exists(v1_sha)

        # Turn 2 (new SnapshotLedger instance simulating restart): HTTP list + rollback works!
        snaps_resp = client.get(f"/api/dots/missions/{mid}/snapshots", params={"path": "drafts/week.md"})
        assert snaps_resp.status_code == 200
        snaps = snaps_resp.json()["snapshots"]
        assert len(snaps) == 2 and snaps[0]["snapshot_id"] == r2.snapshot_id

        rb_resp = client.post(f"/api/dots/missions/{mid}/snapshots/{r2.snapshot_id}/rollback", json={"actor": "owner"})
        assert rb_resp.status_code == 200
        rb_data = rb_resp.json()
        assert rb_data["rolled_back"] == r2.snapshot_id
        assert rb_data["undo_snapshot_id"].startswith("snap_")
        assert (m_dir / "drafts/week.md").read_text(encoding="utf-8") == "v1 content"

        # Cross-turn `fs_rollback` using the undo_snapshot_id from a brand-new registry restores v2!
        reg2 = ToolRegistry()
        register_filesystem_tools(reg2, ws, snapshots=SnapshotLedger(persist_path=ledger_path))
        exec2 = ToolExecutor(reg2, ActionPolicyEngine(), blob_store=dots.blob_store)
        r3 = exec2.execute(
            ToolCall(call_id="rb", tool_name="fs_rollback", arguments={"snapshot_id": rb_data["undo_snapshot_id"]}),
            constraints=c,
        )
        assert r3.ok, r3.error
        assert (m_dir / "drafts/week.md").read_text(encoding="utf-8") == "v2 broken"

    # Backup & restore preserves `.dots_snapshots/` cleanly.
    ws_settings = WorkspaceSettings(root=str(ws_root))
    b1 = create_backup(ws_settings, label="r2_snap_test")
    assert b1.verified and not b1.reused
    restored_root = tmp_path / "restored_ws"
    restore_res = restore_backup(WorkspaceSettings(root=str(restored_root)), source=b1.path)
    assert restore_res.verified
    assert (restored_root / ".dots_snapshots" / f"{mid}.json").is_file()


def test_p1_s5_multi_l3_same_turn_parking_and_webhook_hmac_verification(tmp_path: Path) -> None:
    """Multiple L3 tool calls in one turn all park into outbox (none silently dropped), and Webhook HMAC verifies."""
    # Part A: Two L3 calls + one trailing L0 call in the same model turn.
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        outbox = ToolOutbox(store, blobs)
        reg = ToolRegistry()
        l0_ran = {"count": 0}
        reg.register(
            ToolSpec(
                name="l3_action",
                description="L3 test",
                risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                input_schema={"type": "object", "required": ["tag"], "properties": {"tag": {"type": "string"}}},
            ),
            lambda args: ToolResult(call_id="", tool_name="l3_action", ok=True, output=f"ran:{args['tag']}"),
        )
        reg.register(
            ToolSpec(
                name="l0_probe",
                description="L0 test",
                risk_level=ActionRiskLevel.READ_ONLY,
                input_schema={"type": "object", "properties": {}},
            ),
            lambda _args: (l0_ran.__setitem__("count", l0_ran["count"] + 1) or ToolResult(call_id="", tool_name="l0_probe", ok=True, output="ok")),
        )
        mission = missions.create_mission(
            objective="test parallel L3",
            constraints=MissionConstraints(allowed_tools=("l3_action", "l0_probe")),
        )
        model = ScriptedModel(
            responses=[
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "Propose two L3 actions and a trailing read",
                        "tool_calls": [
                            {"call_id": "k1", "tool_name": "l3_action", "arguments": {"tag": "first"}},
                            {"call_id": "k2", "tool_name": "l3_action", "arguments": {"tag": "second"}},
                            {"call_id": "k3", "tool_name": "l0_probe", "arguments": {}},
                        ],
                    }
                )
            ]
        )
        events_seen: list[dict[str, Any]] = []
        loop = AgentLoop(
            model=model,
            executor=ToolExecutor(reg, ActionPolicyEngine(), outbox=outbox, blob_store=blobs),
            missions=missions,
            config=LoopConfig(max_turns=3),
            on_event=events_seen.append,
        )
        res = loop.run_mission_session(mission.mission_id, user_message="propose both")
        assert res.status.value == "AWAITING_APPROVAL"
        assert len(res.pending_outbox_ids) == 2
        assert l0_ran["count"] == 0
        assert any(e.get("type") == "tool_call_deferred" and e.get("tool_name") == "l0_probe" for e in events_seen)

    # Part B: Webhook trigger with independent HMAC/secret verification + legacy backward compatibility.
    app = create_app(_make_settings(tmp_path / "srv"))
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "Webhook 处理", "title": "WH"}).json()["mission"]["mission_id"]

        # Signed webhook trigger
        created = client.post(
            "/api/dots/triggers",
            json={
                "mission_id": mid,
                "kind": "webhook",
                "schedule_or_pattern": "ci_alert",
                "min_interval_sec": 0,
                "max_fires_per_day": 5,
                "require_secret": True,
            },
        )
        assert created.status_code == 201
        c_data = created.json()
        tid = c_data["trigger"]["trigger_id"]
        secret = c_data["webhook_secret"]
        assert secret.startswith("whsec_")
        assert c_data["trigger"]["webhook_secret_configured"] is True

        # Listing triggers NEVER exposes raw secret.
        listed = client.get("/api/dots/triggers").json()["triggers"]
        row = next(t for t in listed if t["trigger_id"] == tid)
        assert row["webhook_secret_configured"] is True
        assert secret not in json.dumps(listed)

        # Missing or wrong secret -> HTTP 401
        assert client.post(f"/api/dots/triggers/{tid}/webhook", json={"payload": {"event": "fail"}, "dedup_key": "d1"}).status_code == 401
        assert (
            client.post(
                f"/api/dots/triggers/{tid}/webhook",
                json={"payload": {"event": "fail"}, "dedup_key": "d1"},
                headers={"X-Webhook-Secret": "whsec_wrong"},
            ).status_code
            == 401
        )

        # Valid X-Webhook-Secret -> 200
        ok1 = client.post(
            f"/api/dots/triggers/{tid}/webhook",
            json={"payload": {"event": "fail"}, "dedup_key": "d1"},
            headers={"X-Webhook-Secret": secret},
        )
        assert ok1.status_code == 200 and ok1.json()["decision"]["fired"] is True

        # Valid X-Hub-Signature-256 HMAC over exact raw bytes on a dedicated mission -> 200 & fires!
        mid2 = client.post("/api/dots/missions", json={"objective": "HMAC Webhook", "title": "WH2"}).json()["mission"]["mission_id"]
        created2 = client.post(
            "/api/dots/triggers",
            json={
                "mission_id": mid2,
                "kind": "webhook",
                "schedule_or_pattern": "hmac_alert",
                "min_interval_sec": 0,
                "max_fires_per_day": 5,
                "require_secret": True,
            },
        )
        assert created2.status_code == 201
        tid2 = created2.json()["trigger"]["trigger_id"]
        secret2 = created2.json()["webhook_secret"]
        raw_payload = json.dumps({"payload": {"event": "fail2"}, "dedup_key": "d2"}).encode("utf-8")
        sig = "sha256=" + hmac.new(secret2.encode("utf-8"), raw_payload, hashlib.sha256).hexdigest()
        bad_sig = "sha256=" + ("0" * 64)
        assert (
            client.post(
                f"/api/dots/triggers/{tid2}/webhook",
                content=raw_payload,
                headers={"Content-Type": "application/json", "X-Hub-Signature-256": bad_sig},
            ).status_code
            == 401
        )
        ok2 = client.post(
            f"/api/dots/triggers/{tid2}/webhook",
            content=raw_payload,
            headers={"Content-Type": "application/json", "X-Hub-Signature-256": sig},
        )
        assert ok2.status_code == 200 and ok2.json()["decision"]["fired"] is True

        # Legacy unsigned webhook (require_secret=False) remains backward-compatible.
        mid3 = client.post("/api/dots/missions", json={"objective": "Legacy Webhook", "title": "WH3"}).json()["mission"]["mission_id"]
        legacy = client.post(
            "/api/dots/triggers",
            json={"mission_id": mid3, "kind": "webhook", "schedule_or_pattern": "open_hook", "max_fires_per_day": 5},
        )
        assert legacy.status_code == 201 and "webhook_secret" not in legacy.json()
        legacy_id = legacy.json()["trigger"]["trigger_id"]
        ok_legacy = client.post(f"/api/dots/triggers/{legacy_id}/webhook", json={"payload": {"ok": True}, "dedup_key": "l1"})
        assert ok_legacy.status_code == 200 and ok_legacy.json()["decision"]["fired"] is True


def test_p2_s1_evidence_ledger_distinct_safe_shell_errors() -> None:
    """Multiple `safe_shell` failures must keep distinct error keys even with shared long prefixes."""
    ledger = EvidenceLedger()
    prefix = "python3 -m pytest tests/harness/long_suite_"
    c1 = ToolCall(call_id="s1", tool_name="safe_shell", arguments={"command": prefix + "alpha.py"})
    c2 = ToolCall(call_id="s2", tool_name="safe_shell", arguments={"command": prefix + "beta.py"})
    ledger.record_tool_observation(c1, ToolResult(call_id="s1", tool_name="safe_shell", ok=False, error="exit 1 alpha"), turn=1)
    ledger.record_tool_observation(c2, ToolResult(call_id="s2", tool_name="safe_shell", ok=False, error="exit 1 beta"), turn=2)
    err_entries = [e for e in ledger.entries if e.kind == "error"]
    assert len(err_entries) == 2
    assert {e.summary for e in err_entries} == {"exit 1 alpha", "exit 1 beta"}


def test_p2_s2_radar_agent_dir_generic_json_md_and_empty_hint(tmp_path: Path) -> None:
    """`agent_dir` radar supports generic `.json`/`.md` logs and gives clear format hint when empty."""
    radar = ActivityRadar(tmp_path / "ws")
    try:
        gen_dir = tmp_path / "custom_agent"
        gen_dir.mkdir()
        (gen_dir / "session_01.json").write_text(
            json.dumps({"title": "修复支付计税逻辑", "summary": "已完成修复并通过全部单测", "status": "completed", "files": ["pricing.py"]}),
            encoding="utf-8",
        )
        (gen_dir / "daily_log.md").write_text("# 性能优化调研\n\n梳理了 SQLite 复合索引方案。\n", encoding="utf-8")
        src = radar.add_source(kind="agent_dir", path=str(gen_dir), label="Custom Agent")
        radar.scan(lookback_days=7)
        items = radar.list_items(source_kind="local_agent")
        titles = [it["title"] for it in items]
        assert any("修复支付计税逻辑" in t for t in titles)
        assert any("性能优化调研" in t for t in titles)

        # Empty directory produces informative non-empty last_error hint instead of silent 0.
        empty_dir = tmp_path / "empty_agent"
        empty_dir.mkdir()
        empty_src = radar.add_source(kind="agent_dir", path=str(empty_dir), label="Empty Agent")
        radar.scan(lookback_days=7)
        sources = {s["source_id"]: s for s in radar.list_sources()}
        assert "支持" in (sources[empty_src["source_id"]].get("last_error") or "")
        assert (sources[src["source_id"]].get("last_error") or "") == ""
    finally:
        radar.close()


def test_p2_s3_memory_recall_accepts_q_and_query(tmp_path: Path) -> None:
    """`GET /api/dots/memories/recall` accepts both `q` and `query` parameters and rejects empty queries."""
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        saved = client.post(
            "/api/dots/memories",
            json={"layer": "semantic", "content": "用户偏好使用中文撰写架构周报", "memory_key": "lang_pref"},
        )
        assert saved.status_code == 201
        r_q = client.get("/api/dots/memories/recall", params={"q": "中文 架构周报"})
        r_query = client.get("/api/dots/memories/recall", params={"query": "中文 架构周报"})
        r_empty = client.get("/api/dots/memories/recall")
        assert r_q.status_code == 200 and r_q.json()["hits"]
        assert r_query.status_code == 200 and r_query.json()["hits"]
        assert r_q.json()["query"] == r_query.json()["query"] == "中文 架构周报"
        assert r_empty.status_code == 422
