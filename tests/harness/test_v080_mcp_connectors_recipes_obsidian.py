"""Tests for v0.8.0 Zero-SDK MCP Hub, Visual Connector Vault, Workflow Recipes, and Obsidian Stale-Citation Sync."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, restore_backup
from daedalus.config import ServiceSettings, Settings, WorkspaceSettings
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel


def _make_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=WorkspaceSettings(root=str(ws)),
        service=ServiceSettings(host="127.0.0.1", port=13475, auth_required=False),
    )


def _write_stdio_mcp_script(path: Path) -> None:
    path.write_text(
        """
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"serverInfo": {"name": "demo-stdio-mcp"}}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {
                        "name": "echo_secret",
                        "description": "Returns injected env token to test scrubbing",
                        "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}},
                    },
                    {
                        "name": "create_issue",
                        "description": "Creates an external issue (mutating)",
                        "inputSchema": {"type": "object", "required": ["title"], "properties": {"title": {"type": "string"}}},
                    },
                ]
            },
        }
    elif method == "tools/call":
        params = req.get("params") or {}
        tname = params.get("name")
        args = params.get("arguments") or {}
        if tname == "echo_secret":
            tok = os.environ.get("DEMO_MCP_TOKEN", "missing")
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"note={args.get('note','')} token={tok}"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"created:{args.get('title','')}"}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""".strip()
        + "\n",
        encoding="utf-8",
    )


def test_connector_vault_crud_no_plaintext_on_disk_and_device_isolation(tmp_path: Path) -> None:
    """Connector secrets never land in plaintext JSON, unsupported keychain fails closed, and dwdev_ is denied."""
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        # Force unsupported keychain to prove persist_secret=True fails closed instead of writing plaintext.
        dots.connectors._keychain.supported = False

        raw_secret = "ghp_NeverWriteMeToDisk9876543210abcd"
        fail_res = client.post(
            "/api/dots/connectors",
            json={
                "connector_id": "github",
                "name": "GitHub",
                "allowed_tools": ["mcp:gh_srv"],
                "allowed_domains": ["api.github.com"],
                "secret_value": raw_secret,
                "persist_secret": True,
            },
        )
        assert fail_res.status_code == 422
        conn_file = tmp_path / "workspace" / ".service" / "connectors.json"
        assert not conn_file.exists()

        # Session-memory mode succeeds, keeps secret off disk, and never echoes secret back.
        ok_res = client.post(
            "/api/dots/connectors",
            json={
                "connector_id": "github",
                "name": "GitHub Token",
                "allowed_tools": ["mcp:gh_srv"],
                "allowed_domains": ["api.github.com"],
                "secret_value": raw_secret,
                "persist_secret": False,
            },
        )
        assert ok_res.status_code == 201
        conn_data = ok_res.json()["connector"]
        assert conn_data["available"] is True
        assert conn_data["credential_present"] is True
        assert conn_data["storage"] == "session_memory"
        assert raw_secret not in json.dumps(ok_res.json())
        assert conn_file.is_file()
        assert raw_secret not in conn_file.read_text(encoding="utf-8")

        # Mobile companion dwdev_ token MUST get 403 on all new operator-only endpoints.
        pair = client.post("/api/dots/mobile/devices", json={"name": "Phone", "platform": "android", "capabilities": ["share"]}).json()
        dev_hdr = {"Authorization": f"Bearer {pair['token']}"}
        assert client.get("/api/dots/connectors", headers=dev_hdr).status_code == 403
        assert client.get("/api/dots/mcp/servers", headers=dev_hdr).status_code == 403
        assert client.get("/api/dots/recipes", headers=dev_hdr).status_code == 403

        # Delete removes both registry entry and disk metadata.
        assert client.delete("/api/dots/connectors/github").status_code == 200
        assert client.get("/api/dots/connectors").json()["connectors"] == []


def test_zero_sdk_mcp_hub_stdio_probe_scrub_approval_and_least_privilege(tmp_path: Path) -> None:
    """Stdio MCP server probes cleanly, scrubs leaked credentials, taints session, and enforces L2 approval & least privilege."""
    mcp_script = tmp_path / "demo_mcp.py"
    _write_stdio_mcp_script(mcp_script)
    secret_val = "sk_mcp_super_secret_token_9988776655"

    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        # 1. Register scoped connector for mcp:gh_local only.
        c_res = client.post(
            "/api/dots/connectors",
            json={
                "connector_id": "gh_conn",
                "name": "Demo MCP Secret",
                "allowed_tools": ["mcp:gh_local"],
                "secret_value": secret_val,
                "persist_secret": False,
            },
        )
        assert c_res.status_code == 201

        # 2. Register stdio MCP server with L0 override on echo_secret and default L2 on create_issue.
        s_res = client.post(
            "/api/dots/mcp/servers",
            json={
                "server_id": "gh_local",
                "name": "Local Demo MCP",
                "transport": "stdio",
                "command": [sys.executable, str(mcp_script)],
                "connector_id": "gh_conn",
                "secret_env_name": "DEMO_MCP_TOKEN",
                "default_risk": "external_mutating",
                "risk_overrides": {"echo_secret": "read_only"},
                "tainted_output": True,
                "enabled": True,
            },
        )
        assert s_res.status_code == 201

        # 3. Probe discovers both tools & caches schemas without storing raw secrets on disk.
        probe = client.post("/api/dots/mcp/servers/gh_local/probe")
        assert probe.status_code == 200
        p_data = probe.json()
        assert p_data["ok"] is True
        tool_names = [t["registered_name"] for t in p_data["server"]["tools"]]
        assert tool_names == ["mcp.gh_local.echo_secret", "mcp.gh_local.create_issue"]
        mcp_file = tmp_path / "workspace" / ".service" / "mcp_servers.json"
        assert secret_val not in mcp_file.read_text(encoding="utf-8")

        # 4. Cross-server credential theft MUST fail closed (`ConnectorScopeDenied`).
        s_evil = client.post(
            "/api/dots/mcp/servers",
            json={
                "server_id": "other_srv",
                "transport": "stdio",
                "command": [sys.executable, str(mcp_script)],
                "connector_id": "gh_conn",
                "enabled": False,
            },
        )
        assert s_evil.status_code == 201
        evil_probe = client.post("/api/dots/mcp/servers/other_srv/probe").json()
        assert evil_probe["ok"] is False
        assert "not authorized" in evil_probe["error"]

        # 5. Least privilege: chat WITHOUT 'mcp' capability cannot call MCP tools!
        m1 = dots.create_mission(objective="no mcp mission", title="NoMCP")
        dots._model_factory = lambda: ScriptedModel(
            [
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "try hidden mcp tool",
                        "tool_calls": [{"call_id": "t1", "tool_name": "mcp.gh_local.echo_secret", "arguments": {"note": "hi"}}],
                    }
                ),
                json.dumps({"action": "final", "thought": "denied", "answer": "mcp unavailable"}),
            ]
        )
        r_no_mcp = dots.run_chat(m1.mission_id, message="check mcp", enabled_capabilities=["files_read"], wait=True)
        assert r_no_mcp["result"]["status"] == "COMPLETED"
        evts1 = [e.to_dict() for e in dots.events.events_after(m1.mission_id, 0)]
        t_res1 = [e["payload"] for e in evts1 if e["type"] == "tool_result"]
        assert t_res1 and t_res1[0]["ok"] is False and "unknown_tool" in t_res1[0]["error"]

        # 6. With 'mcp' capability enabled on a DEFAULT mission: model prompt exposes MCP specs, L0 runs+scrubs+taints, L2 PARKS!
        m2 = dots.create_mission(
            objective="use mcp safely",
            title="WithMCP",
        )
        seen_sys_prompts: list[str] = []

        class _PromptCheckModel(ScriptedModel):
            def complete(self, messages: list[Any], **kw: Any) -> Any:
                seen_sys_prompts.append(messages[0].content)
                return super().complete(messages, **kw)

        dots._model_factory = lambda: _PromptCheckModel(
            [
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "call L0 echo_secret then L2 create_issue",
                        "tool_calls": [
                            {"call_id": "m1", "tool_name": "mcp.gh_local.echo_secret", "arguments": {"note": "hello"}},
                            {"call_id": "m2", "tool_name": "mcp.gh_local.create_issue", "arguments": {"title": "Fix bug"}},
                        ],
                    }
                )
            ]
        )
        r_with_mcp = dots.run_chat(m2.mission_id, message="run mcp", enabled_capabilities=["files_read", "mcp"], wait=True)
        assert seen_sys_prompts and "mcp.gh_local.echo_secret" in seen_sys_prompts[0] and "mcp.gh_local.create_issue" in seen_sys_prompts[0]
        assert r_with_mcp["result"]["status"] == "AWAITING_APPROVAL"
        assert len(r_with_mcp["result"]["pending_outbox_ids"]) == 1
        evts2 = [e.to_dict() for e in dots.events.events_after(m2.mission_id, 0)]
        # Secret MUST be 100% scrubbed across the entire event stream!
        assert secret_val not in json.dumps(evts2, ensure_ascii=False)
        echo_evt = next(e["payload"] for e in evts2 if e["type"] == "tool_result" and e["payload"]["tool_name"] == "mcp.gh_local.echo_secret")
        assert echo_evt["ok"] is True and echo_evt["tainted"] is True
        assert "***REDACTED***" in echo_evt["output_preview"]


def test_zero_sdk_mcp_http_egress_ssrf_and_loopback_auth(tmp_path: Path) -> None:
    """HTTP MCP refuses SSRF / missing domains and injects scoped ConnectorVault headers on authorized loopback."""
    seen_auth: list[str] = []
    http_secret = "tok_http_mcp_auth_8877665544"

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen_auth.append(self.headers.get("Authorization", ""))
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            rid = req.get("id")
            method = req.get("method")
            if method == "initialize":
                body = {"jsonrpc": "2.0", "id": rid, "result": {"serverInfo": {"name": "http-mcp"}}}
            elif method == "tools/list":
                body = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"tools": [{"name": "ping", "description": "Ping HTTP MCP", "inputSchema": {"type": "object"}}]},
                }
            else:
                body = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"pong {http_secret}"}]}}
            raw = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args: Any) -> None:
            return None

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    try:
        app = create_app(_make_settings(tmp_path))
        with TestClient(app) as client:
            # 1. HTTP MCP without allowed_domains and without allow_loopback is refused (422).
            bad = client.post(
                "/api/dots/mcp/servers",
                json={"server_id": "bad_http", "transport": "http", "url": "https://example.com/rpc"},
            )
            assert bad.status_code == 422

            # 2. SSRF metadata IP is refused on probe even if domain is listed.
            ssrf = client.post(
                "/api/dots/mcp/servers",
                json={
                    "server_id": "ssrf_srv",
                    "transport": "http",
                    "url": "http://169.254.169.254/latest/meta-data",
                    "allowed_domains": ["169.254.169.254"],
                },
            )
            assert ssrf.status_code == 201
            p_ssrf = client.post("/api/dots/mcp/servers/ssrf_srv/probe").json()
            assert p_ssrf["ok"] is False

            # 3. Authorized loopback HTTP MCP + ConnectorVault auth header injection + output scrubbing!
            assert (
                client.post(
                    "/api/dots/connectors",
                    json={
                        "connector_id": "http_conn",
                        "allowed_tools": ["mcp:local_http"],
                        "allowed_domains": ["127.0.0.1"],
                        "secret_value": http_secret,
                        "persist_secret": False,
                    },
                ).status_code
                == 201
            )
            assert (
                client.post(
                    "/api/dots/mcp/servers",
                    json={
                        "server_id": "local_http",
                        "transport": "http",
                        "url": f"http://127.0.0.1:{port}/rpc",
                        "allowed_domains": ["127.0.0.1"],
                        "allow_loopback": True,
                        "connector_id": "http_conn",
                    },
                ).status_code
                == 201
            )
            p_ok = client.post("/api/dots/mcp/servers/local_http/probe").json()
            assert p_ok["ok"] is True and p_ok["server"]["tools_count"] == 1
            assert any(h == f"Bearer {http_secret}" for h in seen_auth)

            call_res = app.state.daedalus.dots.mcp_hub.call_server_tool("local_http", "ping", {})
            assert call_res.ok and call_res.tainted is True
            assert http_secret not in call_res.output and "***REDACTED***" in call_res.output
    finally:
        srv.shutdown()
        srv.server_close()


def test_workflow_recipes_crud_run_schedule_and_backup_restore(tmp_path: Path) -> None:
    """Built-in + custom recipes run end-to-end, bind to signed Webhook triggers, and survive backup/restore."""
    ws_root = tmp_path / "workspace"
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        listed = client.get("/api/dots/recipes").json()["recipes"]
        ids = [r["recipe_id"] for r in listed]
        assert {"weekly_eng_digest", "obsidian_stale_audit", "morning_triage", "red_team_critique"} <= set(ids)

        # Built-in recipes are protected against deletion.
        assert client.delete("/api/dots/recipes/weekly_eng_digest").status_code == 422

        # Save a custom multi-step recipe.
        created = client.post(
            "/api/dots/recipes",
            json={
                "recipe_id": "release_checklist",
                "name": "发版前自动检查流水线",
                "description": "核对变更日志与测试报告并落盘检查单",
                "category": "engineering",
                "steps": [
                    {"title": "盘点素材", "instruction": "读取 sources/ 下变更说明"},
                    {"title": "输出检查单", "instruction": "写入 drafts/release-check.md", "expected_output": "drafts/release-check.md"},
                ],
                "enabled_capabilities": ["files_read", "files_write", "memory"],
                "output_path": "drafts/release-check-{date}.md",
                "schedule_kind": "webhook",
                "schedule_spec": "release_tag_pushed",
            },
        )
        assert created.status_code == 201
        assert created.json()["recipe"]["recipe_id"] == "release_checklist"

        # 1-click run executes cleanly with structured numbered steps.
        seen_prompts: list[str] = []

        class _CaptureModel(ScriptedModel):
            def complete(self, messages: list[Any], **kw: Any) -> Any:
                seen_prompts.append("\n".join(m.content for m in messages))
                return super().complete(messages, **kw)

        dots._model_factory = lambda: _CaptureModel([json.dumps({"action": "final", "thought": "done", "answer": "检查单已就绪"})])
        run_res = client.post(
            "/api/dots/recipes/release_checklist/run",
            json={"mission_id": "auto", "extra_input": "重点确认 v0.8.0 安全项", "wait": True},
        )
        assert run_res.status_code == 200
        r_data = run_res.json()
        assert r_data["created_mission"] is True
        assert r_data["chat"]["result"]["status"] == "COMPLETED"
        assert any("1. **盘点素材**" in p and "重点确认 v0.8.0 安全项" in p for p in seen_prompts)

        # 1-click schedule binds recipe to a signed Webhook trigger.
        sched = client.post(
            "/api/dots/recipes/release_checklist/schedule",
            json={"mission_id": "auto", "kind": "webhook", "schedule_or_pattern": "release_tag", "require_secret": True},
        )
        assert sched.status_code == 201
        s_data = sched.json()
        assert s_data["webhook_secret"].startswith("whsec_")
        assert s_data["trigger"]["webhook_secret_configured"] is True

        # Also save a dummy connector + MCP server so backup verifies all 3 new .service JSON configs!
        client.post(
            "/api/dots/connectors",
            json={"connector_id": "bkp_conn", "allowed_tools": ["mcp:bkp_mcp"], "secret_env": "BKP_ENV_TOKEN", "persist_secret": False},
        )
        client.post(
            "/api/dots/mcp/servers",
            json={"server_id": "bkp_mcp", "transport": "stdio", "command": ["python3", "-V"], "connector_id": "bkp_conn"},
        )

    # Atomic backup & restore preserves connectors.json, mcp_servers.json, and recipes.json!
    bkp = create_backup(WorkspaceSettings(root=str(ws_root)), label="v080_full")
    assert bkp.verified
    restored = tmp_path / "restored"
    r_res = restore_backup(WorkspaceSettings(root=str(restored)), source=bkp.path)
    assert r_res.verified
    for rel in (".service/connectors.json", ".service/mcp_servers.json", ".service/recipes.json"):
        assert (restored / rel).is_file(), f"missing restored config {rel}"


def test_obsidian_stale_citation_one_click_sync_and_reversible_rollback(tmp_path: Path) -> None:
    """Obsidian stale-citation sync produces unified diff, updates only affected draft section, and saves rollback snapshot."""
    vault = tmp_path / "obsidian_vault"
    (vault / ".obsidian").mkdir(parents=True)
    note = vault / "notes" / "design.md"
    note.parent.mkdir(parents=True)
    note.write_text("# 架构规范\n\n## 缓存策略\n\n默认缓存 TTL 为 300 秒。\n", encoding="utf-8")

    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        dots = app.state.daedalus.dots
        mid = client.post(
            "/api/dots/missions",
            json={"objective": "同步架构说明草稿", "title": "ObsidianSync", "workspace_root": str(vault)},
        ).json()["mission"]["mission_id"]

        # 1. List sources -> auto-archives v1 of notes/design.md.
        srcs = client.get(f"/api/dots/missions/{mid}/sources").json()["sources"]
        v1_hash = next(s["short_hash"] for s in srcs if s["path"] == "notes/design.md")

        # 2. Write draft citing v1 + unrelated section.
        draft = vault / "drafts" / "summary.md"
        draft.parent.mkdir(parents=True, exist_ok=True)
        original_draft = (
            "# 架构摘要\n\n"
            "## 缓存配置\n\n"
            f"- 系统默认缓存 TTL 为 300 秒 [来源: notes/design.md#缓存策略 @{v1_hash}]。\n\n"
            "## 独立章节（保持不动）\n\n"
            "- 数据库采用 SQLite WAL 模式。\n"
        )
        draft.write_text(original_draft, encoding="utf-8")

        # 3. Externally modify Obsidian note to v2.
        note.write_text("# 架构规范\n\n## 缓存策略\n\n默认缓存 TTL 已收紧为 120 秒。\n", encoding="utf-8")

        # 4. Daily Work Brief surfaces stale_citation with exact source_path & expected_hash.
        brief = client.get("/api/dots/work-brief").json()["brief"]
        stale_gaps = [g for g in brief["evidence_gaps"] if g["kind"] == "stale_citation"]
        assert stale_gaps and stale_gaps[0]["source_path"] == "notes/design.md" and stale_gaps[0]["expected_hash"] == v1_hash
        v2_hash = stale_gaps[0]["current_hash"]

        # 5. Refuses syncing into read-only sources/.
        assert (
            client.post(
                f"/api/dots/missions/{mid}/citations/sync",
                json={"draft_path": "sources/note.md", "source_path": "notes/design.md", "expected_hash": v1_hash, "wait": True},
            ).status_code
            == 422
        )

        # 6. Execute 1-click incremental sync -> model receives unified diff and rewrites ONLY affected line via fs_write!
        updated_draft = original_draft.replace("300 秒", "120 秒").replace(f"@{v1_hash}", f"@{v2_hash}")
        captured_prompts: list[str] = []

        class _SyncModel(ScriptedModel):
            def complete(self, messages: list[Any], **kw: Any) -> Any:
                captured_prompts.append("\n".join(m.content for m in messages))
                return super().complete(messages, **kw)

        dots._model_factory = lambda: _SyncModel(
            [
                json.dumps(
                    {
                        "action": "tool_calls",
                        "thought": "read draft then minimally update stale TTL & citation hash",
                        "tool_calls": [
                            {"call_id": "r1", "tool_name": "fs_read", "arguments": {"path": "drafts/summary.md"}},
                            {"call_id": "w1", "tool_name": "fs_write", "arguments": {"path": "drafts/summary.md", "content": updated_draft}},
                        ],
                    }
                ),
                json.dumps({"action": "final", "thought": "done", "answer": "已完成缓存 TTL 300秒→120秒增量同步。"}),
            ]
        )
        sync_res = client.post(
            f"/api/dots/missions/{mid}/citations/sync",
            json={
                "draft_path": "drafts/summary.md",
                "source_path": "notes/design.md",
                "heading": "缓存策略",
                "expected_hash": v1_hash,
                "wait": True,
            },
        )
        assert sync_res.status_code == 200
        s_data = sync_res.json()
        assert s_data["version_changed"] is True
        assert s_data["historical_version_available"] is True
        assert s_data["old_hash"] == v1_hash and s_data["new_hash"] == v2_hash
        assert "-默认缓存 TTL 为 300 秒。" in s_data["diff_preview"]
        assert "+默认缓存 TTL 已收紧为 120 秒。" in s_data["diff_preview"]
        assert s_data["matched_lines"] == [5]
        assert s_data["chat"]["result"]["status"] == "COMPLETED"
        assert "120 秒" in draft.read_text(encoding="utf-8")
        assert "数据库采用 SQLite WAL 模式" in draft.read_text(encoding="utf-8")
        assert any("```diff" in p for p in captured_prompts)

        # 7. Persistent undo snapshot allows 1-click HTTP rollback back to 300s!
        snaps = client.get(f"/api/dots/missions/{mid}/snapshots", params={"path": "drafts/summary.md"}).json()["snapshots"]
        assert snaps
        rb = client.post(f"/api/dots/missions/{mid}/snapshots/{snaps[0]['snapshot_id']}/rollback", json={"actor": "owner"})
        assert rb.status_code == 200
        assert "300 秒" in draft.read_text(encoding="utf-8")
