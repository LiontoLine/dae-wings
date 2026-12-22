"""End-to-end chain verification across all 21 Dae-Wings capabilities & upgraded coding_repo."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.application.coding_worker import FileOp, ScriptedWorker, build_model_worker
from daedalus.config import load_settings
from daedalus.harness.contracts import MissionConstraints, ToolCall, ToolResult
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.coding_repo import CodingExecutionRequest, register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import TokenBudget
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel, parse_sse_frames


def test_all_21_wings_capabilities_chain_end_to_end(tmp_path: Path) -> None:
    """Walks through every user-facing Dae-Wings capability over real FastAPI ASGI + SQLite."""
    cfg = tmp_path / "daedalus.toml"
    ws = tmp_path / "ws"
    cfg.write_text(f'[workspace]\nroot = {json.dumps(str(ws))}\n', encoding="utf-8")
    settings = load_settings(cfg)
    src_text = "# 性能数据\n支付延迟降低 30%。\n"
    draft_body = f"# 本周进展\n- 支付延迟降低 30% [来源: sources/perf.md @{short_hash(sha256_text(src_text))}]。\n"

    model = ScriptedModel(
        responses=[
            {"action": "final", "thought": "ok", "answer": "已记住你在支付组。"},
            {"action": "final", "thought": "ok", "answer": "已更新到风控组。"},
            {"action": "final", "thought": "ok", "answer": "你现在在风控组。"},
            {
                "action": "tool_calls",
                "thought": "write weekly draft",
                "tool_calls": [{"tool_name": "fs_write", "arguments": {"path": "drafts/weekly.md", "content": draft_body}}],
            },
            {"action": "final", "thought": "done", "answer": "周报已生成 drafts/weekly.md。"},
        ]
    )
    app = create_app(settings)
    app.state.daedalus.build_model_client = lambda role="coder": model
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        remote_client = TestClient(app)
        assert remote_client.get("/wings/mascot-preview").status_code == 403
        assert remote_client.get("/wings/mobile-preview").status_code == 403
        # 1. All HTML pages including 3D mascot & mobile preview render HTTP 200 on loopback.
        for page in ("/", "/wings", "/dots", "/wings/nebula", "/wings/mascot-preview", "/wings/mobile-preview"):
            res = client.get(page)
            assert res.status_code == 200, f"{page} -> {res.status_code}"

        # 2. Chatbox multi-turn + memory extraction/evolution/question guard + Nebula API.
        m1 = client.post("/api/dots/missions", json={"objective": "端到端串测", "title": "串测主任务"}).json()["mission"]["mission_id"]
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在支付组，以后汇报用要点清单。", "wait": True}).status_code == 200
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我现在在风控组。", "wait": True}).status_code == 200
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在哪个组？", "wait": True}).status_code == 200
        mems = [m["content"] for m in client.get("/api/dots/memories").json()["memories"]]
        assert any("风控组" in x for x in mems) and not any("哪个组" in x for x in mems)
        neb = client.get("/api/dots/memories/nebula")
        assert neb.status_code == 200 and len(neb.json().get("nodes", [])) >= 1

        # 3. Source ingestion + local file write + file preview + delivery verification + SSE stream.
        assert client.post(f"/api/dots/missions/{m1}/sources", json={"files": [{"name": "perf.md", "content": src_text}]}).status_code == 201
        c4 = client.post(f"/api/dots/missions/{m1}/chat", json={"message": "请根据 sources/perf.md 整理本周周报到 drafts/weekly.md", "wait": True})
        assert c4.status_code == 200 and c4.json()["delivery"]["grade"] == "VERIFIED"
        assert client.get(f"/api/dots/missions/{m1}/file", params={"path": "drafts/weekly.md"}).json()["content"] == draft_body
        assert client.post(f"/api/dots/missions/{m1}/verify", json={"expected_files": ["drafts/weekly.md"]}).json()["verification"]["delivery_grade"] == "VERIFIED"
        sse = client.get(f"/api/dots/missions/{m1}/stream", params={"once": "true", "follow": "false"})
        assert sse.status_code == 200 and len(parse_sse_frames(sse.text)) >= 1

        # 4. Handoff crash recovery on an interrupted mission.
        m_crash = client.post("/api/dots/missions", json={"objective": "恢复串测", "title": "恢复串测"}).json()["mission"]["mission_id"]
        app.state.daedalus.dots.missions.start_session(m_crash, actor="owner")
        assert client.post(f"/api/dots/missions/{m_crash}/recover", json={"actor": "owner", "reason": "chain_check"}).status_code == 200

        # 5. Proactive cards + single-shot commitment + ICS + scheduled triggers + kill-switch.
        opps = client.get(
            "/api/dots/proactive/opportunities",
            params={"mission_id": m1, "message": "下周五下午四点前提交报名表，需要身份证复印件和一寸照片", "answer": "好的"},
        )
        assert opps.status_code == 200
        opp_items = opps.json().get("opportunities", [])
        opp_kinds = {str(o.get("action_type") or "") for o in opp_items}
        opp_text = json.dumps(opp_items, ensure_ascii=False)
        assert {"create_reminder", "create_checklist"} <= opp_kinds, f"unexpected proactive opportunities: {opp_items}"
        assert ("报名表" in opp_text) and ("身份证" in opp_text), f"proactive engine ignored message: {opp_items}"
        cm = client.post(
            "/api/dots/commitments",
            json={"title": "提交报名表", "mission_id": m1, "due_at": "2026-12-18T08:00:00Z", "reminder_at": "2026-12-18T07:00:00Z", "checklist": ["身份证"]},
        ).json()["commitment"]
        ics = client.get(f"/api/dots/commitments/{cm['commitment_id']}/ics")
        assert ics.status_code == 200 and "BEGIN:VALARM" in ics.text
        assert client.get("/api/dots/triggers").status_code == 200
        assert client.get("/api/dots/kill-switch").status_code == 200

        # 6. Mobile share inbox + cross-mission mount + Android cross-app action lifecycle.
        sh = client.post(
            "/api/dots/mobile/share",
            json={"title": "成都攻略", "text": "宽窄巷子与熊猫基地", "source_app": "WeChat", "auto_chat": False},
        ).json()["share"]
        assert sh.get("processing_status") == "saved"
        shares_res = client.get("/api/dots/shares")
        assert shares_res.status_code == 200
        assert any(item.get("share_id") == sh["share_id"] for item in shares_res.json().get("shares", []))
        m2 = client.post("/api/dots/missions", json={"objective": "旅游", "title": "旅游"}).json()["mission"]["mission_id"]
        mounted = app.state.daedalus.dots.mount_shared_sources_to_mission(m2, [sh["share_id"]])
        assert len(mounted) == 1
        act = client.post(
            "/api/dots/mobile/actions",
            json={"device_id": "and_test_dev", "target_app": "WeChat", "action_kind": "tap_text", "payload": {"text": "发送"}, "reason": "chain"},
        ).json()["action"]
        aid = act["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": "and_test_dev", "limit": 5}).json()["actions"]
        assert len(claimed) == 1 and claimed[0]["action_id"] == aid
        rep = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={"device_id": "and_test_dev", "claim_token": claimed[0]["claim_token"], "attempt_id": claimed[0]["attempt_id"], "ok": True, "result_summary": "sent"},
        )
        assert rep.status_code == 200

        # 7. Git radar, MCP connectors, multi-provider models, historical runs, metrics & alerts.
        for ep in (
            "/api/dots/work-brief",
            "/api/dots/digest",
            "/api/dots/connectors",
            "/api/model",
            "/api/model/catalog",
            "/api/model/template",
            "/api/model/export",
            "/api/history/runs",
            "/api/metrics",
            "/api/alerts",
            "/api/dots/coding-receipts",
        ):
            assert client.get(ep).status_code == 200, f"{ep} failed"


def test_coding_repo_failure_evidence_retry_diff_secret_scan_and_pluggable_backend(tmp_path: Path) -> None:
    """Verifies bounded failure-evidence retry, diff secret leak gate, and custom `CodingExecutionBackend`."""
    repo = tmp_path / "projects/retry_repo"
    repo.mkdir(parents=True)
    init_repo(repo)
    (repo / "calc.py").write_text("def mul(a, b):\n    return 0\n", encoding="utf-8")
    (repo / "check.py").write_text("from calc import mul\nassert mul(3, 4) == 12\n", encoding="utf-8")
    initial_commit(repo, "init")

    prompts_seen: list[str] = []

    def _on_call(_idx: int, msgs) -> None:
        prompts_seen.append(msgs[-1].content)

    # Attempt 1 writes buggy mul() -> test fails -> Attempt 2 gets previous_failure feedback & fixes it!
    retry_model = ScriptedModel(
        responses=[
            json.dumps({"summary": "buggy v1", "ops": [{"op": "write", "path": "calc.py", "content": "def mul(a, b):\n    return a + b\n"}]}),
            json.dumps({"summary": "fixed v2", "ops": [{"op": "write", "path": "calc.py", "content": "def mul(a, b):\n    return a * b\n"}]}),
        ],
        prompt_tokens=80,
        completion_tokens=40,
        on_call=_on_call,
    )
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    reg = ToolRegistry()
    with EventStore(tmp_path / "events.db") as store:
        register_coding_repo_tool(
            reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: build_model_worker(retry_model, budget=TokenBudget(max_tokens_per_run=5000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        ex = ToolExecutor(reg, ActionPolicyEngine(), blob_store=blobs)
        res = ex.execute(
            ToolCall(
                call_id="retry-1",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo), "goal": "Fix mul", "target_paths": ["calc.py"], "test_command": "python3 check.py", "max_attempts": 2},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert res.ok, res.output
        receipt = json.loads(res.output)
        assert receipt["attempts_used"] == 2 and receipt["tokens_used"] == 240
        assert len(prompts_seen) == 2 and "previous_failure" in prompts_seen[1]
        assert store.list_events_by_prefix("coding_repo:", limit=5)[0].payload["attempts_used"] == 2

        # Diff secret scan blocks committing leaked API key into main.
        head_before_leak = GitSandbox.main_commit(repo)
        leak_reg = ToolRegistry()
        register_coding_repo_tool(
            leak_reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(FileOp(op="write", path="calc.py", content='API_KEY = "sk-proj-1234567890abcdefghijklmnop"\n'),),
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        leak_res = ToolExecutor(leak_reg, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(call_id="leak-1", tool_name="coding_repo", arguments={"repo_path": str(repo), "goal": "leak", "target_paths": ["calc.py"]}),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not leak_res.ok and "secret scan blocked commit" in leak_res.output
        assert GitSandbox.main_commit(repo) == head_before_leak

        # RemoteDaedalusCodingBackend HTTP contract against a real local standalone engine endpoint.
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from daedalus.harness.tools.coding_repo import RemoteDaedalusCodingBackend

        received_payloads: list[dict] = []

        class _RemoteEngine(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                received_payloads.append(json.loads(raw.decode("utf-8")))
                resp = json.dumps(
                    {"run_id": "run_remote_1", "execution_id": "exec_remote_1", "status": "COMPLETED", "promoted_commit": "abc1234", "isolation": "remote-container"}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, fmt, *args) -> None:
                del fmt, args

        srv = HTTPServer(("127.0.0.1", 0), _RemoteEngine)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            rem_reg = ToolRegistry()
            register_coding_repo_tool(
                rem_reg,
                store=store,
                blob_store=blobs,
                worker_provider=lambda _r, _g: ScriptedWorker(),
                backend=RemoteDaedalusCodingBackend(
                    f"http://127.0.0.1:{srv.server_address[1]}/v1/execute",
                    store=store,
                    blob_store=blobs,
                    allowed_domains=("127.0.0.1",),
                    allow_loopback=True,
                ),
            )
            rem_res = ToolExecutor(rem_reg, ActionPolicyEngine(), blob_store=blobs).execute(
                ToolCall(call_id="rem-1", tool_name="coding_repo", arguments={"repo_path": str(repo), "goal": "remote DAG", "target_paths": ["calc.py"], "max_files_changed": 5}),
                constraints=MissionConstraints(allowed_tools=("coding_repo",)),
            )
            assert rem_res.ok and received_payloads[0]["max_files_changed"] == 5
            assert store.list_events_by_prefix("coding_repo:run_remote_1", limit=1)[0].event_type == "RunCompleted"
        finally:
            srv.shutdown()
            srv.server_close()


def test_mcp_stdio_mock_server_discover_register_execute_and_policy_audit(tmp_path: Path) -> None:
    """T2.2: Real stdio JSON-RPC 2.0 MCP subprocess -> discover -> register -> execute -> taint + policy gate."""
    import sys

    from daedalus.harness.contracts import ActionRiskLevel
    from daedalus.harness.policy import PolicyVerdict
    from daedalus.harness.tools.mcp_client import McpClient, StdioMcpTransport, register_mcp_tools

    server_script = tmp_path / "mock_mcp_server.py"
    server_script.write_text(
        "\n".join(
            [
                "import json, sys",
                "for raw in sys.stdin:",
                "    raw = raw.strip()",
                "    if not raw:",
                "        continue",
                "    req = json.loads(raw)",
                "    rid, method = req.get('id'), req.get('method')",
                "    if method == 'initialize':",
                "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}}",
                "    elif method == 'tools/list':",
                "        res = {'tools': [",
                "            {'name': 'echo_read', 'description': 'echo text', 'inputSchema': {'type': 'object', 'properties': {'msg': {'type': 'string'}}, 'required': ['msg']}},",
                "            {'name': 'danger_write', 'description': 'mutate remote', 'inputSchema': {'type': 'object'}},",
                "        ]}",
                "    elif method == 'tools/call':",
                "        p = req.get('params', {})",
                "        txt = f\"{p.get('name')}:{p.get('arguments', {}).get('msg', '')}\"",
                "        res = {'content': [{'type': 'text', 'text': txt}], 'isError': False}",
                "    else:",
                "        continue",
                "    if rid is not None:",
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': res}) + '\\n')",
                "        sys.stdout.flush()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    transport = StdioMcpTransport([sys.executable, str(server_script)], timeout_sec=10.0)
    registry = ToolRegistry()
    policy = ActionPolicyEngine()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    with McpClient(transport) as client:
        registered = register_mcp_tools(
            registry,
            client,
            server_name="demo",
            risk_overrides={"echo_read": ActionRiskLevel.READ_ONLY},
        )
        assert set(registered) == {"mcp.demo.echo_read", "mcp.demo.danger_write"}
        constraints = MissionConstraints(
            allowed_tools=("mcp.demo.echo_read", "mcp.demo.danger_write"),
            auto_approve_external_writes=False,
        )
        res = ToolExecutor(registry, policy, blob_store=blobs).execute(
            ToolCall(call_id="mcp-1", tool_name="mcp.demo.echo_read", arguments={"msg": "hello-mcp"}),
            constraints=constraints,
        )
        assert res.ok and "echo_read:hello-mcp" in res.output and "UNTRUSTED_EXTERNAL_DATA" in res.output and res.tainted is True

        write_spec = registry.get("mcp.demo.danger_write").spec
        decision = policy.evaluate(
            write_spec,
            ToolCall(call_id="mcp-2", tool_name="mcp.demo.danger_write", arguments={}),
            constraints,
            session_tainted=True,
        )
        assert decision.verdict is PolicyVerdict.REQUIRE_APPROVAL


def test_web_fetch_and_browser_tools_egress_ssrf_and_allowlist_closure(tmp_path: Path) -> None:
    """T2.2: `web_fetch` and `browser_browse` allow allowlisted targets, mark tainted, and block SSRF."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from daedalus.harness.tools.browser import BrowserSnapshot, register_browser_tools
    from daedalus.harness.tools.web import register_web_fetch_tool

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"hello from local web"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args) -> None:
            del fmt, args
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        registry = ToolRegistry()
        register_web_fetch_tool(registry, allowed_domains=("127.0.0.1",), allow_loopback=True)

        class _StubBrowser:
            def browse(self, url: str, *, headers, timeout_sec, max_chars):
                del headers, timeout_sec, max_chars
                return BrowserSnapshot(url=url, title="Docs", text="verified browser page", status_code=200, final_url=url)

            def interact(self, **kwargs):
                raise AssertionError("interact not expected in browse test")

        def _fake_dns(host: str) -> list[str]:
            if host == "docs.example.com":
                return ["93.184.216.34"]
            if host == "127.0.0.1":
                return ["127.0.0.1"]
            return ["169.254.169.254"]

        register_browser_tools(
            registry,
            backend=_StubBrowser(),
            allowed_domains=("docs.example.com",),
            allow_loopback=False,
            dns_resolver=_fake_dns,
        )
        ex_strict = ToolExecutor(registry, ActionPolicyEngine(dns_resolver=_fake_dns), blob_store=blobs)
        ex_loopback = ToolExecutor(
            registry,
            ActionPolicyEngine(allow_loopback_egress=True, dns_resolver=_fake_dns),
            blob_store=blobs,
        )
        constraints = MissionConstraints(
            allowed_tools=("web_fetch", "browser_browse"),
            allowed_egress_domains=("127.0.0.1", "docs.example.com"),
            allowed_egress_methods=("GET",),
        )

        # Default strict policy blocks loopback SSRF even on allowlisted domain.
        assert not ex_strict.execute(ToolCall(call_id="w0", tool_name="web_fetch", arguments={"url": f"http://127.0.0.1:{port}/hello"}), constraints=constraints).ok

        ok_web = ex_loopback.execute(ToolCall(call_id="w1", tool_name="web_fetch", arguments={"url": f"http://127.0.0.1:{port}/hello"}), constraints=constraints)
        assert ok_web.ok and "hello from local web" in ok_web.output and ok_web.tainted is True

        ssrf_web = ex_loopback.execute(ToolCall(call_id="w2", tool_name="web_fetch", arguments={"url": "http://169.254.169.254/latest/meta-data/"}), constraints=constraints)
        assert not ssrf_web.ok

        ok_br = ex_strict.execute(ToolCall(call_id="b1", tool_name="browser_browse", arguments={"url": "https://docs.example.com/guide"}), constraints=constraints)
        assert ok_br.ok and "verified browser page" in ok_br.output and ok_br.tainted is True

        ssrf_br = ex_strict.execute(ToolCall(call_id="b2", tool_name="browser_browse", arguments={"url": "http://127.0.0.1/admin"}), constraints=constraints)
        assert not ssrf_br.ok
    finally:
        server.shutdown()
        server.server_close()
