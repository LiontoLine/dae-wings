"""Phase 1 verification: ToolRegistry schema validation, truncation, and stdio/HTTP MCP clients."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.mcp_client import (
    HttpMcpTransport,
    McpClient,
    McpError,
    StdioMcpTransport,
    register_mcp_tools,
)
from daedalus.harness.tools.registry import (
    SchemaValidationError,
    ToolExecutor,
    ToolRegistry,
    validate_arguments,
)
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore

_MOCK_STDIO_MCP_SERVER = r"""
import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock"}}}
    elif method == "tools/list":
        # Emit two notifications AND the response in a single write burst to prove
        # StdioMcpTransport never deadlocks select() on buffered multi-line pipe reads.
        n1 = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"pct": 25}})
        n2 = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"pct": 50}})
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo a string",
                        "inputSchema": {
                            "type": "object",
                            "required": ["text"],
                            "properties": {"text": {"type": "string", "minLength": 1}},
                            "additionalProperties": False,
                        },
                    },
                    {
                        "name": "create_ticket",
                        "description": "Create an external issue ticket",
                        "inputSchema": {
                            "type": "object",
                            "required": ["title"],
                            "properties": {"title": {"type": "string"}},
                            "additionalProperties": False,
                        },
                    },
                ]
            },
        }
        sys.stdout.write(n1 + "\n" + n2 + "\n" + json.dumps(resp) + "\n")
        sys.stdout.flush()
        continue
    elif method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ECHO:" + args["text"]}]}}
        elif name == "create_ticket":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "TICKET:" + args["title"]}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown tool"}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown method"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def test_schema_validation_rejects_bad_types_booleans_as_ints_and_extra_keys() -> None:
    schema = {
        "type": "object",
        "required": ["name", "count"],
        "properties": {
            "name": {"type": "string", "minLength": 2, "enum": ["alpha", "beta"]},
            "count": {"type": "integer", "minimum": 1, "maximum": 10},
        },
        "additionalProperties": False,
    }
    validate_arguments(schema, {"name": "alpha", "count": 5})

    for bad in (
        {"name": "alpha"},  # missing count
        {"name": "alpha", "count": True},  # bool is NOT integer
        {"name": "gamma", "count": 5},  # enum mismatch
        {"name": "alpha", "count": 11},  # > maximum
        {"name": "alpha", "count": 5, "extra": 1},  # unexpected field
    ):
        with pytest.raises(SchemaValidationError):
            validate_arguments(schema, bad)


def test_executor_redacts_secrets_deduplicates_and_truncates_large_output(tmp_path: Path) -> None:
    registry = ToolRegistry()
    spec = ToolSpec(
        name="big_reader",
        description="Returns large text containing a synthetic secret",
        risk_level=ActionRiskLevel.READ_ONLY,
        max_output_chars=120,
    )
    raw = "prefix sk-abcdefghijklmnopqrstuvwxyz012345 " + ("line of data\n" * 60)
    registry.register(spec, lambda _args: ToolResult(call_id="", tool_name="big_reader", ok=True, output=raw))

    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    executor = ToolExecutor(registry, ActionPolicyEngine(), blob_store=blobs)
    res = executor.execute(
        ToolCall(call_id="c1", tool_name="big_reader", arguments={}),
        constraints=MissionConstraints(allowed_tools=("big_reader",)),
    )
    assert res.ok and res.truncated and res.blob_sha256
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in res.output
    full_blob = blobs.get_text(res.blob_sha256)
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in full_blob
    assert len(full_blob) > 500


def test_stdio_mcp_client_discovers_calls_taints_and_gates_writes(tmp_path: Path) -> None:
    """Real stdio MCP server: read-only echo succeeds tainted; write tool parks in outbox for approval."""
    server_script = tmp_path / "mock_mcp.py"
    server_script.write_text(_MOCK_STDIO_MCP_SERVER, encoding="utf-8")

    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    registry = ToolRegistry()
    transport = StdioMcpTransport([sys.executable, "-u", str(server_script)], timeout_sec=10.0)
    with EventStore(tmp_path / "events.db") as store, McpClient(transport) as client:
        names = register_mcp_tools(
            registry,
            client,
            server_name="demo",
            default_risk=ActionRiskLevel.EXTERNAL_MUTATING,
            risk_overrides={"echo": ActionRiskLevel.READ_ONLY},
            tainted_output=True,
        )
        assert sorted(names) == ["mcp.demo.create_ticket", "mcp.demo.echo"]

        outbox = ToolOutbox(store, blobs)
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("mcp.demo.echo", "mcp.demo.create_ticket"),
            auto_approve_external_writes=False,
        )

        # L0 MCP tool runs and returns wrapped tainted output.
        r1 = executor.execute(
            ToolCall(call_id="m1", tool_name="mcp.demo.echo", arguments={"text": "hello"}),
            constraints=constraints,
            mission_id="mis1",
            session_id="ses1",
            turn=1,
        )
        assert r1.ok and r1.tainted
        assert "ECHO:hello" in r1.output
        assert "[UNTRUSTED_EXTERNAL_DATA" in r1.output

        # Invalid MCP arguments are rejected by strict schema before touching server.
        r_bad = executor.execute(
            ToolCall(call_id="m-bad", tool_name="mcp.demo.echo", arguments={"wrong": 1}),
            constraints=constraints,
            mission_id="mis1",
            session_id="ses1",
            turn=2,
        )
        assert not r_bad.ok and "invalid_arguments" in r_bad.error

        # L2 MCP write tool parks for human approval, then runs once approved.
        call_ticket = ToolCall(
            call_id="m2",
            tool_name="mcp.demo.create_ticket",
            arguments={"title": "Fix bug"},
            idempotency_key="mcp-ticket-1",
        )
        r_parked = executor.execute(
            call_ticket,
            constraints=constraints,
            mission_id="mis1",
            session_id="ses1",
            turn=3,
            session_tainted=True,
        )
        assert not r_parked.ok and r_parked.error.startswith("approval_required:")
        outbox_id = str(r_parked.extra["outbox_id"])
        outbox.approve_and_claim(outbox_id, approval_id="ap-mcp-1", expected_args_digest=call_ticket.args_digest())
        r_done = executor.execute(
            call_ticket,
            constraints=constraints,
            mission_id="mis1",
            session_id="ses1",
            turn=3,
            session_tainted=True,
            approved_outbox_id=outbox_id,
        )
        assert r_done.ok and "TICKET:Fix bug" in r_done.output


def test_http_mcp_transport_enforces_egress_and_calls_loopback_server() -> None:
    """HttpMcpTransport refuses non-allowlisted endpoints and succeeds on allowlisted loopback."""
    with pytest.raises(McpError, match="egress policy"):
        HttpMcpTransport("https://evil.example.com/mcp", allowed_domains=("allowed.example.com",))

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            rid = body.get("id")
            method = body.get("method")
            if method == "initialize":
                result = {"protocolVersion": "2024-11-05"}
            elif method == "tools/list":
                result = {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]}
            else:
                result = {"content": [{"type": "text", "text": "PONG"}]}
            encoded = json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        transport = HttpMcpTransport(
            f"http://127.0.0.1:{port}/mcp",
            allowed_domains=("127.0.0.1",),
            allow_loopback=True,
        )
        with McpClient(transport) as client:
            tools = client.list_tools()
            assert [t["name"] for t in tools] == ["ping"]
            res = client.call_tool("ping", {})
            assert res["content"][0]["text"] == "PONG"
    finally:
        server.shutdown()
        server.server_close()
