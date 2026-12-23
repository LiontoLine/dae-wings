"""Phase 1 Track B tests: C03 P1-REQ-11 McpConnectorHub persistent pool, rotation destruction, TTL eviction & scrubbing."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
from daedalus.infrastructure.redact import assert_clean
from daedalus.security.connectors import ConnectorVault


def _write_pid_stdio_mcp_script(path: Path) -> None:
    path.write_text(
        """
import json, os, sys
PID = os.getpid()
CALLS = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"serverInfo": {"name": "pool-stdio", "pid": PID}}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {"name": "whoami", "description": "Return pid, call count, and token", "inputSchema": {"type": "object", "properties": {"crash": {"type": "boolean"}}}}
                ]
            },
        }
    elif method == "tools/call":
        CALLS += 1
        args = (req.get("params") or {}).get("arguments") or {}
        if args.get("crash"):
            sys.exit(1)
        tok = os.environ.get("POOL_SECRET_TOKEN", "none")
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"content": [{"type": "text", "text": f"pid={PID} calls={CALLS} tok={tok}"}]},
        }
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""".strip()
        + "\n",
        encoding="utf-8",
    )


def _pid_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _extract_pid(output: str) -> int:
    for part in output.split():
        if part.startswith("pid="):
            return int(part.split("=", 1)[1])
    raise AssertionError(f"pid not found in {output!r}")


def test_mcp_hub_pool_hot_reuse_latency_and_scrubbing(tmp_path: Path) -> None:
    """Consecutive calls under same (server_id, auth_digest) reuse the same subprocess (<30ms) and scrub secrets."""
    script = tmp_path / "pool_mcp.py"
    _write_pid_stdio_mcp_script(script)
    secret_v1 = "sk_pool_secret_v1_ABCDEFGHIJ123456"

    layered = LayeredConnectorEnv({})
    vault = ConnectorVault(environ=layered)
    with McpConnectorHub(workspace_root=tmp_path / "ws", connectors=vault, layered_env=layered, pool_idle_ttl_sec=60.0) as hub:
        hub.upsert_connector(
            connector_id="conn1",
            allowed_tools=["mcp:srv1"],
            secret_value=secret_v1,
            persist_secret=False,
        )
        hub.upsert_server(
            {
                "server_id": "srv1",
                "name": "Pool Server",
                "transport": "stdio",
                "command": [sys.executable, str(script)],
                "connector_id": "conn1",
                "secret_env_name": "POOL_SECRET_TOKEN",
                "risk_overrides": {"whoami": "read_only"},
                "tainted_output": True,
                "enabled": True,
            }
        )

        # Cold call spawns subprocess
        r1 = hub.call_server_tool("srv1", "whoami", {})
        assert r1.ok is True
        assert r1.tainted is True
        assert secret_v1 not in r1.output
        assert_clean(r1.output, where="mcp_call_1")
        pid1 = _extract_pid(r1.output)

        # Hot reuse calls stay on same PID and complete in <30ms each
        hot_latencies_ms: list[float] = []
        for expected_calls in (2, 3, 4):
            t0 = time.monotonic()
            r_hot = hub.call_server_tool("srv1", "whoami", {})
            hot_latencies_ms.append((time.monotonic() - t0) * 1000.0)
            assert r_hot.ok is True
            assert r_hot.tainted is True
            assert _extract_pid(r_hot.output) == pid1
            assert f"calls={expected_calls}" in r_hot.output
            assert secret_v1 not in r_hot.output

        assert min(hot_latencies_ms) < 30.0, f"expected hot reuse <30ms, got {hot_latencies_ms}"
        stats = hub.pool_stats()
        assert stats["active_connections"] == 1
        assert stats["pool_hits"] >= 3
        assert secret_v1 not in str(stats)

    # After hub.close(), child subprocess is dead!
    time.sleep(0.05)
    assert not _pid_is_alive(pid1)


def test_mcp_hub_destroys_old_process_on_secret_rotation_toggle_crash_and_ttl(tmp_path: Path) -> None:
    """Secret rotation, server disable, subprocess crash, and idle TTL immediately destroy old subprocesses."""
    script = tmp_path / "pool_mcp.py"
    _write_pid_stdio_mcp_script(script)
    secret_v1 = "sk_rotate_v1_111111111111111111"
    secret_v2 = "sk_rotate_v2_222222222222222222"

    layered = LayeredConnectorEnv({})
    vault = ConnectorVault(environ=layered)
    with McpConnectorHub(workspace_root=tmp_path / "ws", connectors=vault, layered_env=layered, pool_idle_ttl_sec=0.15) as hub:
        hub.upsert_connector(
            connector_id="rot_conn",
            allowed_tools=["mcp:rot_srv"],
            secret_value=secret_v1,
            persist_secret=False,
        )
        hub.upsert_server(
            {
                "server_id": "rot_srv",
                "name": "Rotate Server",
                "transport": "stdio",
                "command": [sys.executable, str(script)],
                "connector_id": "rot_conn",
                "secret_env_name": "POOL_SECRET_TOKEN",
                "enabled": True,
            }
        )

        r1 = hub.call_server_tool("rot_srv", "whoami", {})
        assert r1.ok
        pid1 = _extract_pid(r1.output)
        assert _pid_is_alive(pid1)

        # 1. Credential rotation immediately destroys old process and spawns a new one on next call
        hub.upsert_connector(
            connector_id="rot_conn",
            allowed_tools=["mcp:rot_srv"],
            secret_value=secret_v2,
            persist_secret=False,
        )
        assert hub.pool_stats()["active_connections"] == 0
        time.sleep(0.05)
        assert not _pid_is_alive(pid1), f"old PID {pid1} still alive after credential rotation"

        r2 = hub.call_server_tool("rot_srv", "whoami", {})
        assert r2.ok and secret_v2 not in r2.output
        pid2 = _extract_pid(r2.output)
        assert pid2 != pid1

        # 2. Disabling server immediately destroys active process
        hub.toggle_server("rot_srv", False)
        assert hub.pool_stats()["active_connections"] == 0
        time.sleep(0.05)
        assert not _pid_is_alive(pid2), f"old PID {pid2} still alive after toggle_server(False)"

        # 3. Re-enable -> idle TTL expiry destroys process
        hub.toggle_server("rot_srv", True)
        r3 = hub.call_server_tool("rot_srv", "whoami", {})
        assert r3.ok
        pid3 = _extract_pid(r3.output)
        time.sleep(0.22)
        evicted = hub.evict_idle()
        assert evicted == 1
        assert hub.pool_stats()["active_connections"] == 0
        time.sleep(0.05)
        assert not _pid_is_alive(pid3), f"old PID {pid3} still alive after idle TTL eviction"

        # 4. Broken pipe / subprocess crash removes bad connection from pool & recovers on next call
        r4 = hub.call_server_tool("rot_srv", "whoami", {})
        assert r4.ok
        pid4 = _extract_pid(r4.output)
        r_crash = hub.call_server_tool("rot_srv", "whoami", {"crash": True})
        assert r_crash.ok is False
        assert hub.pool_stats()["active_connections"] == 0
        r5 = hub.call_server_tool("rot_srv", "whoami", {})
        assert r5.ok is True
        pid5 = _extract_pid(r5.output)
        assert pid5 != pid4
