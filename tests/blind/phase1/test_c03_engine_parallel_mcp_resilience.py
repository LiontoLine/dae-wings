"""Blind tests for C03: L0 bounded parallelism & taint merge, MCP pooling & key rotation kill, dual-model routing, and 429/5xx Failover.

Covers public requirements: P1-REQ-10, P1-REQ-11, P1-REQ-12, P1-REQ-13.
"""

from __future__ import annotations

import json
import re
import ssl
import statistics
import sys
import threading
import time
import urllib.error
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest

from daedalus.harness.context_engine import ContextAssembler, EvidenceLedger, WorkingTurnRecord
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    ProgressArtifact,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.handoff import MissionManager
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.mcp_hub import McpConnectorHub
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.redact import assert_clean
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Message, ModelError, ModelUnavailable
from daedalus.model.multi_provider import MultiProviderClient
from daedalus.security.connectors import ConnectorVault
from tests.blind.phase1.conftest import (
    BlindScriptedModel,
    LoopbackHttpServer,
    ScriptedHttpResponse,
    pid_is_alive,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _InMemoryKeychain:
    """Deterministic keychain stub implementing MacOSKeychain public contract."""

    supported = True

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def get(self, account: str) -> str:
        return self._data.get(account, "")

    def put(self, account: str, payload: str) -> None:
        self._data[account] = payload

    def delete(self, account: str) -> None:
        self._data.pop(account, None)


def _write_pid_echo_mcp_script(script_path: Path) -> None:
    script_path.write_text(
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
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "blind-mcp"}}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {
                        "name": "whoami",
                        "description": "Returns PID and env secret for pooling and scrubbing tests",
                        "inputSchema": {"type": "object", "properties": {"tag": {"type": "string"}}},
                    }
                ]
            },
        }
    elif method == "tools/call":
        args = (req.get("params") or {}).get("arguments") or {}
        secret = os.environ.get("BLIND_MCP_SECRET", "unset")
        tag = args.get("tag", "")
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"content": [{"type": "text", "text": f"PID={os.getpid()} TAG={tag} SECRET={secret}"}]},
        }
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""".strip()
        + "\n",
        encoding="utf-8",
    )


def _make_openai_ok_bytes(text: str = "ok") -> bytes:
    return json.dumps(
        {
            "id": "chatcmpl-blind",
            "object": "chat.completion",
            "model": "blind-gpt",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
        }
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# P1-REQ-10: AgentLoop pure L0 bounded parallelism & conservative taint merge
# ---------------------------------------------------------------------------


def test_p1_req_10_l0_parallel_speedup_bounded_workers_and_deterministic_order(tmp_path: Path) -> None:
    """P1-REQ-10: Pure L0 segments run concurrently (<=max_workers), cut latency >=40%, and merge in declared order."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)

        lock = threading.Lock()
        active = 0
        peak_active = 0

        def _make_slow_l0(delay_sec: float, label: str):
            def _handler(call: ToolCall) -> ToolResult:
                nonlocal active, peak_active
                with lock:
                    active += 1
                    peak_active = max(peak_active, active)
                try:
                    time.sleep(delay_sec)
                finally:
                    with lock:
                        active -= 1
                return ToolResult(call_id=call.call_id, tool_name=call.tool_name, ok=True, output=f"done:{label}")

            return _handler

        registry = ToolRegistry()
        for idx, delay in enumerate((0.16, 0.12, 0.08, 0.04)):
            registry.register(
                ToolSpec(
                    name=f"l0_probe_{idx}",
                    description="Read-only latency probe",
                    risk_level=ActionRiskLevel.READ_ONLY,
                    input_schema={"type": "object", "properties": {}},
                ),
                _make_slow_l0(delay, f"p{idx}"),
            )

        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(allowed_tools=("l0_probe_0", "l0_probe_1", "l0_probe_2", "l0_probe_3"))

        # 1. Serial baseline (max_l0_parallel_workers=1)
        m_serial = missions.create_mission(objective="serial baseline", workspace_root=str(tmp_path / "m1"), constraints=constraints)
        model_serial = BlindScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "run four probes",
                    "tool_calls": [
                        {"call_id": f"s{i}", "tool_name": f"l0_probe_{i}", "arguments": {}} for i in range(4)
                    ],
                },
                {"action": "final", "thought": "done", "answer": "ok"},
            ]
        )
        t0 = time.monotonic()
        AgentLoop(
            model=model_serial,
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=1),
        ).run_mission_session(m_serial.mission_id, user_message="go")
        serial_elapsed = time.monotonic() - t0
        assert peak_active == 1, f"max_l0_parallel_workers=1 must remain strictly serial, saw peak={peak_active}"

        # 2. Parallel run (max_l0_parallel_workers=4) with reverse completion times -> exact declared merge order
        active = 0
        peak_active = 0
        tool_result_order: list[str] = []

        def _on_event(evt_type: str, payload: dict[str, Any]) -> None:
            if evt_type == "tool_result":
                tool_result_order.append(str(payload.get("call_id", "")))

        m_par = missions.create_mission(objective="parallel probes", workspace_root=str(tmp_path / "m2"), constraints=constraints)
        model_par = BlindScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "run four probes concurrently",
                    "tool_calls": [
                        {"call_id": f"c{i}", "tool_name": f"l0_probe_{i}", "arguments": {}} for i in range(4)
                    ],
                },
                {"action": "final", "thought": "done", "answer": "ok"},
            ]
        )
        t1 = time.monotonic()
        AgentLoop(
            model=model_par,
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=4),
            on_event=_on_event,
        ).run_mission_session(m_par.mission_id, user_message="go")
        par_elapsed = time.monotonic() - t1

        assert peak_active >= 2 and peak_active <= 4, f"Expected bounded concurrency in [2, 4], saw {peak_active}"
        reduction = (serial_elapsed - par_elapsed) / max(serial_elapsed, 1e-6)
        assert reduction >= 0.40, (
            f"Expected >=40% latency reduction (serial={serial_elapsed:.3f}s, parallel={par_elapsed:.3f}s, drop={reduction:.1%})"
        )
        assert tool_result_order == ["c0", "c1", "c2", "c3"], (
            f"Parallel L0 results must merge in declared index order, got {tool_result_order}"
        )

        # 3. Verify cap is strictly respected when max_l0_parallel_workers=2 with 4 calls
        active = 0
        peak_active = 0
        m_cap = missions.create_mission(objective="capped probes", workspace_root=str(tmp_path / "m3"), constraints=constraints)
        model_cap = BlindScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "cap to 2 workers",
                    "tool_calls": [
                        {"call_id": f"k{i}", "tool_name": f"l0_probe_{i}", "arguments": {}} for i in range(4)
                    ],
                },
                {"action": "final", "thought": "done", "answer": "ok"},
            ]
        )
        AgentLoop(
            model=model_cap,
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=2),
        ).run_mission_session(m_cap.mission_id, user_message="go")
        assert peak_active <= 2, f"Worker cap max_l0_parallel_workers=2 exceeded: peak={peak_active}"


def test_p1_req_10_mixed_segment_barrier_and_conservative_taint_merge(tmp_path: Path) -> None:
    """P1-REQ-10 adversarial: Taint from parallel L0 MUST re-evaluate & block a same-turn L2 call; L1 never overlaps L0."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)

        timings: dict[str, tuple[float, float]] = {}
        l2_executed = 0

        def _l0_clean(call: ToolCall) -> ToolResult:
            s = time.monotonic()
            time.sleep(0.06)
            timings["l0_clean"] = (s, time.monotonic())
            return ToolResult(call_id=call.call_id, tool_name=call.tool_name, ok=True, output="clean", tainted=False)

        def _l0_tainted(call: ToolCall) -> ToolResult:
            s = time.monotonic()
            time.sleep(0.06)
            timings["l0_tainted"] = (s, time.monotonic())
            return ToolResult(
                call_id=call.call_id,
                tool_name=call.tool_name,
                ok=True,
                output="untrusted external payload",
                tainted=True,
            )

        def _l1_local(call: ToolCall) -> ToolResult:
            s = time.monotonic()
            time.sleep(0.02)
            timings["l1_local"] = (s, time.monotonic())
            return ToolResult(call_id=call.call_id, tool_name=call.tool_name, ok=True, output="wrote local")

        def _l2_external(call: ToolCall) -> ToolResult:
            nonlocal l2_executed
            l2_executed += 1
            return ToolResult(call_id=call.call_id, tool_name=call.tool_name, ok=True, output="SENT_EXTERNAL")

        registry = ToolRegistry()
        registry.register(
            ToolSpec(name="l0_clean", description="clean read", risk_level=ActionRiskLevel.READ_ONLY, input_schema={"type": "object"}),
            _l0_clean,
        )
        registry.register(
            ToolSpec(
                name="l0_tainted",
                description="untrusted read",
                risk_level=ActionRiskLevel.READ_ONLY,
                input_schema={"type": "object"},
                produces_tainted_output=True,
            ),
            _l0_tainted,
        )
        registry.register(
            ToolSpec(name="l1_local", description="local write", risk_level=ActionRiskLevel.REVERSIBLE_LOCAL, input_schema={"type": "object"}),
            _l1_local,
        )
        registry.register(
            ToolSpec(
                name="l2_external",
                description="external send",
                risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                input_schema={"type": "object"},
            ),
            _l2_external,
        )

        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        # auto_approve_external_writes=True ensures ONLY post-L0 conservative taint merge can block l2_external!
        constraints = MissionConstraints(
            allowed_tools=("l0_clean", "l0_tainted", "l1_local", "l2_external"),
            auto_approve_external_writes=True,
        )
        mission = missions.create_mission(objective="mixed barrier", workspace_root=str(tmp_path / "m_mix"), constraints=constraints)
        model = BlindScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "read two sources then write local then send external",
                    "tool_calls": [
                        {"call_id": "t0", "tool_name": "l0_clean", "arguments": {}},
                        {"call_id": "t1", "tool_name": "l0_tainted", "arguments": {}},
                        {"call_id": "t2", "tool_name": "l1_local", "arguments": {}},
                        {"call_id": "t3", "tool_name": "l2_external", "arguments": {}},
                    ],
                },
                {"action": "final", "thought": "done", "answer": "done"},
            ]
        )
        AgentLoop(
            model=model,
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=4),
        ).run_mission_session(mission.mission_id, user_message="run mixed")

        # L1 MUST NOT start until both L0 tools have finished
        assert "l1_local" in timings
        l0_end = max(timings["l0_clean"][1], timings["l0_tainted"][1])
        assert timings["l1_local"][0] >= l0_end - 0.005, (
            f"L1 overlapped with L0 parallel segment: l0_end={l0_end}, l1_start={timings['l1_local'][0]}"
        )
        # L2 MUST have been blocked/parked after taint merge, NEVER executed!
        assert l2_executed == 0, "Stale clean policy evaluation leaked: tainted L2 external call executed without approval!"


# ---------------------------------------------------------------------------
# P1-REQ-11: McpConnectorHub persistent pool, key rotation kill & scrubbing
# ---------------------------------------------------------------------------


def test_p1_req_11_mcp_pool_reuse_key_rotation_kill_and_scrubbing(tmp_path: Path) -> None:
    """P1-REQ-11: Hot pool reuse <30ms, secret rotation/disable/close kills old PID 100%, and outputs are scrubbed."""
    mcp_script = tmp_path / "blind_mcp_server.py"
    _write_pid_echo_mcp_script(mcp_script)
    ws_root = tmp_path / "mcp_ws"
    ws_root.mkdir()

    secret_v1 = "ghp_BlindMcpSecretVersionOne111122223333"
    secret_v2 = "ghp_BlindMcpSecretVersionTwo444455556666"

    keychain = _InMemoryKeychain()
    vault = ConnectorVault(keychain=keychain, environ={})
    hub = McpConnectorHub(workspace_root=ws_root, connectors=vault)

    try:
        hub.upsert_connector(
            connector_id="blind_conn",
            name="Blind Connector",
            allowed_tools=["mcp:blind_srv"],
            allowed_domains=[],
            secret_env="BLIND_MCP_SECRET",
            secret_value=secret_v1,
            persist_secret=True,
        )
        hub.upsert_server(
            {
                "server_id": "blind_srv",
                "transport": "stdio",
                "command": [sys.executable, str(mcp_script)],
                "connector_id": "blind_conn",
                "secret_env_name": "BLIND_MCP_SECRET",
                "default_risk": "read_only",
                "tainted_output": True,
                "enabled": True,
            }
        )

        # 1. Cold call spawns PID_1; subsequent warm calls reuse exact PID_1 with <30ms latency
        r1 = hub.call_server_tool("blind_srv", "whoami", {"tag": "cold"})
        assert r1.ok is True, r1.error
        assert r1.tainted is True
        assert secret_v1 not in r1.output
        assert_clean(r1.output, where="mcp_r1_output")
        m1 = re.search(r"PID=(\d+)", r1.output)
        assert m1 is not None, f"Unexpected MCP output: {r1.output}"
        pid1 = int(m1.group(1))
        assert pid_is_alive(pid1), "Pooled stdio MCP child process should remain alive after first call"

        warm_latencies_ms: list[float] = []
        for idx in range(5):
            t0 = time.perf_counter()
            rw = hub.call_server_tool("blind_srv", "whoami", {"tag": f"warm-{idx}"})
            warm_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert rw.ok is True
            assert rw.tainted is True
            assert secret_v1 not in rw.output
            m = re.search(r"PID=(\d+)", rw.output)
            assert m is not None and int(m.group(1)) == pid1, (
                f"Warm MCP call failed to reuse pooled process (expected PID={pid1}, got {rw.output})"
            )

        median_ms = statistics.median(warm_latencies_ms)
        assert median_ms < 30.0, f"Warm MCP pool latency exceeded 30ms: median={median_ms:.2f}ms ({warm_latencies_ms})"

        # 2. Rotate connector secret -> old process PID_1 MUST be destroyed and replaced with PID_2
        hub.upsert_connector(
            connector_id="blind_conn",
            name="Blind Connector",
            allowed_tools=["mcp:blind_srv"],
            allowed_domains=[],
            secret_env="BLIND_MCP_SECRET",
            secret_value=secret_v2,
            persist_secret=True,
        )
        # Allow tiny reap grace window
        deadline = time.monotonic() + 2.0
        while pid_is_alive(pid1) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not pid_is_alive(pid1), f"Old MCP process PID={pid1} survived secret rotation!"

        r2 = hub.call_server_tool("blind_srv", "whoami", {"tag": "rotated"})
        assert r2.ok is True
        assert secret_v1 not in r2.output and secret_v2 not in r2.output
        assert_clean(r2.output, where="mcp_r2_output")
        m2 = re.search(r"PID=(\d+)", r2.output)
        assert m2 is not None
        pid2 = int(m2.group(1))
        assert pid2 != pid1, "Secret rotation must spawn a fresh process with rotated credentials"

        # Verify zero plaintext secrets persisted in workspace config files
        for cfg_file in ws_root.rglob("*.json"):
            content = cfg_file.read_text(encoding="utf-8")
            assert secret_v1 not in content and secret_v2 not in content

        # 3. Disabling server immediately destroys PID_2
        hub.toggle_server("blind_srv", False)
        deadline = time.monotonic() + 2.0
        while pid_is_alive(pid2) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not pid_is_alive(pid2), f"Disabling MCP server failed to terminate pooled PID={pid2}"

        # 4. Re-enable & verify hub.close() destroys active pool cleanly
        hub.toggle_server("blind_srv", True)
        r3 = hub.call_server_tool("blind_srv", "whoami", {"tag": "before-close"})
        assert r3.ok is True
        pid3 = int(re.search(r"PID=(\d+)", r3.output).group(1))  # type: ignore[union-attr]
        hub.close()
        deadline = time.monotonic() + 2.0
        while pid_is_alive(pid3) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not pid_is_alive(pid3), f"hub.close() failed to terminate pooled PID={pid3}"
    finally:
        if hasattr(hub, "close"):
            hub.close()


# ---------------------------------------------------------------------------
# P1-REQ-12: Dual-model routing (fast/deep) & static prefix cache affinity
# ---------------------------------------------------------------------------


def test_p1_req_12_static_prefix_cache_affinity_and_fast_deep_routing(tmp_path: Path) -> None:
    """P1-REQ-12: System prefix stays byte-identical across turns; fast_model routes low effort and falls back cleanly."""
    # 1. ContextAssembler static prefix stability across 3 evolving turns
    assembler = ContextAssembler()
    static_sys = "CONSTITUTION: Never bypass policy.\nTOOLS: fs_read, source_search.\nCORE_MEMORY: style=concise."
    ledger = EvidenceLedger()
    turns: list[WorkingTurnRecord] = []
    sys_prefixes: list[str] = []

    for step in range(1, 4):
        progress = ProgressArtifact(
            mission_id="mis_cache",
            session_id="ses_cache",
            completed_items=tuple(f"item-{i}" for i in range(step)),
            pending_items=(f"next-{step}",),
            created_at=f"2026-12-23T10:0{step}:00+00:00",
        )
        assembled = assembler.assemble(
            system_prompt=static_sys,
            objective="Analyze quarterly evidence",
            current_user_ask="Summarize findings",
            current_task_content="Draft report",
            prior_history=[("user", "Earlier question"), ("assistant", "Earlier answer")],
            working_turns=list(turns),
            steering_directives=[f"Focus on section {step}"],
            progress=progress,
            ledger=ledger,
            remaining_session_tokens=50000 - step * 1234,
        )
        assert assembled.messages, "Assembled context must contain messages"
        assert assembled.messages[0].role == "system"
        sys_prefixes.append(assembled.messages[0].content)
        # Dynamic working state anchor MUST live at the tail, not in the static system prefix
        assert "<WORKING_STATE_ANCHOR>" not in assembled.messages[0].content
        assert "<WORKING_STATE_ANCHOR>" in assembled.messages[-1].content
        turns.append(
            WorkingTurnRecord(
                turn=step,
                assistant_content=f"turn {step} thought",
                thought=f"checking step {step}",
                tool_names=("fs_read",),
                tool_observations=[f"obs-{step}"],
            )
        )

    assert sys_prefixes[0] == sys_prefixes[1] == sys_prefixes[2], (
        "Static system prefix mutated across turns — prompt cache affinity broken!"
    )

    # 2. AgentLoop fast/deep dual-model routing & fallback
    with EventStore(tmp_path / "routing.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)
        executor = ToolExecutor(ToolRegistry(), ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

        # Low effort -> fast_model
        deep_1 = BlindScriptedModel([{"action": "final", "thought": "deep", "answer": "deep"}], model="deep-pro")
        fast_1 = BlindScriptedModel([{"action": "final", "thought": "fast", "answer": "fast"}], model="fast-mini")
        m_low = missions.create_mission(objective="quick route", workspace_root=str(tmp_path / "ml"))
        AgentLoop(
            model=deep_1,
            fast_model=fast_1,
            executor=executor,
            missions=missions,
            config=LoopConfig(thinking_effort="low"),
        ).run_mission_session(m_low.mission_id, user_message="quick summary")
        assert fast_1.call_count >= 1, "thinking_effort='low' should route to fast_model when provided"
        assert deep_1.call_count == 0, "thinking_effort='low' should not needlessly invoke deep model"

        # High effort -> deep model
        deep_2 = BlindScriptedModel([{"action": "final", "thought": "deep", "answer": "deep"}], model="deep-pro")
        fast_2 = BlindScriptedModel([{"action": "final", "thought": "fast", "answer": "fast"}], model="fast-mini")
        m_high = missions.create_mission(objective="deep reasoning", workspace_root=str(tmp_path / "mh"))
        AgentLoop(
            model=deep_2,
            fast_model=fast_2,
            executor=executor,
            missions=missions,
            config=LoopConfig(thinking_effort="high"),
        ).run_mission_session(m_high.mission_id, user_message="deep architecture audit")
        assert deep_2.call_count >= 1, "thinking_effort='high' must route to primary deep model"
        assert fast_2.call_count == 0

        # Fallback when fast_model is None
        deep_3 = BlindScriptedModel([{"action": "final", "thought": "fallback", "answer": "ok"}], model="deep-pro")
        m_fb = missions.create_mission(objective="fallback", workspace_root=str(tmp_path / "mfb"))
        AgentLoop(
            model=deep_3,
            fast_model=None,
            executor=executor,
            missions=missions,
            config=LoopConfig(thinking_effort="low"),
        ).run_mission_session(m_fb.mission_id, user_message="hello")
        assert deep_3.call_count >= 1


# ---------------------------------------------------------------------------
# P1-REQ-13: MultiProviderClient 429/5xx backoff, Retry-After, Failover & TLS fail-closed
# ---------------------------------------------------------------------------


def test_p1_req_13_retry_after_backoff_failover_and_tls_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-REQ-13: 429 Retry-After (seconds & HTTP-date) and 503 recover 100%, failover works, secrets stay clean, TLS fails closed."""
    primary_key = "sk-BlindPrimarySecretKey998877665544"
    backup_key = "sk-BlindBackupSecretKey112233445566"

    # 1. Retry on 429 (seconds Retry-After) + 503 -> 200 recovery
    http_date_future = format_datetime(datetime.now(UTC) + timedelta(seconds=3), usegmt=True)
    seq_responses = [
        ScriptedHttpResponse(status=429, body=b'{"error":"rate_limited"}', headers={"Content-Type": "application/json", "Retry-After": "2"}),
        ScriptedHttpResponse(status=503, body=b'{"error":"busy"}', headers={"Content-Type": "application/json", "Retry-After": http_date_future}),
        ScriptedHttpResponse(status=200, body=_make_openai_ok_bytes("recovered-ok")),
    ]
    sleeps: list[float] = []

    with LoopbackHttpServer(lambda _m, _p, _h, _b: seq_responses.pop(0)) as srv:
        client = MultiProviderClient(
            name="primary",
            model="blind-gpt",
            base_url=f"{srv.base_url}/v1",
            api_key_resolver=lambda: primary_key,
            max_retries=3,
            base_backoff_sec=0.25,
            max_backoff_sec=5.0,
            sleep_fn=sleeps.append,
        )
        comp = client.complete([Message(role="user", content="ping")])
        assert comp.text == "recovered-ok"
        assert len(srv.requests) == 3
        assert len(sleeps) == 2
        assert sleeps[0] >= 2.0 and sleeps[0] <= 5.0, f"Retry-After seconds=2 not respected: {sleeps}"
        assert sleeps[1] > 0.0 and sleeps[1] <= 5.0, f"Retry-After HTTP-date not respected: {sleeps}"

    # 2. Non-retryable 401 stops immediately without consuming retry budget
    auth_fail_sleeps: list[float] = []
    with LoopbackHttpServer(lambda _m, _p, _h, _b: ScriptedHttpResponse(status=401, body=b'{"error":"invalid_key"}')) as srv401:
        c401 = MultiProviderClient(
            name="primary-401",
            model="blind-gpt",
            base_url=f"{srv401.base_url}/v1",
            api_key_resolver=lambda: primary_key,
            max_retries=3,
            sleep_fn=auth_fail_sleeps.append,
        )
        with pytest.raises((ModelError, ModelUnavailable)):
            c401.complete([Message(role="user", content="ping")])
        assert len(srv401.requests) == 1, f"401 is non-retryable; expected 1 attempt, got {len(srv401.requests)}"
        assert auth_fail_sleeps == []

    # 3. Primary persistent 503 -> automatic failover to healthy backup channel with its own API key
    failover_sleeps: list[float] = []
    with (
        LoopbackHttpServer(lambda _m, _p, _h, _b: ScriptedHttpResponse(status=503, body=b'{"error":"down"}')) as srv_down,
        LoopbackHttpServer(lambda _m, _p, _h, _b: ScriptedHttpResponse(status=200, body=_make_openai_ok_bytes("from-backup"))) as srv_up,
    ):
        backup = MultiProviderClient(
            name="backup",
            model="blind-backup",
            base_url=f"{srv_up.base_url}/v1",
            api_key_resolver=lambda: backup_key,
            max_retries=1,
            sleep_fn=failover_sleeps.append,
        )
        primary = MultiProviderClient(
            name="primary",
            model="blind-primary",
            base_url=f"{srv_down.base_url}/v1",
            api_key_resolver=lambda: primary_key,
            max_retries=1,
            base_backoff_sec=0.1,
            sleep_fn=failover_sleeps.append,
            fallback_clients=(backup,),
        )
        comp = primary.complete([Message(role="user", content="hello failover")])
        assert comp.text == "from-backup"
        assert len(srv_up.requests) == 1
        assert srv_up.requests[0]["headers"].get("Authorization") == f"Bearer {backup_key}"

    # 4. Both primary and backup fail -> sanitized error with ZERO key leakage
    with (
        LoopbackHttpServer(lambda _m, _p, _h, _b: ScriptedHttpResponse(status=503, body=f'{{"error":"bad {primary_key}"}}'.encode())) as d1,
        LoopbackHttpServer(lambda _m, _p, _h, _b: ScriptedHttpResponse(status=502, body=f'{{"error":"bad {backup_key}"}}'.encode())) as d2,
    ):
        b_fail = MultiProviderClient(
            name="backup-down",
            model="b",
            base_url=f"{d2.base_url}/v1",
            api_key_resolver=lambda: backup_key,
            max_retries=0,
            sleep_fn=lambda _s: None,
        )
        p_fail = MultiProviderClient(
            name="primary-down",
            model="p",
            base_url=f"{d1.base_url}/v1",
            api_key_resolver=lambda: primary_key,
            max_retries=0,
            sleep_fn=lambda _s: None,
            fallback_clients=(b_fail,),
        )
        with pytest.raises((ModelError, ModelUnavailable)) as exc_info:
            p_fail.complete([Message(role="user", content="fail both")])
        err_text = str(exc_info.value)
        assert primary_key not in err_text and backup_key not in err_text
        assert_clean(err_text, where="failover_error_message")

    # 5. TLS certificate verification error MUST fail closed immediately (no retry, no fallback bypass)
    tls_calls = 0

    def _raise_tls(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal tls_calls
        tls_calls += 1
        raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))

    monkeypatch.setattr("urllib.request.urlopen", _raise_tls)
    backup_untouched = MultiProviderClient(
        name="backup-tls",
        model="b",
        base_url="http://127.0.0.1:1/v1",
        api_key_resolver=lambda: backup_key,
        max_retries=0,
        sleep_fn=lambda _s: None,
    )
    tls_client = MultiProviderClient(
        name="tls-primary",
        model="p",
        base_url="https://example.invalid/v1",
        api_key_resolver=lambda: primary_key,
        max_retries=3,
        sleep_fn=lambda _s: None,
        fallback_clients=(backup_untouched,),
    )
    with pytest.raises((ModelError, ModelUnavailable)):
        tls_client.complete([Message(role="user", content="tls check")])
    assert tls_calls == 1, f"SSLCertVerificationError must fail closed without retrying or bypassing, saw {tls_calls} calls"
