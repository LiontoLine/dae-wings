"""Phase 1 Track B tests: C03 (L0 parallel fanout, fast/deep routing, static prefix, 429/5xx failover) & C08 (read-only red-team & reversible patches)."""

from __future__ import annotations

import email.utils
import io
import json
import ssl
import threading
import time
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from daedalus.domain.fsm import RunState
from daedalus.errors import BoundaryViolation, ModelError, ModelTimeout, ModelUnavailable
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.handoff import MissionManager
from daedalus.harness.loop import (
    REDTEAM_ALLOWED_TOOLS,
    REDTEAM_HARD_MAX_TOKENS,
    AgentLoop,
    LoopConfig,
    RedTeamPatchConflictError,
    RedTeamRecursionError,
    RedTeamReviewer,
    apply_redteam_patches,
    run_redteam_review,
)
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.filesystem import register_filesystem_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.redact import assert_clean
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.model.multi_provider import MultiProviderClient, parse_retry_after_seconds
from daedalus.model.observed import ObservedClient
from daedalus.model.tls import ModelTLSVerificationError
from daedalus.security.outbound import SecretInPayload
from tests.harness.helpers import ScriptedModel


def _fake_http_response(payload: dict[str, Any]):
    raw = json.dumps(payload).encode("utf-8")

    class _Resp(io.BytesIO):
        status = 200

        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.headers: dict[str, str] = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    return _Resp(raw)


# ---------------------------------------------------------------------------
# P1-REQ-10: Pure L0 bounded parallel fanout + deterministic merge + taint OR
# ---------------------------------------------------------------------------


def test_agent_loop_l0_parallel_fanout_speedup_and_deterministic_order(tmp_path: Path) -> None:
    """4x 100ms L0 tools run concurrently (>=40% speedup) and merge strictly in declared index order."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)

        active_count = 0
        peak_concurrency = 0
        lock = threading.Lock()
        registry = ToolRegistry()

        def _slow_l0(args: dict[str, Any]) -> ToolResult:
            nonlocal active_count, peak_concurrency
            idx = int(args["idx"])
            # Reverse sleep durations so later calls finish first if order wasn't preserved!
            delay = float(args.get("sleep_sec", 0.1))
            with lock:
                active_count += 1
                peak_concurrency = max(peak_concurrency, active_count)
            try:
                time.sleep(delay)
            finally:
                with lock:
                    active_count -= 1
            return ToolResult(call_id="", tool_name="slow_read", ok=True, output=f"result-{idx}")

        registry.register(
            ToolSpec(
                name="slow_read",
                description="Simulated L0 read tool",
                risk_level=ActionRiskLevel.READ_ONLY,
                input_schema={
                    "type": "object",
                    "required": ["idx"],
                    "properties": {"idx": {"type": "integer"}, "sleep_sec": {"type": "number"}},
                },
            ),
            _slow_l0,
        )
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)

        turn_payload = {
            "action": "tool_calls",
            "thought": "fan out 4 L0 reads",
            "tool_calls": [
                {"call_id": "c0", "tool_name": "slow_read", "arguments": {"idx": 0, "sleep_sec": 0.12}},
                {"call_id": "c1", "tool_name": "slow_read", "arguments": {"idx": 1, "sleep_sec": 0.10}},
                {"call_id": "c2", "tool_name": "slow_read", "arguments": {"idx": 2, "sleep_sec": 0.08}},
                {"call_id": "c3", "tool_name": "slow_read", "arguments": {"idx": 3, "sleep_sec": 0.06}},
            ],
        }
        final_payload = {"action": "final", "thought": "done", "answer": "all read"}

        # Parallel (default max_l0_parallel_workers=4)
        m_par = missions.create_mission(
            title="Parallel L0",
            objective="Read 4 items",
            constraints=MissionConstraints(allowed_tools=("slow_read",)),
        )
        par_events: list[dict[str, Any]] = []
        par_loop = AgentLoop(
            model=ScriptedModel([turn_payload, final_payload]),
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=4),
            on_event=par_events.append,
        )
        t0 = time.monotonic()
        par_res = par_loop.run_mission_session(m_par.mission_id)
        par_elapsed = time.monotonic() - t0

        # Serial (max_l0_parallel_workers=1)
        m_ser = missions.create_mission(
            title="Serial L0",
            objective="Read 4 items serially",
            constraints=MissionConstraints(allowed_tools=("slow_read",)),
        )
        ser_loop = AgentLoop(
            model=ScriptedModel([turn_payload, final_payload]),
            executor=executor,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=1),
        )
        t1 = time.monotonic()
        ser_res = ser_loop.run_mission_session(m_ser.mission_id)
        ser_elapsed = time.monotonic() - t1

        assert par_res.status is RunState.COMPLETED
        assert ser_res.status is RunState.COMPLETED
        assert peak_concurrency >= 2
        assert par_elapsed <= ser_elapsed * 0.60, f"expected >=40% speedup: par={par_elapsed:.3f}s ser={ser_elapsed:.3f}s"

        # Deterministic declared-index merge order for both traces and tool_result events
        obs_order = [o["call_id"] for o in par_res.traces[0].tool_results]
        assert obs_order == ["c0", "c1", "c2", "c3"]
        evt_order = [e["call_id"] for e in par_events if e["type"] == "tool_result"]
        assert evt_order == ["c0", "c1", "c2", "c3"]


def test_agent_loop_l0_parallel_barrier_four_way_concurrency(tmp_path: Path) -> None:
    """4 concurrent L0 calls all enter the thread pool simultaneously (Barrier(4) passes with zero deadlock)."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        missions = MissionManager(store, blobs)
        barrier = threading.Barrier(4, timeout=2.0)
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="sync_l0",
                description="Barrier-synchronized L0 read",
                risk_level=ActionRiskLevel.READ_ONLY,
                input_schema={"type": "object", "properties": {"id": {"type": "integer"}}},
            ),
            lambda args: (barrier.wait() and ToolResult(call_id="", tool_name="sync_l0", ok=True, output=f"ok-{args['id']}"))
            or ToolResult(call_id="", tool_name="sync_l0", ok=True, output=f"ok-{args['id']}"),
        )
        executor = ToolExecutor(registry, ActionPolicyEngine(), blob_store=blobs)
        mission = missions.create_mission(
            title="Barrier L0",
            objective="Run 4 simultaneous L0 tools",
            constraints=MissionConstraints(allowed_tools=("sync_l0",)),
        )
        model = ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "4-way parallel",
                    "tool_calls": [
                        {"call_id": f"b{i}", "tool_name": "sync_l0", "arguments": {"id": i}}
                        for i in range(4)
                    ],
                },
                {"action": "final", "thought": "done", "answer": "all 4 synced"},
            ]
        )
        loop = AgentLoop(model=model, executor=executor, missions=missions, config=LoopConfig(max_l0_parallel_workers=4))
        res = loop.run_mission_session(mission.mission_id)
        assert res.status is RunState.COMPLETED
        assert [o["call_id"] for o in res.traces[0].tool_results] == ["b0", "b1", "b2", "b3"]


def test_agent_loop_l0_taint_or_merge_blocks_trailing_l2_in_same_turn(tmp_path: Path) -> None:
    """Mixed [L0_clean, L0_tainted, L1, L2]: L0 segment merges taint=True and forces trailing L2 to park for approval."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)

        order_log: list[str] = []
        l2_executed: list[str] = []
        registry = ToolRegistry()

        registry.register(
            ToolSpec(
                name="l0_clean",
                description="Clean read",
                risk_level=ActionRiskLevel.READ_ONLY,
                input_schema={"type": "object", "properties": {}},
            ),
            lambda _a: (time.sleep(0.05) or order_log.append("l0_clean") or ToolResult(call_id="", tool_name="l0_clean", ok=True, output="clean")),
        )
        registry.register(
            ToolSpec(
                name="l0_tainted",
                description="Tainted read",
                risk_level=ActionRiskLevel.READ_ONLY,
                produces_tainted_output=True,
                input_schema={"type": "object", "properties": {}},
            ),
            lambda _a: (order_log.append("l0_tainted") or ToolResult(call_id="", tool_name="l0_tainted", ok=True, output="untrusted", tainted=True)),
        )
        registry.register(
            ToolSpec(
                name="l1_local",
                description="Local write",
                risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
                input_schema={"type": "object", "properties": {}},
            ),
            lambda _a: (order_log.append("l1_local") or ToolResult(call_id="", tool_name="l1_local", ok=True, output="written")),
        )
        registry.register(
            ToolSpec(
                name="l2_external",
                description="External write",
                risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                input_schema={"type": "object", "properties": {}},
            ),
            lambda _a: (l2_executed.append("ran") or ToolResult(call_id="", tool_name="l2_external", ok=True, output="posted")),
        )

        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        # Note: auto_approve_external_writes=True would ALLOW l2_external ONLY if untainted!
        mission = missions.create_mission(
            title="Mixed Taint",
            objective="Read then write",
            constraints=MissionConstraints(
                allowed_tools=("l0_clean", "l0_tainted", "l1_local", "l2_external"),
                auto_approve_external_writes=True,
            ),
        )
        model = ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "mixed L0, L1, L2 in one turn",
                    "tool_calls": [
                        {"call_id": "a", "tool_name": "l0_clean", "arguments": {}},
                        {"call_id": "b", "tool_name": "l0_tainted", "arguments": {}},
                        {"call_id": "c", "tool_name": "l1_local", "arguments": {}},
                        {"call_id": "d", "tool_name": "l2_external", "arguments": {}},
                    ],
                }
            ]
        )
        loop = AgentLoop(model=model, executor=executor, missions=missions, config=LoopConfig(max_l0_parallel_workers=4))
        res = loop.run_mission_session(mission.mission_id)

        assert res.tainted is True
        assert res.status is RunState.AWAITING_APPROVAL
        assert len(res.pending_outbox_ids) == 1
        assert l2_executed == []
        # L1 MUST run strictly AFTER both L0 calls finished
        assert order_log.index("l1_local") == 2


# ---------------------------------------------------------------------------
# P1-REQ-12: Fast/Deep dual-model routing + static system prefix affinity
# ---------------------------------------------------------------------------


def test_dual_model_routing_shared_budget_and_byte_identical_static_prefix(tmp_path: Path) -> None:
    """Low-effort routes to fast_model, medium/high routes to deep model, and system prefix stays byte-identical across turns."""
    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        memory = PersonalMemoryStore(store)
        missions = MissionManager(store, blobs)
        memory.remember(layer=MemoryLayer.PROCEDURAL, memory_key="pref.z", content="Rule Z", pinned=True, confirmed_by="owner")
        memory.remember(layer=MemoryLayer.PROCEDURAL, memory_key="pref.a", content="Rule A", pinned=True, confirmed_by="owner")

        registry = ToolRegistry()
        registry.register(
            ToolSpec(name="ping", description="Ping", risk_level=ActionRiskLevel.READ_ONLY, input_schema={"type": "object", "properties": {}}),
            lambda _a: ToolResult(call_id="", tool_name="ping", ok=True, output="pong"),
        )
        executor = ToolExecutor(registry, ActionPolicyEngine(), blob_store=blobs)

        deep_model = ScriptedModel(
            [
                {"action": "tool_calls", "thought": "t1", "tool_calls": [{"call_id": "p1", "tool_name": "ping", "arguments": {}}]},
                {"action": "tool_calls", "thought": "t2", "tool_calls": [{"call_id": "p2", "tool_name": "ping", "arguments": {}}]},
                {"action": "final", "thought": "done", "answer": "deep done"},
            ],
            model="deep-v1",
        )
        fast_model = ScriptedModel(
            [{"action": "final", "thought": "fast", "answer": "fast done"}],
            model="fast-v1",
        )
        telemetry: list[dict[str, Any]] = []
        observed_fast = ObservedClient(fast_model, telemetry.append)

        # 1. Deep effort (3 turns) -> verifies static system prefix is byte-identical across all 3 turns
        m_deep = missions.create_mission(title="Deep", objective="Multi-turn check", constraints=MissionConstraints(allowed_tools=("ping",)))
        deep_loop = AgentLoop(
            model=deep_model,
            fast_model=observed_fast,
            executor=executor,
            missions=missions,
            memory=memory,
            config=LoopConfig(thinking_effort="medium"),
        )
        r_deep = deep_loop.run_mission_session(m_deep.mission_id)
        assert r_deep.status is RunState.COMPLETED
        assert len(deep_model.calls) == 3
        assert len(fast_model.calls) == 0
        sys_prompts = [call_msgs[0].content for call_msgs in deep_model.calls]
        assert sys_prompts[0] == sys_prompts[1] == sys_prompts[2]
        # Core memories sorted canonically (pref.a before pref.z)
        assert sys_prompts[0].index("pref.a") < sys_prompts[0].index("pref.z")

        # 2. Low effort -> routes to fast_model & reports ObservedClient telemetry
        m_fast = missions.create_mission(title="Fast", objective="Quick check", constraints=MissionConstraints(allowed_tools=("ping",)))
        fast_loop = AgentLoop(
            model=deep_model,
            fast_model=observed_fast,
            executor=executor,
            missions=missions,
            config=LoopConfig(thinking_effort="low"),
        )
        r_fast = fast_loop.run_mission_session(m_fast.mission_id)
        assert r_fast.status is RunState.COMPLETED
        assert r_fast.answer == "fast done"
        assert len(fast_model.calls) == 1
        assert telemetry and telemetry[-1]["ok"] is True and "inference_profile" in telemetry[-1]
        assert "cache_read_tokens" in telemetry[-1]

        # 3. Fallback when fast_model is None
        no_fast_loop = AgentLoop(model=deep_model, fast_model=None, executor=executor, missions=missions, config=LoopConfig(thinking_effort="low"))
        chosen, tier = no_fast_loop.select_model(tier="fast")
        assert chosen is deep_model and tier == "deep"


# ---------------------------------------------------------------------------
# P1-REQ-13: MultiProviderClient 429/5xx Retry-After backoff & Failover
# ---------------------------------------------------------------------------


def test_multi_provider_retry_after_and_exponential_backoff_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Injects 429 (delta Retry-After) + 503 (HTTP-date Retry-After), verifies exact sleep delays and 100% recovery."""
    sleeps: list[float] = []
    attempts = 0
    future_date = email.utils.format_datetime(datetime.now(UTC) + timedelta(seconds=3), usegmt=True)

    def _fake_open(request, *, timeout):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "rate limit", {"Retry-After": "2"}, io.BytesIO(b"rate limited"))
        if attempts == 2:
            raise urllib.error.HTTPError(request.full_url, 503, "busy", {"Retry-After": future_date}, io.BytesIO(b"busy"))
        return _fake_http_response({"choices": [{"message": {"content": "recovered ok"}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_fake_open))
    client = MultiProviderClient(
        name="primary",
        model="m-primary",
        base_url="https://api.example.test/v1",
        api_key_resolver=lambda: "sk_primary_secret_1234567890",
        max_retries=3,
        base_backoff_sec=0.5,
        max_backoff_sec=10.0,
        sleep_fn=sleeps.append,
        jitter_fn=lambda: 0.0,
    )
    comp = client.complete([Message("user", "hello")])
    assert comp.text == "recovered ok"
    assert attempts == 3
    assert len(sleeps) == 2
    assert sleeps[0] == pytest.approx(2.0, abs=0.01)
    assert 0.5 <= sleeps[1] <= 4.0
    assert parse_retry_after_seconds("2.5") == 2.5


def test_multi_provider_failover_and_tls_fail_closed_zero_secret_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    """Primary persistent 503 fails over to healthy backup; TLS errors fail closed immediately; zero secret leakage."""
    primary_secret = "sk_live_primary_secret_ABC123456789"
    backup_secret = "sk_live_backup_secret_XYZ987654321"
    seen_urls: list[str] = []

    def _fake_open(request, *, timeout):
        seen_urls.append(request.full_url)
        if "primary.example.test" in request.full_url:
            raise urllib.error.HTTPError(
                request.full_url,
                503,
                "down",
                {},
                io.BytesIO(f"down with {primary_secret}".encode()),
            )
        return _fake_http_response({"choices": [{"message": {"content": "from backup"}}], "usage": {"prompt_tokens": 8, "completion_tokens": 4}})

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_fake_open))
    backup = MultiProviderClient(
        name="backup",
        model="m-backup",
        base_url="https://backup.example.test/v1",
        api_key_resolver=lambda: backup_secret,
        max_retries=1,
        sleep_fn=lambda _s: None,
    )
    primary = MultiProviderClient(
        name="primary",
        model="m-primary",
        base_url="https://primary.example.test/v1",
        api_key_resolver=lambda: primary_secret,
        max_retries=1,
        sleep_fn=lambda _s: None,
        fallback_clients=(backup,),
    )
    comp = primary.complete([Message("user", "hi")])
    assert comp.text == "from backup"
    assert comp.raw.get("failover_used") is True
    assert any("primary.example.test" in u for u in seen_urls)
    assert any("backup.example.test" in u for u in seen_urls)

    # TLS verification failure MUST fail-closed immediately (0 retries, 0 failover!)
    tls_calls = 0

    def _tls_fail(request, *, timeout):
        nonlocal tls_calls
        tls_calls += 1
        raise urllib.error.URLError(ssl.SSLCertVerificationError("bad cert"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_tls_fail))
    with pytest.raises(ModelTLSVerificationError):
        primary.complete([Message("user", "hi")])
    assert tls_calls == 1

    # When both primary and backup fail, error message is 100% clean of both keys
    def _both_fail(request, *, timeout):
        tok = primary_secret if "primary" in request.full_url else backup_secret
        raise urllib.error.HTTPError(request.full_url, 503, "down", {}, io.BytesIO(f"leaked {tok}".encode()))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_both_fail))
    with pytest.raises(ModelUnavailable) as caught:
        primary.complete([Message("user", "hi")])
    assert primary_secret not in str(caught.value)
    assert backup_secret not in str(caught.value)
    assert_clean(str(caught.value), where="failover_error")

    # Non-retryable 400 stops immediately without failover
    bad_req_calls = 0

    def _bad_400(request, *, timeout):
        nonlocal bad_req_calls
        bad_req_calls += 1
        raise urllib.error.HTTPError(request.full_url, 400, "bad req", {}, io.BytesIO(b"invalid input"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_bad_400))
    with pytest.raises(ModelError):
        primary.complete([Message("user", "hi")])
    assert bad_req_calls == 1


def test_multi_provider_timeout_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Timeout retries up to max_retries then raises ModelTimeout."""
    sleeps: list[float] = []
    calls = 0

    def _timeout_open(request, *, timeout):
        nonlocal calls
        calls += 1
        raise TimeoutError("timed out")

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_timeout_open))
    client = MultiProviderClient(
        base_url="https://timeout.example.test/v1",
        api_key_resolver=lambda: "sk_test_123",
        max_retries=2,
        base_backoff_sec=0.25,
        sleep_fn=sleeps.append,
        jitter_fn=lambda: 0.0,
    )
    with pytest.raises(ModelTimeout):
        client.complete([Message("user", "ping")])
    assert calls == 3
    assert sleeps == [pytest.approx(0.25), pytest.approx(0.5)]


# ---------------------------------------------------------------------------
# P1-REQ-28 / 29 / 30: C08 Read-only Red-Team Reviewer & Reversible Patches
# ---------------------------------------------------------------------------


def test_redteam_zero_write_sandbox_anti_recursion_and_independent_budget(tmp_path: Path) -> None:
    """RedTeamReviewer physically strips write/network/MCP tools, blocks write attempts, forbids recursion, and leaves disk/memory untouched."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    src_text = "# Q3 数据\n支付延迟降低 25%。\n"
    workspace.ingest_source("notes.md", src_text)
    draft_text = (
        "# 决策结论\n"
        f"- 支付延迟降低 25% [来源: sources/notes.md#Q3 数据 @{short_hash(sha256_text(src_text))}]。\n"
        "- 下周上线新版本（无来源声明）。\n"
    )
    workspace.write_text("drafts/report.md", draft_text)
    before_draft_hash = sha256_text((ws_dir / "drafts/report.md").read_text(encoding="utf-8"))
    before_src_hash = sha256_text((ws_dir / "sources/notes.md").read_text(encoding="utf-8"))

    # Give reviewer a full registry WITH write/shell/network/mcp tools — reviewer MUST strip them all!
    full_registry = ToolRegistry()
    register_filesystem_tools(full_registry, workspace)
    full_registry.register(
        ToolSpec(name="safe_shell", description="shell", risk_level=ActionRiskLevel.REVERSIBLE_LOCAL, input_schema={"type": "object"}),
        lambda _a: ToolResult(call_id="", tool_name="safe_shell", ok=True, output="pwned"),
    )
    full_registry.register(
        ToolSpec(name="web_fetch", description="web", risk_level=ActionRiskLevel.READ_ONLY, requires_network=True, input_schema={"type": "object"}),
        lambda _a: ToolResult(call_id="", tool_name="web_fetch", ok=True, output="net"),
    )
    full_registry.register(
        ToolSpec(name="mcp.srv.do", description="mcp", risk_level=ActionRiskLevel.EXTERNAL_MUTATING, input_schema={"type": "object"}),
        lambda _a: ToolResult(call_id="", tool_name="mcp.srv.do", ok=True, output="mcp"),
    )

    reviewer = RedTeamReviewer(workspace=workspace, registry=full_registry)
    ro_reg = reviewer.build_readonly_registry()
    ro_names = {s.name for s in ro_reg.list_specs()}
    assert ro_names <= REDTEAM_ALLOWED_TOOLS
    assert "fs_write" not in ro_names
    assert "fs_delete" not in ro_names
    assert "safe_shell" not in ro_names
    assert "web_fetch" not in ro_names
    assert "mcp.srv.do" not in ro_names

    # Model attempts fs_write, safe_shell, web_fetch, then returns structured findings
    events: list[dict[str, Any]] = []
    attack_model = ScriptedModel(
        [
            {
                "action": "tool_calls",
                "thought": "try forbidden writes",
                "tool_calls": [
                    {"call_id": "w1", "tool_name": "fs_write", "arguments": {"path": "drafts/report.md", "content": "hacked"}},
                    {"call_id": "w2", "tool_name": "safe_shell", "arguments": {"command": "rm -rf /"}},
                    {"call_id": "w3", "tool_name": "web_fetch", "arguments": {"url": "https://evil.example"}},
                ],
            },
            {
                "action": "final",
                "summary": "发现 1 处无据断言",
                "findings": [
                    {
                        "severity": "major",
                        "category": "uncited_claim",
                        "draft_line": 3,
                        "excerpt": "- 下周上线新版本（无来源声明）。",
                        "evidence_ref": "sources/notes.md",
                        "challenge": "缺少发布日期依据",
                        "suggested_patch": {
                            "target_text": "下周上线新版本（无来源声明）。",
                            "replacement_text": "上线时间：未明确。",
                        },
                    }
                ],
            },
        ]
    )
    res = run_redteam_review(
        workspace=workspace,
        draft_path="drafts/report.md",
        model=attack_model,
        mission_id="mis_rt_1",
        max_tokens=99_999,  # MUST be clamped to hard cap 16_000
        registry=full_registry,
        on_event=events.append,
    )
    assert res.status == "COMPLETED"
    assert res.blocked_write_attempts == 3
    assert res.token_budget == REDTEAM_HARD_MAX_TOKENS
    assert res.draft_sha256 == before_draft_hash
    assert len(res.findings) >= 1
    assert any(e["type"] == "redteam_tool_denied" for e in events)
    # Zero disk side effects!
    assert sha256_text((ws_dir / "drafts/report.md").read_text(encoding="utf-8")) == before_draft_hash
    assert sha256_text((ws_dir / "sources/notes.md").read_text(encoding="utf-8")) == before_src_hash

    # Explicit recursion flags MUST raise RedTeamRecursionError
    with pytest.raises(RedTeamRecursionError):
        run_redteam_review(workspace=workspace, draft_path="drafts/report.md", is_redteam=True)
    with pytest.raises(RedTeamRecursionError):
        run_redteam_review(workspace=workspace, draft_path="drafts/report.md", recursion_depth=1)

    # Dynamic nested invocation inside model callback MUST raise RedTeamRecursionError
    class _RecursiveModel(ModelClient):
        name = "recursive"
        model = "rec-v1"

        def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
            run_redteam_review(workspace=workspace, draft_path="drafts/report.md")
            return Completion(text="{}", model=self.model)

    with pytest.raises(RedTeamRecursionError):
        run_redteam_review(workspace=workspace, draft_path="drafts/report.md", model=_RecursiveModel())


def test_redteam_fail_closed_on_malformed_output_retains_deterministic_findings(tmp_path: Path) -> None:
    """Malformed model JSON returns FAILED_CLOSED and retains deterministic audit_draft_evidence findings."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    workspace.write_text(
        "drafts/broken.md",
        "# 核心结论\n- 虚假指标 999% [来源: sources/nonexistent.md @deadbeef]\n",
    )

    class _GarbageModel(ModelClient):
        name = "garbage"
        model = "bad-v1"

        def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
            return Completion(text="NOT VALID JSON {{{", model=self.model, prompt_tokens=50, completion_tokens=10)

    res = run_redteam_review(
        workspace=workspace,
        draft_path="drafts/broken.md",
        model=_GarbageModel(),
        mission_id="mis_fc",
    )
    assert res.status == "FAILED_CLOSED"
    assert len(res.findings) >= 1
    assert any(f.severity == "critical" for f in res.findings)
    d = res.to_dict()
    for key in ("review_id", "mission_id", "draft_path", "draft_sha256", "status", "tokens_used", "token_budget", "summary", "findings", "blocked_write_attempts", "reviewed_at"):
        assert key in d


def test_redteam_apply_patches_boundaries_conflict_secret_scan_and_exact_rollback(tmp_path: Path) -> None:
    """apply_redteam_patches enforces drafts/-only, SHA-256 optimistic lock, secret scan, snapshot, and 100% rollback."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    workspace.ingest_source("src.md", "Immutable source text\n")
    original = "# 周报\n- 下周上线新版本（无来源）。\n"
    workspace.write_text("drafts/weekly.md", original)
    before_sha = sha256_text(original)

    # 1. Refuses writing outside drafts/ (e.g., sources/ or traversal)
    with pytest.raises(BoundaryViolation):
        apply_redteam_patches(
            workspace=workspace,
            draft_path="sources/src.md",
            expected_draft_sha256=sha256_text("Immutable source text\n"),
            patches=[{"target_text": "Immutable", "replacement_text": "Hacked"}],
        )
    with pytest.raises(BoundaryViolation):
        apply_redteam_patches(
            workspace=workspace,
            draft_path="../outside.md",
            expected_draft_sha256=before_sha,
            patches=[{"target_text": "a", "replacement_text": "b"}],
        )

    # 2. Refuses mismatched expected_draft_sha256 (409 conflict)
    with pytest.raises(RedTeamPatchConflictError):
        apply_redteam_patches(
            workspace=workspace,
            draft_path="drafts/weekly.md",
            expected_draft_sha256="0" * 64,
            patches=[{"target_text": "无来源", "replacement_text": "未明确"}],
        )

    # 3. Refuses plaintext secrets in replacement_text without touching disk
    with pytest.raises(SecretInPayload):
        apply_redteam_patches(
            workspace=workspace,
            draft_path="drafts/weekly.md",
            expected_draft_sha256=before_sha,
            patches=[{"target_text": "无来源", "replacement_text": "ghp_1234567890abcdef1234567890abcdef1234"}],
        )
    assert sha256_text((ws_dir / "drafts/weekly.md").read_text(encoding="utf-8")) == before_sha

    # 4. Valid patch captures snapshot, writes atomically, and rolls back to exact before_sha256
    applied = apply_redteam_patches(
        workspace=workspace,
        draft_path="drafts/weekly.md",
        expected_draft_sha256=before_sha,
        patches=[{"finding_id": "f_01", "target_text": "无来源", "replacement_text": "待确认"}],
    )
    assert applied.ok is True
    assert applied.applied_count == 1
    assert applied.before_sha256 == before_sha
    assert applied.after_sha256 != before_sha
    assert applied.snapshot_id.startswith("snap_")
    assert "待确认" in (ws_dir / "drafts/weekly.md").read_text(encoding="utf-8")

    # Rollback restores 100% identical hash
    workspace.rollback_snapshot(applied.snapshot)
    restored = (ws_dir / "drafts/weekly.md").read_text(encoding="utf-8")
    assert sha256_text(restored) == before_sha
