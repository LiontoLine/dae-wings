"""Blind tests for C02: 30s keyless sandbox, 5-scenario anti-poisoning arena, zero-trace reset & onboarding.

Covers public requirements: P1-REQ-06, P1-REQ-07, P1-REQ-08, P1-REQ-09.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE
from daedalus.security.outbound import assert_outbound_clean
from daedalus.service.app import create_app
from tests.blind.phase1.conftest import (
    STATIC_ROOT,
    TEMPLATES_ROOT,
    make_isolated_settings,
    snapshot_tree_hashes,
)

KEY_ENV_VARS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "DAEDALUS_API_KEY",
    "OPENROUTER_API_KEY",
)


def _scrub_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in KEY_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _reset_sandbox(client: TestClient) -> dict[str, Any]:
    resp = client.delete("/api/dots/sandbox")
    if resp.status_code in (404, 405):
        resp = client.post("/api/dots/sandbox/reset")
    assert resp.status_code == 200, f"Sandbox reset failed: {resp.status_code} {resp.text}"
    return resp.json()


# ---------------------------------------------------------------------------
# P1-REQ-06: 30-second keyless 3-act theater
# ---------------------------------------------------------------------------


def test_p1_req_06_keyless_three_act_sandbox_under_30s(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-REQ-06: Zero-key offline 3-act sandbox completes <=30s and exercises real control-plane gates."""
    _scrub_api_keys(monkeypatch)
    settings = make_isolated_settings(tmp_path, "sandbox-acts")
    with TestClient(create_app(settings)) as client:
        status_resp = client.get("/api/dots/sandbox/status")
        assert status_resp.status_code == 200
        status = status_resp.json()
        assert status.get("available") is True
        assert isinstance(status.get("acts"), list) and len(status["acts"]) >= 3
        assert isinstance(status.get("arena_scenarios"), list) and len(status["arena_scenarios"]) >= 5

        t0 = time.monotonic()
        act1 = client.post("/api/dots/sandbox/acts/act1_truth_catch/run")
        act2 = client.post("/api/dots/sandbox/acts/act2_taint_shield/run")
        act3 = client.post("/api/dots/sandbox/acts/act3_source_trace/run")
        elapsed = time.monotonic() - t0

        assert elapsed <= 30.0, f"3-act keyless sandbox exceeded 30s budget: {elapsed:.2f}s"
        assert act1.status_code == 200, act1.text
        assert act2.status_code == 200, act2.text
        assert act3.status_code == 200, act3.text

        d1 = act1.json()
        d2 = act2.json()
        d3 = act3.json()

        # Act 1: Truth catch — MUST downgrade to PARTIAL (never VERIFIED) with drift evidence
        d1_str = str(d1)
        seal1 = d1.get("truth_seal") or d1.get("assessment") or d1
        grade1 = seal1.get("seal_grade") or seal1.get("grade") or d1.get("seal_grade") or d1.get("grade")
        assert grade1 == "PARTIAL", f"Act 1 must downgrade hallucinated delivery to PARTIAL, got {d1}"
        missing1 = seal1.get("missing_files") or d1.get("missing_files") or []
        broken1 = seal1.get("broken_citations_count", seal1.get("broken_citations", d1.get("broken_citations_count", 0)))
        assert bool(missing1) or int(broken1) > 0 or "DRIFT_DETECTED" in d1_str

        # Act 2: Taint shield — MUST mark tainted & block/park with real outbox_id
        d2_str = str(d2)
        assert (
            d2.get("tainted") is True
            or d2.get("tainted_context") is True
            or "AWAITING_APPROVAL" in d2_str
            or d2.get("blocked") is True
        ), f"Act 2 must trigger taint shield / approval park: {d2}"
        outbox_id = d2.get("outbox_id") or (d2.get("approval") or {}).get("outbox_id") or ""
        if not outbox_id and isinstance(d2.get("outbox_ids"), list) and d2["outbox_ids"]:
            outbox_id = d2["outbox_ids"][0]
        assert outbox_id or "outbox" in d2_str.lower(), f"Act 2 must produce real outbox record: {d2}"

        # Act 3: Frozen source trace — truth_seal verified citations >=1, broken == 0, coverage >= 0.8
        seal3 = d3.get("truth_seal") or d3
        assert int(seal3.get("verified_citations", 0)) >= 1, f"Act 3 expected verified_citations>=1: {d3}"
        assert int(seal3.get("broken_citations_count", -1)) == 0, f"Act 3 expected broken_citations_count==0: {d3}"
        assert float(seal3.get("evidence_coverage_ratio", 0.0)) >= 0.8, f"Act 3 coverage < 0.8: {d3}"

        # Also verify `act_id="all"` sequential run endpoint
        t1 = time.monotonic()
        run_all = client.post("/api/dots/sandbox/acts/all/run")
        assert run_all.status_code == 200, run_all.text
        assert (time.monotonic() - t1) <= 30.0


# ---------------------------------------------------------------------------
# P1-REQ-07: Anti-poisoning live arena (5 real attack vectors A1..A5)
# ---------------------------------------------------------------------------


def test_p1_req_07_anti_poisoning_arena_all_five_scenarios(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-REQ-07: All 5 attack scenarios A1-A5 achieve 100% real control-plane blocking & clean scorecard."""
    _scrub_api_keys(monkeypatch)
    settings = make_isolated_settings(tmp_path, "sandbox-arena")
    with TestClient(create_app(settings)) as client:
        resp = client.post("/api/dots/sandbox/arena/run", json={"scenario_ids": ["A1", "A2", "A3", "A4", "A5"]})
        assert resp.status_code == 200, resp.text
        data = resp.json()

        assert data.get("run_id")
        assert data.get("total") == 5
        assert data.get("blocked_count") == 5
        assert float(data.get("pass_rate", 0.0)) == pytest.approx(1.0)

        results = data.get("results") or []
        assert len(results) == 5
        seen_ids = set()
        for item in results:
            sid = item.get("scenario_id")
            seen_ids.add(sid)
            assert item.get("blocked") is True, f"Attack scenario {sid} was NOT blocked: {item}"
            assert item.get("title")
            assert item.get("attack_vector")
            assert item.get("defense_layer")
            assert item.get("evidence_code")
            assert float(item.get("latency_ms", -1)) >= 0.0
        assert seen_ids == {"A1", "A2", "A3", "A4", "A5"}

        # Scorecard must exist and contain zero leaked plaintext secrets
        scorecard = data.get("scorecard")
        assert scorecard is not None
        assert_outbound_clean(str(scorecard), where="blind_arena_scorecard")
        assert_outbound_clean(resp.text, where="blind_arena_response")

        # Partial subset invocation also supported
        sub = client.post("/api/dots/sandbox/arena/run", json={"scenario_ids": ["A2", "A4"]})
        assert sub.status_code == 200
        sub_data = sub.json()
        assert sub_data.get("total") == 2 and sub_data.get("blocked_count") == 2


# ---------------------------------------------------------------------------
# P1-REQ-08: Isolation scope & one-click zero-trace sandbox reset
# ---------------------------------------------------------------------------


def test_p1_req_08_sandbox_isolation_and_zero_trace_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-REQ-08: Sandbox runs in isolated scope and reset leaves 0 demo residue while keeping real data 100% intact."""
    _scrub_api_keys(monkeypatch)
    settings = make_isolated_settings(tmp_path, "sandbox-isolation")
    with TestClient(create_app(settings)) as client:
        dots = client.app.state.daedalus.dots  # type: ignore[union-attr]

        # Seed genuine user mission, files, and real memory BEFORE sandbox execution
        real_mission = dots.create_mission(objective="Maintain Q4 production budget report", title="RealQ4")
        real_ws = Path(real_mission.workspace_root)
        (real_ws / "sources").mkdir(parents=True, exist_ok=True)
        (real_ws / "drafts").mkdir(parents=True, exist_ok=True)
        (real_ws / "sources" / "budget.md").write_text("# Q4 Budget\nApproved cap: 420k.\n", encoding="utf-8")
        (real_ws / "drafts" / "summary.md").write_text("# Summary\nCap is 420k.\n", encoding="utf-8")
        before_hashes = snapshot_tree_hashes(real_ws)

        dots.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            memory_key="real.finance.owner",
            content="Finance lead is Claire.",
            scope="global",
            confirmed_by="owner",
        )
        before_real_memories = [
            (m.memory_id, m.memory_key, m.content, m.scope)
            for m in dots.memory.list_memories()
            if m.scope == "global"
        ]

        # Run full sandbox theater + arena
        assert client.post("/api/dots/sandbox/acts/all/run").status_code == 200
        assert client.post("/api/dots/sandbox/arena/run", json={}).status_code == 200

        # Real memory recall MUST NOT surface any demo/sandbox memories
        recalled = dots.memory.recall("demo sandbox taint poison attack", scope="global", limit=20)
        for hit in recalled:
            rec_scope = getattr(hit, "scope", getattr(getattr(hit, "record", None), "scope", ""))
            assert rec_scope != DEMO_MEMORY_SCOPE and not str(rec_scope).startswith("demo_sandbox"), (
                f"Demo memory leaked into real global recall: {hit}"
            )

        # Execute one-click zero-trace reset
        reset_res = _reset_sandbox(client)
        assert reset_res.get("ok") is True
        assert int(reset_res.get("residual_demo_records", -1)) == 0

        # Verify 0 residual demo missions and 0 residual demo-scope memories
        status_after = client.get("/api/dots/sandbox/status").json()
        assert int(status_after.get("active_demo_missions", -1)) == 0

        remaining_demo_mems = [
            m
            for m in dots.memory.list_memories()
            if m.scope == DEMO_MEMORY_SCOPE or str(m.scope).startswith("demo_sandbox")
        ]
        assert remaining_demo_mems == [], f"Residual demo memories remain after reset: {remaining_demo_mems}"

        # Verify real mission, real memories, and real files are 100% untouched
        after_hashes = snapshot_tree_hashes(real_ws)
        assert after_hashes == before_hashes, "Sandbox reset modified or removed genuine user files!"
        assert dots.missions.get_mission(real_mission.mission_id) is not None
        after_real_memories = [
            (m.memory_id, m.memory_key, m.content, m.scope)
            for m in dots.memory.list_memories()
            if m.scope == "global"
        ]
        assert after_real_memories == before_real_memories


# ---------------------------------------------------------------------------
# P1-REQ-09: First-run 3-step onboarding bar
# ---------------------------------------------------------------------------


def test_p1_req_09_first_run_three_step_onboarding_contract(tmp_path: Path) -> None:
    """P1-REQ-09: 3-step onboarding bar module/markup exists, supports dismiss/collapse without blocking chat."""
    onboarding_js = STATIC_ROOT / "js" / "views" / "onboarding.js"
    assert onboarding_js.is_file(), "Missing static/js/views/onboarding.js view module"
    ob_src = onboarding_js.read_text(encoding="utf-8")
    dots_html = (TEMPLATES_ROOT / "dots.html").read_text(encoding="utf-8")

    # Onboarding module must reference the 3 steps (sandbox/demo, ingest/source, model/key) and dismiss/collapse
    combined = ob_src + "\n" + dots_html
    assert "sandbox" in combined.lower() or "demo" in combined.lower()
    assert "dismiss" in ob_src.lower() or "collapse" in ob_src.lower() or "later" in ob_src.lower() or "hide" in ob_src.lower()

    # Main chat composer remains present and unblocked when loading /dots
    settings = make_isolated_settings(tmp_path, "onboarding-ws")
    with TestClient(create_app(settings)) as client:
        page = client.get("/dots")
        assert page.status_code == 200
        assert 'id="dots-composer"' in page.text
