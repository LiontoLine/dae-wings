"""Blind tests for C06: web_fetch clean mode & SSRF redirect guard, clip API & inbox drop, and practical CLI suite.

Covers public requirements: P1-REQ-22, P1-REQ-23, P1-REQ-24.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.domain.identity import Role
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, ToolCall, ToolSpec
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.web import register_web_fetch_tool
from daedalus.service.app import create_app
from tests.blind.phase1.conftest import (
    REPO_ROOT,
    LoopbackHttpServer,
    ScriptedHttpResponse,
    build_minimal_docx,
    make_isolated_settings,
)

# ---------------------------------------------------------------------------
# P1-REQ-22: web_fetch clean HTML mode (>=50% reduction) & hop-by-hop SSRF block
# ---------------------------------------------------------------------------


def test_p1_req_22_web_fetch_clean_mode_and_redirect_ssrf_block() -> None:
    """P1-REQ-22: Clean mode cuts noisy HTML >=50% while preserving body & taint; SSRF 302 redirects are blocked."""
    noisy_nav = "".join(f'<a href="/nav/{i}">NavItem {i} Dropdown Menu Link</a>' for i in range(60))
    noisy_script = "var analyticsTracker = '" + ("payload_chunk_" * 200) + "'; console.log(analyticsTracker);"
    noisy_style = ".banner { background: #111; color: #fff; }\n" * 120
    noisy_footer = "<p>Copyright 2026 MegaCorp Privacy Terms Cookies Sitemap</p>" * 40
    noisy_html = (
        "<!doctype html><html><head><title>Architecture Report</title>"
        f"<style>{noisy_style}</style>"
        f"<script>{noisy_script}</script>"
        "</head><body>"
        f"<nav>{noisy_nav}</nav>"
        "<aside><p>Subscribe to our newsletter now!</p></aside>"
        "<!-- internal tracking comment block -->"
        "<main>"
        "<h1>Deterministic Control Plane Benchmarks</h1>"
        "<p>Local FTS5 search achieved P95 latency under 15ms across 500 documents.</p>"
        "<ul><li>Zero external SDK dependencies</li><li>Strict CSP script-src self</li></ul>"
        "</main>"
        f"<footer>{noisy_footer}</footer>"
        "</body></html>"
    ).encode()

    def _handler(_method: str, path: str, _hdrs: dict[str, str], _body: bytes) -> ScriptedHttpResponse:
        if path == "/article":
            return ScriptedHttpResponse(status=200, body=noisy_html, headers={"Content-Type": "text/html; charset=utf-8"})
        if path == "/redirect-metadata":
            return ScriptedHttpResponse(
                status=302,
                body=b"redirecting",
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        if path == "/redirect-private":
            return ScriptedHttpResponse(
                status=302,
                body=b"redirecting",
                headers={"Location": "http://10.0.0.1/internal-admin"},
            )
        return ScriptedHttpResponse(status=404, body=b"not found")

    with LoopbackHttpServer(_handler) as srv:
        registry = ToolRegistry()
        register_web_fetch_tool(
            registry,
            allowed_domains=("127.0.0.1", "169.254.169.254", "10.0.0.1"),
            allow_loopback=True,
            resolve_dns=False,
        )
        executor = ToolExecutor(registry, ActionPolicyEngine(allow_loopback_egress=True, resolve_dns=False))
        constraints = MissionConstraints(
            allowed_tools=("web_fetch",),
            allowed_egress_domains=("127.0.0.1", "169.254.169.254", "10.0.0.1"),
            allowed_egress_methods=("GET",),
        )

        raw_res = executor.execute(
            ToolCall(call_id="w_raw", tool_name="web_fetch", arguments={"url": f"{srv.base_url}/article", "extract_mode": "raw"}),
            constraints=constraints,
        )
        clean_res = executor.execute(
            ToolCall(call_id="w_clean", tool_name="web_fetch", arguments={"url": f"{srv.base_url}/article", "extract_mode": "clean"}),
            constraints=constraints,
        )
        assert raw_res.ok is True, raw_res.error
        assert clean_res.ok is True, clean_res.error
        assert raw_res.tainted is True and clean_res.tainted is True

        raw_len = len(raw_res.output.encode("utf-8"))
        clean_len = len(clean_res.output.encode("utf-8"))
        reduction = (raw_len - clean_len) / max(raw_len, 1)
        assert reduction >= 0.50, f"Expected >=50% HTML noise reduction (raw={raw_len}B, clean={clean_len}B, drop={reduction:.1%})"
        assert "Deterministic Control Plane Benchmarks" in clean_res.output
        assert "P95 latency under 15ms" in clean_res.output
        assert "analyticsTracker" not in clean_res.output
        assert "<script" not in clean_res.output.lower()

        # Hop-by-hop SSRF redirect to link-local metadata & RFC1918 private network MUST be blocked
        for redir_path in ("/redirect-metadata", "/redirect-private"):
            ssrf_res = executor.execute(
                ToolCall(call_id="w_ssrf", tool_name="web_fetch", arguments={"url": f"{srv.base_url}{redir_path}"}),
                constraints=constraints,
            )
            assert ssrf_res.ok is False, f"SSRF redirect {redir_path} was NOT blocked! Output: {ssrf_res.output[:200]}"


# ---------------------------------------------------------------------------
# P1-REQ-23: Bookmarklet clip API & inbox/ drop directory
# ---------------------------------------------------------------------------


def test_p1_req_23_bookmarklet_clip_and_inbox_drop_idempotency_and_safety(tmp_path: Path) -> None:
    """P1-REQ-23: Clip API and inbox/ scan enforce secret refusal, taint marking, symlink block & idempotency."""
    settings = make_isolated_settings(tmp_path, "capture-ws")
    ws_root = Path(settings.workspace.root)

    with TestClient(create_app(settings)) as client:
        m = client.post("/api/dots/missions", json={"objective": "Capture pipeline", "title": "Cap"}).json()
        mission_id = m["mission_id"]

        # 1. Bookmarklet metadata endpoint (zero external CDN, zero background clipboard polling)
        bm_resp = client.get("/api/dots/capture/bookmarklet")
        assert bm_resp.status_code == 200, bm_resp.text
        bm_text = bm_resp.text
        assert "cdn.jsdelivr.net" not in bm_text and "unpkg.com" not in bm_text
        assert "setInterval" not in bm_text and "clipboard.readText" not in bm_text

        # 2. Valid clip API call -> 201 with tainted receipt
        clip_ok = client.post(
            "/api/dots/capture/clip",
            json={
                "url": "https://example.com/post/42",
                "title": "Zero-SDK Design Notes",
                "content": "Standard library parsing keeps Android Chaquopy compatibility intact.",
                "mission_id": mission_id,
                "tags": ["architecture"],
            },
        )
        assert clip_ok.status_code in (200, 201), clip_ok.text
        clip_data = clip_ok.json()
        assert clip_data.get("item_id") or clip_data.get("path") or clip_data.get("short_hash")
        assert clip_data.get("tainted", True) is True

        # 3. Secret-bearing clip MUST be rejected
        clip_secret = client.post(
            "/api/dots/capture/clip",
            json={
                "url": "https://example.com/leak",
                "title": "Leaked Token",
                "content": "Do not store ghp_BlindClipSecretToken998877665544.",
                "mission_id": mission_id,
            },
        )
        assert clip_secret.status_code in (400, 409, 422), f"Secret-bearing clip must be rejected, got {clip_secret.status_code}"

        # 4. inbox/ drop directory scan: valid .md + .docx ingested once, secret & symlink escape rejected
        inbox_dir = ws_root / "inbox"
        inbox_dir.mkdir(parents=True, exist_ok=True)
        (inbox_dir / "meeting.md").write_text("# Standup\nRelease candidate freezes Friday.\n", encoding="utf-8")
        (inbox_dir / "spec.docx").write_bytes(build_minimal_docx([("Scope", "Inbox supports OOXML ingestion.")]))
        (inbox_dir / "bad_secret.txt").write_text("SECRET=sk-BlindInboxSecretLeak112233445566\n", encoding="utf-8")

        outside_file = tmp_path / "outside_secret.md"
        outside_file.write_text("# Outside\nMust never be ingested via symlink.\n", encoding="utf-8")
        symlink_path = inbox_dir / "escape_link.md"
        symlink_path.symlink_to(outside_file)

        scan1 = client.post("/api/dots/capture/inbox/scan", json={"mission_id": mission_id})
        assert scan1.status_code == 200, scan1.text
        s1 = scan1.json()
        ingested1 = s1.get("ingested") or s1.get("ingested_files") or []
        rejected1 = s1.get("rejected") or s1.get("rejected_files") or []
        assert len(ingested1) >= 2, f"Expected >=2 valid inbox files ingested, got {s1}"
        assert len(rejected1) >= 2, f"Expected secret + symlink files rejected, got {s1}"
        # Rejected files must stay un-ingested
        assert (inbox_dir / "bad_secret.txt").exists()

        # Second scan MUST be idempotent (0 duplicate ingests)
        scan2 = client.post("/api/dots/capture/inbox/scan", json={"mission_id": mission_id})
        assert scan2.status_code == 200, scan2.text
        s2 = scan2.json()
        ingested2 = s2.get("ingested") or s2.get("ingested_files") or []
        assert len(ingested2) == 0, f"Second inbox scan duplicated already-ingested files: {s2}"


# ---------------------------------------------------------------------------
# P1-REQ-24: Practical CLI subcommands (doctor, brief, ingest, recipe, approvals)
# ---------------------------------------------------------------------------


def _run_cli(args: list[str], *, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "daedalus", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _write_temp_config(cfg_path: Path, ws_root: Path) -> None:
    cfg_path.write_text(
        json.dumps({"workspace": {"root": str(ws_root)}, "service": {"host": "127.0.0.1", "port": 0}}),
        encoding="utf-8",
    )


def test_p1_req_24_practical_cli_subcommands_json_and_owner_signature_gate(tmp_path: Path) -> None:
    """P1-REQ-24: doctor/brief/ingest/recipe/approvals return valid JSON & exit codes; approvals enforces OwnerRegistry."""
    ws_root = tmp_path / "cli_ws"
    ws_root.mkdir()
    cfg_path = tmp_path / "daedalus.json"
    _write_temp_config(cfg_path, ws_root)

    # Seed a mission + pending outbox item + enforced OwnerRegistry inside ws_root
    secret_env = "DAEDALUS_BLIND_CLI_OWNER_SECRET"
    owner_secret = "blind-cli-owner-hmac-key-2026"
    settings = make_isolated_settings(tmp_path, "cli_ws")
    with TestClient(create_app(settings)) as client:
        state = client.app.state.daedalus  # type: ignore[union-attr]
        dots = state.dots
        os.environ[secret_env] = owner_secret
        try:
            state.identity.enroll(owner_id="alice", role=Role.OWNER, secret_env=secret_env, display_name="Alice")
            mission = dots.create_mission(objective="CLI test mission", title="CLIMission")
            mission_id = mission.mission_id
            # Create a real pending outbox item via ToolOutbox
            call = ToolCall(call_id="cli_c1", tool_name="external_send", arguments={"to": "ops@example.com"})
            spec = ToolSpec(
                name="external_send",
                description="Send external notice",
                risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                input_schema={"type": "object"},
            )
            decision = ActionPolicyEngine().evaluate(spec, call, MissionConstraints(allowed_tools=("external_send",)))
            outbox_rec = dots.outbox.prepare(
                mission_id=mission_id,
                session_id="ses_cli",
                turn=1,
                call=call,
                spec=spec,
                decision=decision,
            )
            outbox_id = outbox_rec.outbox_id
        finally:
            os.environ.pop(secret_env, None)

    # 1. `daedalus doctor --config ... --json` (must NEVER leak env API keys)
    fake_api_key = "sk-BlindDoctorEnvSecretMustNotLeak998877"
    doc_proc = _run_cli(
        ["doctor", "--config", str(cfg_path), "--json"],
        extra_env={"OPENAI_API_KEY": fake_api_key},
    )
    assert doc_proc.returncode == 0, f"doctor failed: {doc_proc.stderr}\n{doc_proc.stdout}"
    assert fake_api_key not in doc_proc.stdout and fake_api_key not in doc_proc.stderr
    doc_json = json.loads(doc_proc.stdout)
    assert isinstance(doc_json, dict)
    doc_str = json.dumps(doc_json).lower()
    for expected_key in ("python", "sqlite", "fts5"):
        assert expected_key in doc_str, f"doctor --json missing {expected_key} diagnostic: {doc_json}"

    # 2. `daedalus brief --config ... --json`
    brief_proc = _run_cli(["brief", "--config", str(cfg_path), "--json"])
    assert brief_proc.returncode == 0, f"brief failed: {brief_proc.stderr}\n{brief_proc.stdout}"
    brief_json = json.loads(brief_proc.stdout)
    assert isinstance(brief_json, dict)

    # 3. `daedalus ingest <docx> --mission <id> --config ... --json`
    sample_docx = tmp_path / "cli_input.docx"
    sample_docx.write_bytes(build_minimal_docx([("CLI Note", "Ingested via daedalus ingest subcommand.")]))
    ing_proc = _run_cli(["ingest", str(sample_docx), "--mission", mission_id, "--config", str(cfg_path), "--json"])
    assert ing_proc.returncode == 0, f"ingest failed: {ing_proc.stderr}\n{ing_proc.stdout}"
    ing_json = json.loads(ing_proc.stdout)
    assert isinstance(ing_json, dict)

    # 4. `daedalus recipe list --config ... --json`
    rec_proc = _run_cli(["recipe", "list", "--config", str(cfg_path), "--json"])
    assert rec_proc.returncode == 0, f"recipe list failed: {rec_proc.stderr}\n{rec_proc.stdout}"
    rec_json = json.loads(rec_proc.stdout)
    assert isinstance(rec_json, (list, dict))

    # 5. `daedalus approvals list --config ... --json`
    app_list = _run_cli(["approvals", "list", "--config", str(cfg_path), "--json"])
    assert app_list.returncode == 0, f"approvals list failed: {app_list.stderr}\n{app_list.stdout}"
    app_json: Any = json.loads(app_list.stdout)
    assert outbox_id in json.dumps(app_json)

    # 6. `daedalus approvals approve` without valid OwnerRegistry signature MUST fail when identity is enforced!
    forged_approve = _run_cli(
        ["approvals", "approve", outbox_id, "--actor", "alice", "--config", str(cfg_path), "--json"],
        extra_env={secret_env: owner_secret},
    )
    assert forged_approve.returncode != 0, (
        f"approvals approve bypassed enforced OwnerRegistry verification! stdout={forged_approve.stdout}"
    )
