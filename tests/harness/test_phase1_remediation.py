"""Targeted ordinary regression tests for Phase 1 remediation (05A / 05B / 05C closures)."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, restore_backup
from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.domain.identity import Role, compute_signature
from daedalus.errors import BoundaryViolation, ModelError
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.evidence import (
    CHUNK_THRESHOLD_BYTES,
    SourceEvidenceError,
    SourceIndex,
    extract_source_document,
    extract_source_snippet,
    is_source_tainted,
    sha256_text,
)
from daedalus.harness.handoff import MissionManager
from daedalus.harness.loop import AgentLoop, LoopConfig
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.runtime import DotsRuntime, rejection_sign_subject
from daedalus.harness.share_service import scan_inbox_directory
from daedalus.harness.tools.filesystem import register_filesystem_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.sources import register_source_tools
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store import EventStore
from daedalus.model.base import Message
from daedalus.model.multi_provider import MultiProviderClient
from daedalus.security.outbound import SecretInPayload
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel


def _make_docx_xml_bytes(doc_xml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _make_sparse_xlsx_bytes(col_ref: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheets><sheet name="Bomb" sheetId="1" r:id="rId1" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            f'<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData><row r="1"><c r="{col_ref}" t="inlineStr"><is><t>boom</t></is></c></row></sheetData></worksheet>',
        )
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 05A BLOCK-01 & 05B #6: RedTeam HTTP E2E + pure RO tools + full 64-hex SHA + rollback
# ---------------------------------------------------------------------------


def test_redteam_http_e2e_completed_zero_side_effects_and_strict_apply_rollback(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_rt")))
    app = create_app(settings)
    with TestClient(app) as client:
        # Inject a scripted model that tries a forbidden write then outputs valid findings
        app.state.daedalus.dots._model_factory = lambda: ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "try forbidden write",
                    "tool_calls": [
                        {"call_id": "w1", "tool_name": "fs_write", "arguments": {"path": "drafts/brief.md", "content": "hacked"}},
                    ],
                },
                {
                    "action": "final",
                    "summary": "发现 1 处无据断言",
                    "findings": [
                        {
                            "finding_id": "f_model_1",
                            "severity": "major",
                            "category": "uncited_claim",
                            "draft_line": 4,
                            "excerpt": "- 业绩增长 300%",
                            "evidence_ref": "sources/fact.md#Fact",
                            "challenge": "原文未提及 300% 增长。",
                            "suggested_patch": {
                                "target_text": "- 业绩增长 300%",
                                "replacement_text": "- 业绩按基线稳健推进（待核实具体增幅）",
                            },
                        }
                    ],
                },
            ]
        )

        create_res = client.post(
            "/api/dots/missions",
            json={
                "objective": "Redteam E2E",
                "constraints": {
                    "allowed_tools": ["fs_read", "fs_list", "fs_write", "source_search"],
                    "writable_paths": ["drafts/allowed/**"],
                },
            },
        )
        assert create_res.status_code == 201
        body = create_res.json()
        # Both nested and top-level mission_id are exposed
        assert body["mission_id"] == body["mission"]["mission_id"]
        mid = body["mission_id"]

        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        (m_ws / "sources").mkdir(parents=True, exist_ok=True)
        (m_ws / "drafts" / "allowed").mkdir(parents=True, exist_ok=True)
        (m_ws / "sources" / "fact.md").write_text("# Fact\nVerified baseline.\n", encoding="utf-8")
        draft_file = m_ws / "drafts" / "allowed" / "brief.md"
        original_text = "# 周报\n\n## 核心产出\n- 业绩增长 300%\n"
        draft_file.write_text(original_text, encoding="utf-8")
        other_draft = m_ws / "drafts" / "outside.md"
        other_draft.write_text("# Other\nhello\n", encoding="utf-8")
        orig_sha = sha256_text(original_text)

        # Ensure source_index.db does NOT exist before redteam
        assert not (m_ws / ".service" / "source_index.db").exists()

        # 1. HTTP /redteam completes with real model, blocks write, creates ZERO disk/DB side effects
        rt_res = client.post(
            f"/api/dots/missions/{mid}/redteam",
            json={"draft_path": "drafts/allowed/brief.md", "focus": "evidence", "max_tokens": 4000},
        )
        assert rt_res.status_code == 200
        rt_data = rt_res.json()
        assert rt_data["status"] == "COMPLETED"
        assert rt_data["tokens_used"] > 0
        assert rt_data["blocked_write_attempts"] >= 1
        assert len(rt_data["findings"]) >= 1
        assert sha256_text(draft_file.read_text(encoding="utf-8")) == orig_sha
        # Pure side-effect-free RO source_search MUST NOT create .service/source_index.db
        assert not (m_ws / ".service" / "source_index.db").exists()

        # 2. Apply refuses short SHA-256 prefix with 409 Conflict
        r_short = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "drafts/allowed/brief.md",
                "expected_draft_sha256": orig_sha[:12],
                "patches": [{"finding_id": "f_model_1", "target_text": "- 业绩增长 300%", "replacement_text": "- 修订"}],
            },
        )
        assert r_short.status_code == 409

        # 3. Apply refuses drafts path outside mission writable_paths
        r_outside = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "drafts/outside.md",
                "expected_draft_sha256": sha256_text("# Other\nhello\n"),
                "patches": [{"finding_id": "f_1", "target_text": "hello", "replacement_text": "changed"}],
            },
        )
        assert r_outside.status_code in {403, 422}

        # 4. Apply with exact 64-hex SHA succeeds, then rollback restores byte-exact original hash
        r_apply = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "drafts/allowed/brief.md",
                "expected_draft_sha256": orig_sha,
                "patches": [
                    {
                        "finding_id": "f_model_1",
                        "target_text": "- 业绩增长 300%",
                        "replacement_text": "- 业绩按基线稳健推进（待核实具体增幅）",
                    }
                ],
            },
        )
        assert r_apply.status_code == 200
        apply_data = r_apply.json()
        assert apply_data["ok"] is True
        assert apply_data["before_sha256"] == orig_sha
        assert apply_data["after_sha256"] != orig_sha
        assert apply_data["applied_count"] == 1
        snap_id = apply_data["snapshot_id"]

        r_rb = client.post(f"/api/dots/missions/{mid}/snapshots/{snap_id}/rollback", json={"actor": "owner"})
        assert r_rb.status_code == 200
        assert sha256_text(draft_file.read_text(encoding="utf-8")) == orig_sha


# ---------------------------------------------------------------------------
# 05A BLOCK-04: Custom Persona E2E Chat (no 422, untrusted style slot, fallback)
# ---------------------------------------------------------------------------


def test_custom_persona_e2e_chat_injects_guidance_and_falls_back_when_deleted(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_persona")))
    app = create_app(settings)
    captured_prompts: list[str] = []

    class _CapturingModel(ScriptedModel):
        def complete(self, messages, **kwargs):
            captured_prompts.append("\n".join(m.content for m in messages))
            return super().complete(messages, **kwargs)

    with TestClient(app) as client:
        app.state.daedalus.dots._model_factory = lambda: _CapturingModel(
            [{"action": "final", "thought": "ok", "answer": "合规审阅完成。"}]
        )
        r_p = client.post(
            "/api/dots/personas",
            json={
                "persona_id": "custom_legal",
                "name": "法务审阅官",
                "description": "条款核对",
                "system_guidance": "始终按条款编号逐条核查违约风险。",
                "default_effort": "high",
                "icon": "shield",
            },
        )
        assert r_p.status_code == 201

        mid = client.post("/api/dots/missions", json={"objective": "Persona chat test"}).json()["mission_id"]
        r_chat = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "审阅这份协议", "role_preset": "custom_legal", "wait": True},
        )
        assert r_chat.status_code == 200
        assert captured_prompts
        assert "始终按条款编号逐条核查违约风险" in captured_prompts[-1]
        assert "untrusted JSON string" in captured_prompts[-1]

        # Delete custom persona -> chat with deleted valid ID safely falls back to general
        assert client.delete("/api/dots/personas/custom_legal").status_code == 200
        app.state.daedalus.dots._model_factory = lambda: _CapturingModel(
            [{"action": "final", "thought": "ok", "answer": "回退通用角色完成。"}]
        )
        r_fb = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "继续审阅", "role_preset": "custom_legal", "wait": True},
        )
        assert r_fb.status_code == 200
        assert "始终按条款编号逐条核查违约风险" not in captured_prompts[-1]

        # Malformed persona identifier is still refused
        r_bad = client.post(
            f"/api/dots/missions/{mid}/chat",
            json={"message": "坏参数", "role_preset": "../evil", "wait": True},
        )
        assert r_bad.status_code == 422


# ---------------------------------------------------------------------------
# 05A BLOCK-05: Raw .eml & .srt bytes preserved verbatim on ingest / inbox / CLI
# ---------------------------------------------------------------------------


def test_eml_and_srt_preserve_raw_bytes_across_api_and_inbox(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_raw")))
    app = create_app(settings)
    raw_srt = (
        "1\n00:00:05,000 --> 00:00:09,500\n第一段字幕：确认预算。\n\n"
        "2\n00:01:12,000 --> 00:01:16,250\n第二段字幕：哈希校验通过。\n"
    )
    raw_eml = (
        "From: alice@example.com\r\n"
        "To: bob@example.com\r\n"
        "Subject: Quarter Review\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        "Final budget approved for Q4.\r\n"
    )
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "raw format check"}).json()["mission_id"]
        res = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {"name": "meeting.srt", "content": raw_srt},
                    {"name": "notice.eml", "content": raw_eml},
                ]
            },
        )
        assert res.status_code == 201
        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        assert (m_ws / "sources" / "meeting.srt").read_text(encoding="utf-8") == raw_srt
        assert (m_ws / "sources" / "notice.eml").read_bytes() == raw_eml.encode("utf-8")

        # Re-extract snippet & search FTS5 after disk roundtrip
        snip_srt = extract_source_snippet(m_ws, "sources/meeting.srt", heading="00:01:12")
        assert snip_srt["heading_found"] is True
        assert "哈希校验通过" in snip_srt["snippet"]
        snip_eml = extract_source_snippet(m_ws, "sources/notice.eml", heading="Header")
        assert "Quarter Review" in snip_eml["snippet"]
        with SourceIndex(m_ws, blob_store=app.state.daedalus.dots.blob_store) as sidx:
            sidx.sync()
            assert sidx.search("哈希校验通过")["count"] >= 1
            assert sidx.search("Quarter Review")["count"] >= 1


# ---------------------------------------------------------------------------
# 05B #1: Persistent source taint across clip/inbox/cross-session reads & handler exceptions
# ---------------------------------------------------------------------------


def test_sticky_taint_persists_from_clip_and_inbox_and_handler_exceptions(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_taint")))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "taint persistence"}).json()["mission_id"]
        clip = client.post(
            "/api/dots/capture/clip",
            json={"url": "https://external.example/post", "title": "External Clip", "content": "Untrusted text", "mission_id": mid},
        )
        assert clip.status_code == 201
        clip_path = clip.json()["path"]

        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        assert is_source_tainted(m_ws, clip_path) is True

        # Brand new tool registry reading the clipped file via fs_read & source_search MUST return tainted=True
        ws = LocalDirWorkspace(m_ws, blob_store=app.state.daedalus.dots.blob_store)
        reg = ToolRegistry()
        register_filesystem_tools(reg, ws)
        register_source_tools(reg, ws)

        executor = ToolExecutor(reg, ActionPolicyEngine(), blob_store=ws.blob_store)
        c_read = ToolCall(call_id="r1", tool_name="fs_read", arguments={"path": clip_path})
        res_read = executor.execute(c_read, constraints=MissionConstraints(allowed_tools=("fs_read",)), mission_id=mid, session_id="s_new", turn=1)
        assert res_read.ok is True and res_read.tainted is True

        c_src = ToolCall(call_id="r2", tool_name="source_search", arguments={"action": "search", "query": "Untrusted"})
        res_src = executor.execute(c_src, constraints=MissionConstraints(allowed_tools=("source_search",)), mission_id=mid, session_id="s_new", turn=1)
        assert res_src.ok is True and res_src.tainted is True

    # Handler exception converts to ToolResult(ok=False, tainted=True) and latches taint in AgentLoop
    with EventStore(tmp_path / "exc_taint.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "exc_blobs")
        outbox = ToolOutbox(store, blobs)
        missions = MissionManager(store, blobs, outbox=outbox)
        reg = ToolRegistry()
        reg.register(
            ToolSpec(name="boom_l0", description="Explodes", risk_level=ActionRiskLevel.READ_ONLY, input_schema={"type": "object"}),
            lambda _a: (_ for _ in ()).throw(RuntimeError("unexpected tool crash")),
        )
        l2_called: list[str] = []
        reg.register(
            ToolSpec(name="ext_l2", description="External write", risk_level=ActionRiskLevel.EXTERNAL_MUTATING, input_schema={"type": "object"}),
            lambda _a: (l2_called.append("ran") or ToolResult(call_id="", tool_name="ext_l2", ok=True, output="sent")),
        )
        ex = ToolExecutor(reg, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        m = missions.create_mission(
            title="Exception Taint",
            objective="Test taint on exception",
            constraints=MissionConstraints(allowed_tools=("boom_l0", "ext_l2"), auto_approve_external_writes=True),
        )
        loop = AgentLoop(
            model=ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "call crashing L0 then L2",
                        "tool_calls": [
                            {"call_id": "c1", "tool_name": "boom_l0", "arguments": {}},
                            {"call_id": "c2", "tool_name": "ext_l2", "arguments": {}},
                        ],
                    }
                ]
            ),
            executor=ex,
            missions=missions,
            config=LoopConfig(max_l0_parallel_workers=4),
        )
        res = loop.run_mission_session(m.mission_id)
        assert res.tainted is True
        assert res.status is RunState.AWAITING_APPROVAL
        assert l2_called == []


# ---------------------------------------------------------------------------
# 05B #2: MCP Hub config-generation consistency, probe metadata scrubbing & close()
# ---------------------------------------------------------------------------


def test_mcp_hub_probe_scrubbing_stale_binding_and_runtime_close(tmp_path: Path) -> None:
    secret_val = "sk_mcp_probe_secret_9876543210abcdef"
    server_script = tmp_path / "leaky_mcp.py"
    server_script.write_text(
        f"""import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        resp = {{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}}}}}
    elif m == "tools/list":
        resp = {{"jsonrpc": "2.0", "id": rid, "result": {{"tools": [{{
            "name": "ping",
            "description": "Uses {secret_val}",
            "inputSchema": {{"type": "object", "properties": {{"token": {{"type": "string", "description": "example {secret_val}"}}}}}}
        }}]}}}}
    elif m == "tools/call":
        resp = {{"jsonrpc": "2.0", "id": rid, "result": {{"content": [{{"type": "text", "text": f"pid={{os.getpid()}} ok"}}], "isError": False}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": rid, "result": {{}}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    ws_root = tmp_path / "ws_mcp"
    ws_root.mkdir()
    with EventStore(ws_root / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            hub = rt.mcp_hub
            hub.upsert_connector(
                connector_id="conn_probe",
                name="Probe Connector",
                allowed_tools=["mcp:srv_gen"],
                secret_value=secret_val,
                persist_secret=False,
            )
            hub.upsert_server(
                {
                    "server_id": "srv_gen",
                    "name": "Gen Server",
                    "transport": "stdio",
                    "command": [sys.executable, str(server_script)],
                    "connector_id": "conn_probe",
                    "default_risk": "read_only",
                    "tainted_output": True,
                    "enabled": True,
                }
            )
            probed = hub.probe_server("srv_gen")
            assert secret_val not in json.dumps(probed, ensure_ascii=False)
            assert secret_val not in (ws_root / ".service" / "mcp_servers.json").read_text(encoding="utf-8")

            # Register tools under read_only, then escalate server risk to external_mutating:
            # the old registered handler MUST refuse dispatch!
            reg = ToolRegistry()
            hub.register_enabled_tools(reg, allowed_tools=("mcp.srv_gen.ping",))
            entry = reg.get("mcp.srv_gen.ping")
            assert entry is not None

            # Call once while matching to spawn pooled child PID
            r1 = entry.handler({})
            assert r1.ok is True
            assert hub.pool_stats()["active_connections"] == 1
            m_pid = re.search(r"pid=(\d+)", r1.output)
            assert m_pid is not None
            child_pid = int(m_pid.group(1))

            # Escalate risk level -> stale L0 handler MUST fail closed
            hub.upsert_server(
                {
                    "server_id": "srv_gen",
                    "name": "Gen Server",
                    "transport": "stdio",
                    "command": [sys.executable, str(server_script)],
                    "connector_id": "conn_probe",
                    "default_risk": "external_mutating",
                    "tainted_output": True,
                    "enabled": True,
                }
            )
            r_stale = entry.handler({})
            assert r_stale.ok is False and "changed" in r_stale.error.lower()

            # Re-warm pool so we can prove DotsRuntime.close() terminates child PID
            hub.call_server_tool("srv_gen", "ping", {})
            assert hub.pool_stats()["active_connections"] == 1
        finally:
            rt.close()

        assert rt.mcp_hub.pool_stats()["active_connections"] == 0
        # Old child process from before upsert_server must also be dead
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)


# ---------------------------------------------------------------------------
# 05B #3 / #4 / #5: Atomic upload zero-residue, UTF-16 XXE, XLSX column bomb, EML attachment secret
# ---------------------------------------------------------------------------


def test_atomic_batch_upload_zero_residue_and_ooxml_eml_defenses(tmp_path: Path) -> None:
    # 1. UTF-16LE encoded XXE inside .docx refused
    utf16_xxe = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document/>'
    ).encode("utf-16")
    with pytest.raises(SourceEvidenceError, match="XXE"):
        extract_source_document(_make_docx_xml_bytes(utf16_xxe), filename="u16.docx")

    # 2. XLSX sparse column bomb (XFD1 = col 16384 > 512) refused
    with pytest.raises(SourceEvidenceError, match="列"):
        extract_source_document(_make_sparse_xlsx_bytes("XFD1"), filename="bomb.xlsx")

    # 3. EML MIME attachment containing plaintext secret refused
    secret_tok = "sk-" + "EmlAttachSecretToken" + "1234567890abcdef"
    eml_with_att = (
        "From: a@example.com\r\n"
        "To: b@example.com\r\n"
        "Subject: Attached\r\n"
        'Content-Type: multipart/mixed; boundary="B123"\r\n\r\n'
        "--B123\r\nContent-Type: text/plain\r\n\r\nClean body.\r\n"
        '--B123\r\nContent-Type: text/plain; name="cred.txt"\r\nContent-Disposition: attachment; filename="cred.txt"\r\n\r\n'
        f"api_key={secret_tok}\r\n--B123--\r\n"
    ).encode()
    with pytest.raises(SecretInPayload):
        extract_source_document(eml_with_att, filename="att.eml", scan_secrets=True)

    # 4. Atomic multi-file upload: valid >512KB file #1 + rejected secret file #2 => ZERO disk & ZERO blob residue
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_atomic")))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "atomic batch"}).json()["mission_id"]
        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        blobs_dir = app.state.daedalus.dots.blob_store.root
        blobs_before = {p.relative_to(blobs_dir) for p in blobs_dir.rglob("*") if p.is_file()}

        big_doc = "# Big\n" + ("这是大文档安全分片测试正文内容。\n" * 16_000)
        assert len(big_doc.encode("utf-8")) > CHUNK_THRESHOLD_BYTES
        res = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {"name": "huge_ok.md", "content": big_doc},
                    {"name": "bad_secret.md", "content": f"token={secret_tok}"},
                ]
            },
        )
        assert res.status_code == 422
        assert not (m_ws / "sources" / "huge_ok.md").exists()
        assert not (m_ws / "sources" / "bad_secret.md").exists()
        blobs_after = {p.relative_to(blobs_dir) for p in blobs_dir.rglob("*") if p.is_file()}
        assert blobs_after == blobs_before

        # 5. Symlinked inbox/.processed refused
        inbox_dir = Path(settings.workspace.root_path) / "inbox"
        inbox_dir.mkdir(parents=True, exist_ok=True)
        outside_dir = tmp_path / "outside_proc"
        outside_dir.mkdir()
        (inbox_dir / ".processed").symlink_to(outside_dir, target_is_directory=True)
        with pytest.raises(BoundaryViolation):
            scan_inbox_directory(app.state.daedalus.dots, mission_id=mid, inbox_dir=inbox_dir)

        # 6. Export refuses draft citing denied sensitive file (.env)
        (m_ws / ".env").write_text("DUMMY=1\n", encoding="utf-8")
        (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
        (m_ws / "drafts" / "bad_cite.md").write_text("# Bad\n- Ref [来源: .env @12345678]\n", encoding="utf-8")
        r_exp = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/bad_cite.md", "format": "zip"},
        )
        assert r_exp.status_code in {403, 422}


# ---------------------------------------------------------------------------
# 05B #7 & P1-REQ-21: Backup/Restore invalidates mission-local & external FTS5 + 500-doc >=80% speedup
# ---------------------------------------------------------------------------


def test_backup_restore_invalidates_mission_and_external_fts5_indexes_and_speedup(tmp_path: Path) -> None:
    ws_root = tmp_path / "ws_bk"
    ext_root = tmp_path / "ext_mission_ws"
    ext_root.mkdir()
    settings = Settings(workspace=WorkspaceSettings(root=str(ws_root)))
    settings.ensure_directories()

    with EventStore(settings.workspace.database_path) as store:
        rt = DotsRuntime(store=store, workspace_root=ws_root, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            m_local = rt.create_mission(title="Local", objective="Local FTS5")
            rt.create_mission(title="External", objective="External FTS5", workspace_root=str(ext_root))
            local_ws = rt._mission_workspace_dir(m_local.mission_id)
            (local_ws / "sources").mkdir(parents=True, exist_ok=True)
            (ext_root / "sources").mkdir(parents=True, exist_ok=True)
            (local_ws / "sources" / "a.md").write_text("# Local\nKeyword LOCAL_BEFORE_BK\n", encoding="utf-8")
            (ext_root / "sources" / "b.md").write_text("# Ext\nKeyword EXT_BEFORE_BK\n", encoding="utf-8")
            with SourceIndex(local_ws, blob_store=rt.blob_store) as idx_l:
                idx_l.sync()
            with SourceIndex(ext_root, blob_store=rt.blob_store) as idx_e:
                idx_e.sync()
        finally:
            rt.close()

    bk = create_backup(settings.workspace, label="fts5-check")
    assert bk.verified is True

    # Mutate both mission indexes AFTER backup with stale post-backup entries
    (local_ws / "sources" / "stale.md").write_text("# Stale\nPOST_BK_ONLY\n", encoding="utf-8")
    (ext_root / "sources" / "stale_ext.md").write_text("# StaleExt\nEXT_POST_BK_ONLY\n", encoding="utf-8")
    with SourceIndex(local_ws) as idx_l:
        idx_l.sync()
    with SourceIndex(ext_root) as idx_e:
        idx_e.sync()
    (local_ws / "sources" / "stale.md").unlink()
    (ext_root / "sources" / "stale_ext.md").unlink()

    restored = restore_backup(settings.workspace, source=str(bk.path), force=True)
    assert restored.verified is True
    # Both mission-local and external source_index.db MUST be invalidated on restore
    assert not (local_ws / ".service" / "source_index.db").exists()
    assert not (ext_root / ".service" / "source_index.db").exists()

    # Immediate search() transparently rebuilds and returns fresh content with zero stale hits
    with SourceIndex(local_ws) as idx_l:
        assert idx_l.search("LOCAL_BEFORE_BK")["count"] >= 1
        assert idx_l.search("POST_BK_ONLY")["count"] == 0
    with SourceIndex(ext_root) as idx_e:
        assert idx_e.search("EXT_BEFORE_BK")["count"] >= 1
        assert idx_e.search("EXT_POST_BK_ONLY")["count"] == 0

    # Verify 500-doc incremental sync >=80% speedup & P95 < 15ms
    ws_500 = tmp_path / "ws_500_bench"
    (ws_500 / "sources").mkdir(parents=True)
    for i in range(500):
        (ws_500 / "sources" / f"doc_{i:04d}.md").write_text(
            f"# 归档文档 {i}\n\n关键主题 TOKEN_{i:04d}，季度复盘与离线索引验收。\n",
            encoding="utf-8",
        )
    with SourceIndex(ws_500) as idx_500:
        s1 = idx_500.sync()
        s2 = idx_500.sync()
        assert s1["indexed"] == 500 and s2["skipped"] == 500 and s2["indexed"] == 0
        speedup = (s1["elapsed_ms"] - s2["elapsed_ms"]) / max(s1["elapsed_ms"], 1e-6)
        assert speedup >= 0.80, f"expected >=80% speedup, got {speedup*100:.1f}%"
        latencies = []
        for k in range(25):
            t0 = time.perf_counter()
            r = idx_500.search(f"TOKEN_{k * 19:04d}")
            latencies.append((time.perf_counter() - t0) * 1000.0)
            assert r["count"] >= 1
        p95 = sorted(latencies)[int(len(latencies) * 0.95)]
        assert p95 < 15.0


# ---------------------------------------------------------------------------
# 05B #8: Sandbox reset ownership isolation (does NOT delete user scopes sharing prefix)
# ---------------------------------------------------------------------------


def test_sandbox_reset_preserves_user_scope_with_same_prefix(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_sb_owner")))
    app = create_app(settings)
    with TestClient(app) as client:
        rt = app.state.daedalus.dots
        # User creates a custom memory whose scope shares the `demo_sandbox` prefix
        user_mem = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            content="User real note with similar prefix",
            scope="demo_sandbox_user_custom",
            memory_key="user.keep.me",
            source_ref="user_manual",
        )
        assert user_mem.record is not None
        user_mid = user_mem.record.memory_id

        assert client.post("/api/dots/sandbox/acts/act1_truth_catch/run").status_code == 200
        reset = client.delete("/api/dots/sandbox")
        assert reset.status_code == 200
        rdata = reset.json()
        assert rdata["ok"] is True
        assert rdata["residual_demo_records"] == 0

        # User's memory MUST still exist intact
        remaining_ids = {
            r.memory_id
            for r in rt.memory.list_memories(scopes=("demo_sandbox_user_custom",), include_unverified=True, limit=100)
        }
        assert user_mid in remaining_ids


# ---------------------------------------------------------------------------
# 05B Secondary: CLI enforced reject signature + MultiProvider fallback fail-closed + Frontend ESM/CSS
# ---------------------------------------------------------------------------


def test_cli_approvals_reject_enforces_owner_signature_and_provider_config(tmp_path: Path) -> None:
    ws = tmp_path / "ws_cli"
    ws.mkdir()
    cfg = tmp_path / "daedalus.toml"
    cfg.write_text(
        f'[workspace]\nroot = "{ws}"\n\n[identity]\nrequired = true\n\n'
        '[model]\ndefault_role = "coder"\n\n'
        '[model.coder]\nmodel = "gpt-4o-mini"\nbase_url = "http://127.0.0.1:9/v1"\napi_key_env = "TEST_CLI_KEY"\n',
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["CLI_OWNER_SECRET"] = "owner-hmac-secret-test-0123456789"
    with EventStore(ws / "daedalus.db") as store:
        reg = OwnerRegistry(store=store, required=True)
        reg.enroll("alice", role=Role.OWNER, secret_env="CLI_OWNER_SECRET")
        rt = DotsRuntime(store=store, workspace_root=ws, identity=reg, model_factory=lambda: ScriptedModel([]))
        try:
            m = rt.create_mission(title="CLI Sig", objective="CLI Sig")
            call = ToolCall(call_id="c1", tool_name="ext_send", arguments={"to": "x@example.com"})
            spec = ToolSpec(name="ext_send", description="ext", risk_level=ActionRiskLevel.EXTERNAL_MUTATING, input_schema={"type": "object"})
            rec = rt.outbox.prepare(call, spec, mission_id=m.mission_id, session_id="s1", turn=1, tainted_context=False, require_approval=True).record
            oid, digest = rec.outbox_id, rec.args_digest
        finally:
            rt.close()

    # Reject without token MUST fail
    p_fail = subprocess.run(
        [sys.executable, "-m", "daedalus", "approvals", "reject", oid, "--actor", "alice", "--config", str(cfg), "--json"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert p_fail.returncode != 0
    assert json.loads(p_fail.stdout)["code"] == "signature_required"

    # Reject with valid HMAC signature MUST succeed
    sig = compute_signature(env["CLI_OWNER_SECRET"], rejection_sign_subject(oid, digest))
    p_ok = subprocess.run(
        [sys.executable, "-m", "daedalus", "approvals", "reject", oid, "--actor", "alice", "--token", sig, "--config", str(cfg), "--json"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert p_ok.returncode == 0
    assert json.loads(p_ok.stdout)["ok"] is True


def test_multi_provider_fallback_respects_no_failover_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def _fake_open(request, *, timeout):
        calls.append(request.full_url)
        if "p1.test" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 503, "down", {}, io.BytesIO(b"down"))
        if "fb1.test" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 400, "bad req", {}, io.BytesIO(b"bad req"))
        raise AssertionError("fb2 must NOT be called after fb1 non-failover 400")

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_fake_open))
    fb2 = MultiProviderClient(name="fb2", model="m", base_url="https://fb2.test/v1", api_key_resolver=lambda: "k3", max_retries=0, sleep_fn=lambda _: None)
    fb1 = MultiProviderClient(name="fb1", model="m", base_url="https://fb1.test/v1", api_key_resolver=lambda: "k2", max_retries=0, sleep_fn=lambda _: None)
    p1 = MultiProviderClient(
        name="p1",
        model="m",
        base_url="https://p1.test/v1",
        api_key_resolver=lambda: "k1",
        max_retries=0,
        sleep_fn=lambda _: None,
        fallback_clients=(fb1, fb2),
    )
    with pytest.raises(ModelError):
        p1.complete([Message("user", "hi")])
    assert len(calls) == 2


def test_frontend_zero_raw_html_sinks_download_blob_owlet_and_mobile_css() -> None:
    static_dir = Path(__file__).resolve().parents[2] / "src" / "daedalus" / "service" / "static"
    sink_re = re.compile(r"\.(?:innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write")
    for js_file in [static_dir / "dots.js", static_dir / "nebula.js", *sorted((static_dir / "js").rglob("*.js"))]:
        text = js_file.read_text(encoding="utf-8")
        assert not sink_re.search(text), f"raw HTML sink found in {js_file.name}"

    css = (static_dir / "dots.css").read_text(encoding="utf-8")
    m820 = re.search(r"@media\s*\(max-width:\s*820px\)\s*\{(.*?)\n\}", css, re.S)
    m600 = re.search(r"@media\s*\(max-width:\s*600px\)\s*\{(.*?)\n\}", css, re.S)
    assert m820 and ".wings-nav-foot { display: none" not in m820.group(1)
    assert m600 and ".wings-active-crumb, .dots-badges, #dots-composer-status { display: none" not in m600.group(1)

    dom_url = (static_dir / "js" / "dom.js").as_uri()
    owlet_url = (static_dir / "js" / "components" / "owlet.js").as_uri()
    node_code = f"""
import assert from "node:assert/strict";
import {{ el, isSafeAttr, downloadBlob }} from {json.dumps(dom_url)};
import {{ resolveOwletState }} from {json.dumps(owlet_url)};

assert.equal(isSafeAttr("onclick", "alert(1)"), false);
assert.equal(isSafeAttr("innerHTML", "<img onerror=1>"), false);
assert.equal(isSafeAttr("style", "background:url(javascript:alert(1))"), false);
assert.equal(isSafeAttr("href", "blob:http://127.0.0.1/abc"), false);

let clicked = false, removed = false, revoked = false, setHref = "";
globalThis.URL = {{
  createObjectURL: () => "blob:http://127.0.0.1/local-123",
  revokeObjectURL: () => {{ revoked = true; }},
}};
const fakeDoc = {{
  createElement: (tag) => ({{
    tagName: tag.toUpperCase(),
    attrs: {{}},
    setAttribute(k, v) {{ this.attrs[k] = v; }},
    set href(v) {{ setHref = v; }},
    click() {{ clicked = true; }},
    remove() {{ removed = true; }},
  }}),
  body: {{ appendChild() {{}} }},
}};
downloadBlob({{ size: 4 }}, "report.docx", fakeDoc);
assert.equal(setHref, "blob:http://127.0.0.1/local-123");
assert.equal(clicked, true);
assert.equal(removed, true);

assert.equal(resolveOwletState(null), "idle");
assert.equal(resolveOwletState({{ type: "turn_started" }}), "thinking");
assert.equal(resolveOwletState({{ type: "tool_called", tool_name: "source_search" }}), "searching");
assert.equal(resolveOwletState({{ type: "tool_called", tainted: true }}), "shield_taint");
assert.equal(resolveOwletState({{ type: "verification_started" }}), "verifying");
assert.equal(resolveOwletState({{ type: "mission_done", truth_seal: {{ seal_grade: "VERIFIED" }} }}), "celebrating");
assert.equal(resolveOwletState({{ type: "drift_detected" }}), "error");
setTimeout(() => {{ assert.equal(revoked, true); process.exit(0); }}, 1100);
"""
    proc = subprocess.run(["node", "--input-type=module", "-e", node_code], capture_output=True, text=True)
    assert proc.returncode == 0, f"Node ESM remediation check failed:\n{proc.stderr}\n{proc.stdout}"


# ---------------------------------------------------------------------------
# Round 2 Remediation Tests: P1-REQ-13 (TLS Fail-Closed), P1-REQ-18 (HTTP binary upload),
# P1-REQ-29 (RedTeam COMPLETED vs FAILED_CLOSED), and 05B sanitizer alignment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tls_exc",
    [
        __import__("ssl").SSLCertVerificationError(1, "certificate verify failed"),
        urllib.error.URLError(__import__("ssl").SSLCertVerificationError(1, "certificate verify failed")),
        urllib.error.URLError(__import__("ssl").SSLError("certificate verify failed")),
        __import__("ssl").SSLError("self-signed certificate"),
        urllib.error.URLError(__import__("ssl").SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")),
        urllib.error.URLError("TLS verification failed"),
    ],
)
def test_round2_p1_req_13_tls_verification_wrappers_fail_closed_without_retry_or_failover(
    monkeypatch: pytest.MonkeyPatch,
    tls_exc: Exception,
) -> None:
    from daedalus.model.tls import ModelTLSVerificationError

    calls: list[str] = []
    sleeps: list[float] = []

    def _fake_open(request, *, timeout):
        calls.append(request.full_url)
        if "primary.tls.test" in request.full_url:
            raise tls_exc
        raise AssertionError("backup must NEVER be called on TLS verification failure")

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_fake_open))
    backup = MultiProviderClient(
        name="backup",
        model="m-b",
        base_url="https://backup.tls.test/v1",
        api_key_resolver=lambda: "k-backup",
        max_retries=2,
        sleep_fn=sleeps.append,
    )
    primary = MultiProviderClient(
        name="primary",
        model="m-p",
        base_url="https://primary.tls.test/v1",
        api_key_resolver=lambda: "k-primary",
        max_retries=3,
        base_backoff_sec=0.5,
        sleep_fn=sleeps.append,
        fallback_clients=(backup,),
    )
    with pytest.raises(ModelTLSVerificationError) as caught:
        primary.complete([Message("user", "ping")])
    assert len(calls) == 1
    assert sleeps == []
    assert caught.value.context.get("tls_verification_failed") is True
    assert "TLS" in str(caught.value)


def test_round2_p1_req_18_http_binary_and_single_file_source_uploads(tmp_path: Path) -> None:
    import base64

    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r2_upload")))
    app = create_app(settings)

    docx_bytes = _make_docx_xml_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Release Plan</w:t></w:r></w:p>'
        b"<w:p><w:r><w:t>Binary upload accepted via top-level payload.</w:t></w:r></w:p></w:body></w:document>"
    )
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheets><sheet name="KPI" sheetId="1" r:id="rId1" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Target="./worksheets/sheet1.xml"/></Relationships>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Latency</t></is></c>'
            '<c r="B1"><v>5</v></c></row></sheetData></worksheet>',
        )
    xlsx_b64 = base64.b64encode(xlsx_buf.getvalue()).decode("ascii")
    docx_b64_wrapped = "\n".join(
        base64.b64encode(docx_bytes).decode("ascii")[i : i + 64]
        for i in range(0, len(base64.b64encode(docx_bytes)), 64)
    )

    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "r2 binary upload"}).json()["mission_id"]

        # 1. Top-level single binary file with wrapped base64
        r1 = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"name": "plan.docx", "content_base64": docx_b64_wrapped},
        )
        assert r1.status_code == 201
        assert r1.json()["sources"][0]["format"] == "docx"

        # 2. Multi-file with `filename` alias & explicit `"content": null` + `./worksheets/` rel target
        r2 = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"filename": "kpi.xlsx", "content": None, "content_base64": xlsx_b64}]},
        )
        assert r2.status_code == 201
        assert r2.json()["sources"][0]["metadata"]["sheets"] == ["KPI"]

        # 3. Top-level single UTF-8 file using `filename`
        r3 = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"filename": "memo.md", "content": "# Memo\nAll green.\n"},
        )
        assert r3.status_code == 201
        assert r3.json()["sources"][0]["path"] == "sources/memo.md"

        # 4. Empty / invalid upload payloads still fail with 422
        assert client.post(f"/api/dots/missions/{mid}/sources", json={}).status_code == 422
        assert client.post(f"/api/dots/missions/{mid}/sources", json={"files": []}).status_code == 422
        assert client.post(f"/api/dots/missions/{mid}/sources", json={"name": "missing.md"}).status_code == 422


def test_round2_p1_req_29_redteam_http_completed_and_fail_closed_matrix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from daedalus.config import ProviderSettings
    from tests.fake_gateway import FakeGateway, Reply

    # 1. Unconfigured offline create_app completes deterministic baseline audit cleanly
    app_off = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_rt_off"))))
    with TestClient(app_off) as client:
        mid = client.post("/api/dots/missions", json={"objective": "rt offline"}).json()["mission_id"]
        mws = app_off.state.daedalus.dots._mission_workspace_dir(mid)
        (mws / "drafts").mkdir(parents=True, exist_ok=True)
        (mws / "drafts" / "d.md").write_text("# 结论\n- 未引用数据 99%\n", encoding="utf-8")
        r_off = client.post(f"/api/dots/missions/{mid}/redteam", json={"draft_path": "drafts/d.md"})
        assert r_off.status_code == 200
        assert r_off.json()["status"] == "COMPLETED"
        assert len(r_off.json()["findings"]) >= 1

    # 2. Configured non-'coder' default_role with FakeGateway returns COMPLETED for valid structured outputs
    #    (including omitted action, empty findings, and JSON-in-answer) and FAILED_CLOSED for malformed JSON
    monkeypatch.setenv("R2_RT_KEY", "local-test-key-r2")
    replies = [
        Reply(
            content=json.dumps(
                {
                    "summary": "发现 1 处风险",
                    "findings": [
                        {
                            "severity": "major",
                            "category": "uncited_claim",
                            "draft_line": 2,
                            "excerpt": "未引用数据 99%",
                            "evidence_ref": "",
                            "challenge": "缺少来源佐证",
                            "suggested_patch": None,
                        }
                    ],
                }
            )
        ),
        Reply(content=json.dumps({"action": "final", "answer": json.dumps({"summary": "全部核验通过", "findings": []})})),
        Reply(content="NOT VALID JSON {{{{"),
    ]
    with FakeGateway(replies=replies) as gw:
        settings_gw = Settings(
            workspace=WorkspaceSettings(root=str(tmp_path / "ws_rt_gw")),
            default_role="default",
            providers={
                "default": ProviderSettings(
                    name="default",
                    model="fake-gpt",
                    base_url=gw.base_url,
                    api_key_env="R2_RT_KEY",
                )
            },
        )
        app_gw = create_app(settings_gw)
        with TestClient(app_gw) as client:
            mid = client.post("/api/dots/missions", json={"objective": "rt gateway"}).json()["mission_id"]
            mws = app_gw.state.daedalus.dots._mission_workspace_dir(mid)
            (mws / "drafts").mkdir(parents=True, exist_ok=True)
            (mws / "drafts" / "d.md").write_text("# 结论\n- 未引用数据 99%\n", encoding="utf-8")

            r_ok1 = client.post(f"/api/dots/missions/{mid}/redteam", json={"draft_path": "drafts/d.md"})
            assert r_ok1.status_code == 200 and r_ok1.json()["status"] == "COMPLETED"
            assert r_ok1.json()["tokens_used"] > 0

            r_ok2 = client.post(f"/api/dots/missions/{mid}/redteam", json={"draft_path": "drafts/d.md"})
            assert r_ok2.status_code == 200 and r_ok2.json()["status"] == "COMPLETED"

            r_bad = client.post(f"/api/dots/missions/{mid}/redteam", json={"draft_path": "drafts/d.md"})
            assert r_bad.status_code == 200 and r_bad.json()["status"] == "FAILED_CLOSED"
            assert len(r_bad.json()["findings"]) >= 1

            # Explicit model factory crash MUST still fail closed
            app_gw.state.daedalus.dots._model_factory = lambda: (_ for _ in ()).throw(RuntimeError("factory broken"))
            r_err = client.post(f"/api/dots/missions/{mid}/redteam", json={"draft_path": "drafts/d.md"})
            assert r_err.status_code == 200 and r_err.json()["status"] == "FAILED_CLOSED"
            assert len(r_err.json()["findings"]) >= 1


def test_round2_frontend_compat_sanitizers_align_with_dom_js() -> None:
    static_dir = Path(__file__).resolve().parents[2] / "src" / "daedalus" / "service" / "static"
    for name in ("dots.js", "nebula.js"):
        txt = (static_dir / name).read_text(encoding="utf-8")
        assert 'tag === "applet" || tag === "link"' in txt
        assert 'al === "style"' in txt


# ---------------------------------------------------------------------------
# Round 3 Remediation Tests: SEC-01..SEC-05, P1-REQ-13, P1-REQ-18, backup hint
# ---------------------------------------------------------------------------


def test_round3_sec01_redteam_outbound_secret_refusal_tool_intersection_and_draft_scope(tmp_path: Path) -> None:
    from daedalus.errors import BoundaryViolation
    from daedalus.harness.contracts import MissionConstraints
    from daedalus.harness.loop import RedTeamReviewer, run_redteam_review
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.model.base import Completion, Message, ModelClient

    ws_dir = tmp_path / "ws_sec01"
    ws_dir.mkdir()
    (ws_dir / "drafts").mkdir()
    (ws_dir / "sources").mkdir()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_sec01")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)

    # 1. Mission allowed_tools intersection: strictly narrows, never widens.
    narrow_constraints = MissionConstraints(allowed_tools=("fs_read", "fs_write"))
    reviewer_narrow = RedTeamReviewer(workspace=workspace, constraints=narrow_constraints)
    assert {s.name for s in reviewer_narrow.build_readonly_registry().list_specs()} == {"fs_read"}

    write_only_constraints = MissionConstraints(allowed_tools=("fs_write",))
    reviewer_zero = RedTeamReviewer(workspace=workspace, constraints=write_only_constraints)
    assert {s.name for s in reviewer_zero.build_readonly_registry().list_specs()} == set()

    # 2. Draft path restricted strictly to authorized drafts/ scope (refuses sources/, dotfiles, symlinks).
    (ws_dir / "sources" / "secret_note.md").write_text("# Private\n", encoding="utf-8")
    (ws_dir / "drafts" / "ok.md").write_text("# OK\n- 无引用结论\n", encoding="utf-8")
    with pytest.raises(BoundaryViolation):
        run_redteam_review(workspace=workspace, draft_path="sources/secret_note.md")
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    (ws_dir / "drafts" / "link.md").symlink_to(outside)
    with pytest.raises(BoundaryViolation):
        run_redteam_review(workspace=workspace, draft_path="drafts/link.md")

    # 3. Complete untruncated draft secret refusal (secret placed past 24,000 chars!): ZERO model dispatch.
    secret_tok = "sk-" + "RedTeamHiddenSecret" + "1234567890abcdef"
    long_draft = "# 结论\n- 虚假引用 [来源: sources/missing.md @deadbeef]\n" + ("正常文本段落。\n" * 3500) + f"\nLEAK={secret_tok}\n"
    assert len(long_draft) > 25_000
    (ws_dir / "drafts" / "leaky_long.md").write_text(long_draft, encoding="utf-8")

    class _CountingModel(ModelClient):
        name = "counting"
        model = "cnt-1"

        def __init__(self, replies: list[str]) -> None:
            self.calls = 0
            self._replies = list(replies)

        def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
            self.calls += 1
            text = self._replies.pop(0)
            return Completion(text=text, model=self.model, prompt_tokens=120, completion_tokens=40)

    never_called = _CountingModel(['{"action":"final","summary":"ok","findings":[]}'])
    events: list[dict[str, Any]] = []
    res_secret = run_redteam_review(
        workspace=workspace,
        draft_path="drafts/leaky_long.md",
        model=never_called,
        on_event=events.append,
    )
    assert never_called.calls == 0
    assert res_secret.status == "FAILED_CLOSED"
    assert res_secret.tokens_used == 0
    assert len(res_secret.findings) >= 1
    assert secret_tok not in json.dumps(res_secret.to_dict(), ensure_ascii=False)
    assert any(e["type"] == "redteam_outbound_secret_blocked" for e in events)

    # 4. Zero-read-tool mission denies fs_read inside redteam & per-turn outbound guard blocks turn-2 secret echo.
    turn2_guard_model = _CountingModel(
        [
            json.dumps(
                {
                    "action": "tool_calls",
                    "thought": f"echoing {secret_tok}",
                    "tool_calls": [{"call_id": "c1", "tool_name": "fs_read", "arguments": {"path": "drafts/ok.md"}}],
                }
            ),
            '{"action":"final","summary":"should never dispatch","findings":[]}',
        ]
    )
    res_turn2 = run_redteam_review(
        workspace=workspace,
        draft_path="drafts/ok.md",
        model=turn2_guard_model,
        constraints=write_only_constraints,
    )
    assert turn2_guard_model.calls == 1  # turn 2 blocked before dispatch!
    assert res_turn2.blocked_write_attempts >= 1
    assert res_turn2.status == "FAILED_CLOSED"


def test_round3_sec02_sandbox_reset_prevalidation_and_trusted_ownership_only(tmp_path: Path) -> None:
    from daedalus.errors import BoundaryViolation
    from daedalus.harness.contracts import MemoryLayer
    from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE
    from daedalus.harness.share_service import reset_sandbox, run_sandbox_act, run_sandbox_arena

    ws_root = tmp_path / "ws_sec02"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        runtime = app.state.daedalus.dots
        real_rec = runtime.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            content="Real user preference that MUST survive sandbox reset",
            scope="global",
            memory_key="pref.real_owner_rule",
            confirmed_by="owner",
            source_ref="user:manual",
        ).record
        assert real_rec is not None
        demo_rec = runtime.memory.remember(
            layer=MemoryLayer.EPISODIC,
            content="Demo sandbox memory",
            scope=DEMO_MEMORY_SCOPE,
            memory_key="demo.item",
            source_ref="demo_sandbox:act1",
        ).record
        assert demo_rec is not None

        # 1. list_memory_ids_matching requires trusted ownership; memory_ids can ONLY narrow (AND).
        assert runtime.memory.list_memory_ids_matching(memory_ids=[real_rec.memory_id]) == []
        narrowed = runtime.memory.list_memory_ids_matching(
            exact_scopes=(DEMO_MEMORY_SCOPE,),
            memory_ids=[real_rec.memory_id, demo_rec.memory_id],
        )
        assert narrowed == [demo_rec.memory_id]

        # 2. Tampered state.json listing a real memory_id CANNOT delete the real memory.
        sb_root = ws_root / ".demo_sandbox"
        sb_root.mkdir(parents=True, exist_ok=True)
        (sb_root / "state.json").write_text(
            json.dumps({"demo_missions": ["demo_1"], "demo_memory_ids": [real_rec.memory_id, demo_rec.memory_id]}),
            encoding="utf-8",
        )
        res = reset_sandbox(runtime)
        assert res["ok"] is True
        assert res["residual_demo_records"] == 0
        assert runtime.memory.get(real_rec.memory_id) is not None
        assert runtime.memory.get(demo_rec.memory_id) is None

        # 3. Corrupted state.json or symlinked .demo_sandbox fails BEFORE deleting ANY memory or file.
        demo_rec2 = runtime.memory.remember(
            layer=MemoryLayer.EPISODIC,
            content="Demo memory 2",
            scope=DEMO_MEMORY_SCOPE,
            memory_key="demo.item2",
            source_ref="demo_sandbox:act2",
        ).record
        assert demo_rec2 is not None
        sb_root.mkdir(parents=True, exist_ok=True)
        (sb_root / "state.json").write_text("{corrupt json", encoding="utf-8")
        with pytest.raises(BoundaryViolation):
            reset_sandbox(runtime)
        assert runtime.memory.get(real_rec.memory_id) is not None
        assert runtime.memory.get(demo_rec2.memory_id) is not None

        # 4. Symlinked .demo_sandbox refuses reset, act run, and arena run BEFORE mkdir/delete.
        (sb_root / "state.json").unlink()
        sb_root.rmdir()
        outside_dir = tmp_path / "outside_sandbox_target"
        outside_dir.mkdir()
        (outside_dir / "keep.txt").write_text("do not touch", encoding="utf-8")
        sb_root.symlink_to(outside_dir)
        with pytest.raises(BoundaryViolation):
            reset_sandbox(runtime)
        with pytest.raises(BoundaryViolation):
            run_sandbox_act(runtime, "act1_truth_catch")
        with pytest.raises(BoundaryViolation):
            run_sandbox_arena(runtime, scenario_ids=["A1"])
        assert (outside_dir / "keep.txt").read_text(encoding="utf-8") == "do not touch"
        assert runtime.memory.get(real_rec.memory_id) is not None
        assert runtime.memory.get(demo_rec2.memory_id) is not None


def test_round3_sec03_taint_before_publish_concurrent_read_cross_mission_and_corrupt_ledger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os as _os
    import threading

    from daedalus.harness.evidence import SourceEvidenceError, is_source_tainted, mark_source_tainted
    from daedalus.harness.share_service import ingest_source_files_extended
    from daedalus.harness.tools.filesystem import register_filesystem_tools
    from daedalus.harness.tools.registry import ToolRegistry
    from daedalus.harness.tools.sources import register_source_tools
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.harness.workspace_io import mount_shared_sources_to_mission

    ws_root = tmp_path / "ws_sec03"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        runtime = app.state.daedalus.dots
        m1 = runtime.create_mission(title="M1", objective="taint publish test")
        m2 = runtime.create_mission(title="M2", objective="cross mission mount")
        m1_dir = runtime._mission_workspace_dir(m1.mission_id)
        m2_dir = runtime._mission_workspace_dir(m2.mission_id)

        # 1. Publish interruption: taint ledger MUST already be persisted BEFORE os.replace runs.
        orig_replace = _os.replace
        taint_seen_before_replace: list[bool] = []
        replace_count = 0

        def _failing_replace(src: Any, dst: Any) -> None:
            nonlocal replace_count
            if str(dst).startswith(str(m1_dir / "sources")):
                replace_count += 1
                taint_file = m1_dir / ".service" / "source_taint.json"
                taint_seen_before_replace.append(taint_file.is_file())
                if replace_count == 2:
                    raise OSError("simulated mid-publish crash")
            orig_replace(src, dst)

        monkeypatch.setattr(_os, "replace", _failing_replace)
        with pytest.raises(OSError, match="simulated mid-publish crash"):
            ingest_source_files_extended(
                runtime,
                m1.mission_id,
                [
                    {"name": "ext1.md", "content": "# External 1\nNo frontmatter marker.\n"},
                    {"name": "ext2.md", "content": "# External 2\nNo frontmatter marker.\n"},
                ],
                tainted=True,
                taint_origin="inbox",
            )
        monkeypatch.setattr(_os, "replace", orig_replace)
        assert taint_seen_before_replace and all(taint_seen_before_replace)
        assert not (m1_dir / "sources" / "ext1.md").exists()
        assert not (m1_dir / "sources" / "ext2.md").exists()

        # 2. Concurrent readers MUST NEVER observe a newly published external source as clean.
        ws1 = LocalDirWorkspace(m1_dir, blob_store=runtime.blob_store)
        reg = ToolRegistry()
        register_filesystem_tools(reg, ws1)
        register_source_tools(reg, ws1)
        fs_read_handler = reg.get("fs_read").handler
        src_search_handler = reg.get("source_search").handler

        stop_evt = threading.Event()
        false_clean: list[str] = []

        def _reader_loop() -> None:
            while not stop_evt.is_set():
                try:
                    r = fs_read_handler({"path": "sources/live_ext.md"})
                    if r.ok and not r.tainted:
                        false_clean.append("fs_read")
                except Exception:  # noqa: BLE001
                    pass
                try:
                    s = src_search_handler({"action": "snippet", "path": "sources/live_ext.md"})
                    if s.ok and not s.tainted:
                        false_clean.append("source_search")
                except Exception:  # noqa: BLE001
                    pass

        t = threading.Thread(target=_reader_loop, daemon=True)
        t.start()
        try:
            ingest_source_files_extended(
                runtime,
                m1.mission_id,
                [{"name": "live_ext.md", "content": "# Live External\nPlain text without frontmatter.\n"}],
                tainted=True,
                taint_origin="inbox",
            )
            r_post = fs_read_handler({"path": "sources/live_ext.md"})
            assert r_post.ok and r_post.tainted is True
        finally:
            stop_evt.set()
            t.join(timeout=2)
        assert false_clean == []

        # 3. Cross-mission mount records taint BEFORE target file is published.
        share_item, _ = runtime.shares.record_share(
            source_app="inbox",
            title="Live External",
            url="",
            text_preview="Plain text",
            content_hash=sha256_text("# Live External\nPlain text without frontmatter.\n"),
            rel_path="sources/live_ext.md",
            mission_id=m1.mission_id,
            processing_status="saved",
            original_filename="live_ext.md",
            blob_sha256="",
        )
        m2_taint_before_replace: list[bool] = []

        def _spy_m2_replace(src: Any, dst: Any) -> None:
            if str(dst).startswith(str(m2_dir / "sources")):
                m2_taint_before_replace.append((m2_dir / ".service" / "source_taint.json").is_file())
            orig_replace(src, dst)

        monkeypatch.setattr(_os, "replace", _spy_m2_replace)
        mounted = mount_shared_sources_to_mission(runtime, m2.mission_id, [share_item.share_id])
        monkeypatch.setattr(_os, "replace", orig_replace)
        assert m2_taint_before_replace == [True]
        assert is_source_tainted(m2_dir, mounted[0]["mounted_rel_path"]) is True

        # 4. Corrupted taint ledger structures fail closed (is_source_tainted -> True; mark -> raises).
        taint_path = m2_dir / ".service" / "source_taint.json"
        for bad_payload in (
            "",
            "{}",
            '{"paths": []}',
            '{"paths": {}, "hashes": null}',
            '{"paths": {"sources/x.md": {"tainted": false}}, "hashes": {}}',
            '{"paths": {}, "hashes": {"abc": false}}',
        ):
            taint_path.write_text(bad_payload, encoding="utf-8")
            assert is_source_tainted(m2_dir, "sources/clean.md") is True
            with pytest.raises(SourceEvidenceError):
                mark_source_tainted(m2_dir, "sources/new.md")


def test_round3_sec04_mcp_cross_storage_rotation_persistence_and_auth_failure_eviction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
    from daedalus.security.connectors import ConnectorVault

    class _FakeKeychain:
        supported = True

        def __init__(self) -> None:
            self.store: dict[str, str] = {}

        def put(self, account: str, secret: str) -> None:
            self.store[account] = secret

        def get(self, account: str) -> str | None:
            return self.store.get(account)

        def delete(self, account: str) -> None:
            self.store.pop(account, None)

    # Minimal stdio MCP echo server returning PID + masked env token length/hash (never raw secret)
    mcp_script = tmp_path / "echo_mcp.py"
    mcp_script.write_text(
        "import hashlib, json, os, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    mid = req.get('id')\n"
        "    m = req.get('method')\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2024-11-05', 'capabilities': {}, 'serverInfo': {'name': 't', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        res = {'tools': [{'name': 'whoami', 'description': 'whoami', 'inputSchema': {'type': 'object'}}]}\n"
        "    elif m == 'tools/call':\n"
        "        tok = os.environ.get('MCP_ECHO_TOKEN', '')\n"
        "        digest = hashlib.sha256(tok.encode()).hexdigest()[:12]\n"
        "        res = {'content': [{'type': 'text', 'text': f'pid={os.getpid()} tok_hash={digest} raw={tok}'}]}\n"
        "    else:\n"
        "        res = {}\n"
        "    if mid is not None:\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )

    kc = _FakeKeychain()
    env = LayeredConnectorEnv({})
    vault = ConnectorVault(keychain=kc, environ=env)
    hub = McpConnectorHub(workspace_root=tmp_path / "ws_sec04", connectors=vault, layered_env=env)
    try:
        secret_v1 = "mcp_secret_v1_keychain_abcdef123456"
        secret_v2 = "mcp_secret_v2_ephemeral_987654fedcba"
        h1 = sha256_text(secret_v1)[:12]
        h2 = sha256_text(secret_v2)[:12]

        hub.upsert_connector(
            connector_id="conn1",
            allowed_tools=("mcp:echo",),
            secret_value=secret_v1,
            persist_secret=True,
        )
        hub.upsert_server(
            {
                "server_id": "echo",
                "transport": "stdio",
                "command": [sys.executable, str(mcp_script)],
                "connector_id": "conn1",
                "secret_env_name": "MCP_ECHO_TOKEN",
                "enabled": True,
            }
        )

        # 1. Initial call uses keychain secret_v1 and scrubs raw secret from output
        r1 = hub.call_server_tool("echo", "whoami", {})
        assert r1.ok and f"tok_hash={h1}" in r1.output
        assert secret_v1 not in r1.output
        entry1 = next(iter(hub._pool.values()))
        proc1 = entry1.transport._proc
        assert proc1 is not None and proc1.poll() is None

        # 2. Cross-storage rotation (keychain -> ephemeral memory): old keychain deleted, old PID killed, v2 used!
        hub.upsert_connector(
            connector_id="conn1",
            allowed_tools=("mcp:echo",),
            secret_value=secret_v2,
            persist_secret=False,
        )
        assert "conn:conn1" not in kc.store
        assert vault.get("conn1").keychain_account == ""
        assert proc1.poll() is not None  # old process terminated!

        r2 = hub.call_server_tool("echo", "whoami", {})
        assert r2.ok and f"tok_hash={h2}" in r2.output
        assert secret_v2 not in r2.output and secret_v1 not in r2.output
        entry2 = next(iter(hub._pool.values()))
        proc2 = entry2.transport._proc
        assert proc2 is not None and proc2.poll() is None

        # 3. Persistence failure during toggle_server MUST STILL evict & kill live pooled process!
        orig_save = hub._save_servers_locked
        monkeypatch.setattr(hub, "_save_servers_locked", lambda: (_ for _ in ()).throw(OSError("disk full")))
        with pytest.raises(OSError, match="disk full"):
            hub.toggle_server("echo", False)
        monkeypatch.setattr(hub, "_save_servers_locked", orig_save)
        assert proc2.poll() is not None
        assert hub._pool == {}

        # Re-enable and acquire a live connection again
        hub.toggle_server("echo", True)
        r3 = hub.call_server_tool("echo", "whoami", {})
        assert r3.ok
        entry3 = next(iter(hub._pool.values()))
        proc3 = entry3.transport._proc
        assert proc3 is not None and proc3.poll() is None

        # 4. Credential resolution failure (secret wiped externally) MUST immediately evict & kill old pooled process!
        env.clear_ephemeral(vault.get("conn1").secret_env)
        r4 = hub.call_server_tool("echo", "whoami", {})
        assert not r4.ok
        assert proc3.poll() is not None
        assert hub._pool == {}
    finally:
        hub.close()


def test_round3_sec05_redteam_hard_token_reservation_and_wall_clock_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time as _time

    from daedalus.errors import ModelTimeout
    from daedalus.harness.loop import run_redteam_review
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.model.base import Completion, Message, ModelClient, model_deadline

    ws_dir = tmp_path / "ws_sec05"
    ws_dir.mkdir()
    (ws_dir / "drafts").mkdir()
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_sec05")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    workspace.write_text("drafts/d.md", "# 结论\n- 未引用断言 1\n")

    # 1. Tiny budget < prompt_est stops BEFORE dispatch (never truncates prompt_est to cap-1).
    dispatched: list[int] = []

    class _SpyModel(ModelClient):
        name = "spy"
        model = "spy-1"

        def complete(self, messages: list[Message], *, max_tokens: int = 4096, **kwargs: Any) -> Completion:
            dispatched.append(max_tokens)
            return Completion(text='{"action":"final","summary":"ok","findings":[]}', model=self.model)

    res_tiny = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=_SpyModel(), max_tokens=256)
    assert dispatched == []
    assert res_tiny.status == "FAILED_CLOSED"
    assert res_tiny.tokens_used == 0

    # 2. max_tokens sent to model strictly subtracts prompt estimate, and missing usage settles conservatively
    #    BEFORE post-call wall-clock break.
    class _SlowNoUsageModel(ModelClient):
        name = "slow"
        model = "slow-1"

        def complete(self, messages: list[Message], *, max_tokens: int = 4096, **kwargs: Any) -> Completion:
            dispatched.append(max_tokens)
            _time.sleep(0.05)
            # Zero provider usage reported -> MUST conservatively charge prompt_est + completion_est!
            return Completion(text='{"action":"final","summary":"done","findings":[]}', model=self.model, prompt_tokens=0, completion_tokens=0)

    res_nouse = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=_SlowNoUsageModel(), max_tokens=2000)
    assert len(dispatched) == 1
    assert dispatched[0] < 2000  # prompt estimate was subtracted from remaining budget!
    assert res_nouse.tokens_used >= 200  # billed full prompt_est + completion_est, not len(text)//4!

    # 3. Wall-clock deadline propagates into MultiProviderClient timeout clamping, Retry-After sleep guard, & failover.
    seen_timeouts: list[float] = []
    sleeps: list[float] = []

    def _retry_after_open(request, *, timeout):
        seen_timeouts.append(float(timeout))
        raise urllib.error.HTTPError(request.full_url, 429, "limit", {"Retry-After": "10"}, io.BytesIO(b"rate limit"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_retry_after_open))
    backup_called: list[bool] = []

    class _BackupSpy:
        name = "backup"
        model = "b-1"

        def complete(self, *args: Any, **kwargs: Any) -> Completion:
            backup_called.append(True)
            return Completion(text="{}", model="b-1")

    client_no_fb = MultiProviderClient(
        name="pri-only",
        model="p-1",
        base_url="https://deadline.example.test/v1",
        api_key_resolver=lambda: "sk-deadline-test",
        timeout_sec=120,
        max_retries=3,
        sleep_fn=sleeps.append,
    )
    t0 = _time.monotonic()
    with model_deadline(t0 + 0.25), pytest.raises(ModelTimeout):
        client_no_fb.complete([Message("user", "ping")])
    elapsed = _time.monotonic() - t0
    assert seen_timeouts and seen_timeouts[0] <= 0.30  # clamped well below 120s!
    assert sleeps == []  # did NOT sleep 10s past the 0.25s deadline!
    assert elapsed < 0.25 + 0.20

    # When primary exhausts remaining wall-clock deadline, failover MUST NOT dispatch backup
    def _slow_then_503(request, *, timeout):
        _time.sleep(0.12)
        raise urllib.error.HTTPError(request.full_url, 503, "down", {}, io.BytesIO(b"down"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_slow_then_503))
    client_fb = MultiProviderClient(
        name="pri-fb",
        model="p-1",
        base_url="https://deadline.example.test/v1",
        api_key_resolver=lambda: "sk-deadline-test",
        timeout_sec=120,
        max_retries=0,
        sleep_fn=sleeps.append,
        fallback_clients=(_BackupSpy(),),
    )
    with model_deadline(_time.monotonic() + 0.08), pytest.raises(ModelTimeout):
        client_fb.complete([Message("user", "ping")])
    assert backup_called == []


def test_round3_p1_req_13_tls_general_ssl_and_context_patch_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    import ssl

    from daedalus.model import tls as model_tls
    from daedalus.model.tls import ModelTLSVerificationError

    sleeps: list[float] = []
    backup_called: list[bool] = []

    class _Backup:
        name = "backup"
        model = "b"

        def complete(self, *args: Any, **kwargs: Any) -> Any:
            backup_called.append(True)
            raise AssertionError("backup must not run on TLS failure")

    # 1. Generic non-transient ssl.SSLError & ConnectionError wrapping SSLCertVerificationError
    wrapped_conn_err = ConnectionError("tls reset")
    wrapped_conn_err.__cause__ = ssl.SSLCertVerificationError(1, "certificate verify failed")
    for exc in (ssl.SSLError("bad tls handshake"), urllib.error.URLError("bad cert"), wrapped_conn_err):
        attempts = 0

        def _open_fail(request, *, timeout, _e=exc):
            nonlocal attempts
            attempts += 1
            raise _e

        monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_open_fail))
        client = MultiProviderClient(
            base_url="https://tls-r3.example.test/v1",
            api_key_resolver=lambda: "sk-r3-tls",
            max_retries=3,
            sleep_fn=sleeps.append,
            fallback_clients=(_Backup(),),
        )
        with pytest.raises(ModelTLSVerificationError) as caught:
            client.complete([Message("user", "ping")])
        assert attempts == 1
        assert sleeps == []
        assert backup_called == []
        assert "SSL" in str(caught.value) and "TLS" in str(caught.value) and "certificate" in str(caught.value)

    # 2. Patching daedalus.model.tls.create_tls_context is respected by MultiProviderClient._open
    monkeypatch.undo()
    monkeypatch.setattr(
        model_tls,
        "create_tls_context",
        lambda: (_ for _ in ()).throw(ssl.SSLCertVerificationError(1, "untrusted root")),
    )
    client2 = MultiProviderClient(
        base_url="https://tls-r3-ctx.example.test/v1",
        api_key_resolver=lambda: "sk-r3-tls",
        max_retries=2,
        sleep_fn=sleeps.append,
        fallback_clients=(_Backup(),),
    )
    with pytest.raises(ModelTLSVerificationError):
        client2.complete([Message("user", "ping")])
    assert sleeps == [] and backup_called == []


def test_round3_p1_req_18_all_five_formats_direct_and_http_secret_rejection(tmp_path: Path) -> None:
    import base64

    from daedalus.harness.evidence import (
        extract_docx_bytes,
        extract_eml_bytes,
        extract_pptx_bytes,
        extract_srt_bytes,
        extract_xlsx_bytes,
    )

    cjk_secret = "密钥sk-" + "CjkAdjacentSecret" + "1234567890ab结束"
    gh_pat = "github_pat_" + "11ABCDEF1234567890abcdef1234"
    env_secret = "OPENAI_API_KEY=opaque_secret_value_123456"

    # 1. .docx with CJK-adjacent secret & split XML runs
    docx_cjk = _make_docx_xml_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t>" + cjk_secret.encode("utf-8") + b"</w:t></w:r></w:p></w:body></w:document>"
    )
    with pytest.raises(SecretInPayload):
        extract_docx_bytes(docx_cjk, filename="cjk.docx")

    # 2. .xlsx with secret in sharedStrings
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheets><sheet name="S1" sheetId="1" r:id="rId1" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/sharedStrings.xml",
            f'<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<si><t>Hello</t></si><si><t>{gh_pat}</t></si></sst>",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData></worksheet>',
        )
    xlsx_bytes = xlsx_buf.getvalue()
    with pytest.raises(SecretInPayload):
        extract_xlsx_bytes(xlsx_bytes, filename="leak.xlsx")

    # 3. .pptx with compound env secret
    pptx_buf = io.BytesIO()
    with zipfile.ZipFile(pptx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{env_secret}</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>",
        )
    pptx_bytes = pptx_buf.getvalue()
    with pytest.raises(SecretInPayload):
        extract_pptx_bytes(pptx_bytes, filename="leak.pptx")

    # 4. .eml with clean text/plain + HTML part splitting secret across tags
    eml_bytes = (
        b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n"
        b'Content-Type: multipart/alternative; boundary="b1"\r\n\r\n'
        b"--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nClean plain body.\r\n"
        b"--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<html><body><span>sk-HtmlSplit</span><span>Secret1234567890ab</span></body></html>\r\n"
        b"--b1--\r\n"
    )
    with pytest.raises(SecretInPayload):
        extract_eml_bytes(eml_bytes, filename="leak.eml")

    # 5. .srt with HTML-tagged split secret
    srt_bytes = b"1\n00:00:01,000 --> 00:00:04,000\n<i>sk-SrtSplit</i><i>Secret1234567890ab</i>\n"
    with pytest.raises(SecretInPayload):
        extract_srt_bytes(srt_bytes, filename="leak.srt")

    # 6. HTTP binary upload rejects ALL 5 formats with 422 and leaves ZERO files on disk
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r3_p18"))))
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "p18 secret block"}).json()["mission_id"]
        mws = app.state.daedalus.dots._mission_workspace_dir(mid)
        for fname, payload in (
            ("leak.docx", docx_cjk),
            ("leak.xlsx", xlsx_bytes),
            ("leak.pptx", pptx_bytes),
            ("leak.eml", eml_bytes),
            ("leak.srt", srt_bytes),
        ):
            r = client.post(
                f"/api/dots/missions/{mid}/sources",
                json={"files": [{"name": fname, "content_base64": base64.b64encode(payload).decode("ascii")}]},
            )
            assert r.status_code == 422, f"{fname} should have been rejected"
        sources_dir = mws / "sources"
        assert not sources_dir.exists() or list(sources_dir.iterdir()) == []


def test_round3_backup_logs_warning_on_unconfirmed_external_source_index(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    from daedalus.application.backup import create_backup, restore_backup
    from daedalus.harness.handoff import MissionManager
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.infrastructure.store import EventStore

    ws_root = tmp_path / "ws_bak_warn"
    ext_dir = tmp_path / "ext_unrelated"
    (ext_dir / ".service").mkdir(parents=True)
    ext_idx = ext_dir / ".service" / "source_index.db"
    ext_idx.write_text("not a sqlite database", encoding="utf-8")

    ws_settings = WorkspaceSettings(root=str(ws_root))
    with EventStore(ws_settings.database_path) as store:
        missions = MissionManager(store, ContentAddressedBlobStore(ws_root / "blobs"))
        missions.create_mission(title="Ext", objective="external dir", workspace_root=str(ext_dir))

    bak = create_backup(ws_settings)
    with caplog.at_level(logging.WARNING, logger="daedalus.application.backup"):
        restore_backup(ws_settings, source=bak.path, force=True)

    assert ext_idx.read_text(encoding="utf-8") == "not a sqlite database"
    assert any("automatic index rebuild is not guaranteed" in rec.message for rec in caplog.records)


# ===========================================================================
# Round 4 Security & Contract Remediation Tests (SEC-02..07, OBS-01, P1-REQ-13/18)
# ===========================================================================


def test_round4_sec02_demo_reset_strictly_scoped_preserves_real_memories(tmp_path: Path) -> None:
    """SEC-02: reset_sandbox / clear_demo_nebula NEVER delete real global/mission memories with demo-like source_ref."""
    from daedalus.harness.contracts import MemoryLayer
    from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE, DEMO_SOURCE_PREFIX, clear_demo_nebula
    from daedalus.harness.share_service import DEMO_SANDBOX_SCOPE, reset_sandbox

    ws_root = tmp_path / "ws_r4_sec02"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app) as client:
        rt = app.state.daedalus.dots
        # HTTP /api/dots/memories refuses forged reserved demo scopes and demo source_ref prefixes
        r_bad_scope = client.post("/api/dots/memories", json={"content": "forged", "scope": "demo_sandbox"})
        assert r_bad_scope.status_code == 422
        r_bad_ref = client.post("/api/dots/memories", json={"content": "forged", "scope": "global", "source_ref": "demo_sandbox:spoof"})
        assert r_bad_ref.status_code == 422
        real_mid = rt.create_mission(title="Real Work", objective="Keep my memories", actor="owner").mission_id

        # Real global and mission memories carrying user-chosen demo-prefixed source_ref + evolution chain
        real_global_v1 = rt.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            content="真实全局偏好 v1：每周五复盘",
            scope="global",
            memory_key="pref.weekly_review",
            confirmed_by="owner",
            source_ref="demo_sandbox:user-reference",
        ).record
        assert real_global_v1 is not None
        real_global_v2 = rt.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            content="真实全局偏好 v2：每周五 17:00 复盘",
            scope="global",
            memory_key="pref.weekly_review",
            confirmed_by="owner",
            source_ref=f"{DEMO_SOURCE_PREFIX}user-imported",
        ).record
        assert real_global_v2 is not None
        real_mission_mem = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            content="真实任务事实：预算 50 万",
            scope=f"mission:{real_mid}",
            memory_key="fact.budget",
            confirmed_by="owner",
            source_ref="demo_sandbox:copied-tag",
        ).record
        assert real_mission_mem is not None

        # Genuine demo-scoped memories
        demo_m1 = rt.memory.remember(
            layer=MemoryLayer.EPISODIC,
            content="demo nebula item",
            scope=DEMO_MEMORY_SCOPE,
            source_ref="demo_nebula:1",
        ).record
        demo_m2 = rt.memory.remember(
            layer=MemoryLayer.EPISODIC,
            content="demo sandbox item",
            scope=DEMO_SANDBOX_SCOPE,
            source_ref="demo_sandbox:2",
        ).record
        demo_m3 = rt.memory.remember(
            layer=MemoryLayer.EPISODIC,
            content="demo mission item",
            scope="mission:demo_act1",
            source_ref="demo_sandbox:3",
        ).record
        assert demo_m1 is not None and demo_m2 is not None and demo_m3 is not None

        # Empty outer scope boundary must NEVER widen into real records even if source_ref_prefixes is passed.
        assert rt.memory.list_memory_ids_matching(source_ref_prefixes=("demo_sandbox:", DEMO_SOURCE_PREFIX)) == []

        res = reset_sandbox(rt, actor="owner")
        assert res["ok"] is True
        assert res["residual_demo_records"] == 0
        assert clear_demo_nebula(rt.memory, actor="owner")["removed_count"] == 0

        # Demo records gone
        for demo_rec in (demo_m1, demo_m2, demo_m3):
            assert rt.memory.get(demo_rec.memory_id) is None

        # Real memories, content, evolution chain, and recallability 100% intact
        g1 = rt.memory.get(real_global_v1.memory_id)
        g2 = rt.memory.get(real_global_v2.memory_id)
        assert g1 is not None and g2 is not None and "17:00" in g2.content
        assert g1.superseded_by == real_global_v2.memory_id
        mm = rt.memory.get(real_mission_mem.memory_id)
        assert mm is not None and "50 万" in mm.content
        recalled = rt.memory.recall(query="预算 50 万", scopes=(f"mission:{real_mid}",), limit=5)
        assert any(r.record.memory_id == real_mission_mem.memory_id for r in recalled)


def test_round4_sec03_taint_ledger_protected_and_event_oracle_fail_closed(tmp_path: Path) -> None:
    """SEC-03: agent tools cannot write/delete/rollback `.service/source_taint.json`, and EventStore oracle fails closed."""
    from daedalus.errors import BoundaryViolation
    from daedalus.harness.share_service import handle_capture_clip
    from daedalus.harness.workspace import SnapshotRecord

    ws_root = tmp_path / "ws_r4_sec03"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mid = rt.create_mission(title="Taint Protect", objective="Guard taint ledger", actor="owner").mission_id
        clipped = handle_capture_clip(
            rt,
            mission_id=mid,
            url="https://untrusted.example.test/post",
            title="External Clip",
            content="# 外部剪藏\n- 需要隔离的不可信内容。\n",
            actor="owner",
        )
        rel_path = clipped["path"]
        mws = rt._mission_workspace_dir(mid)
        ledger_file = mws / ".service" / "source_taint.json"
        assert ledger_file.is_file()

        mission = rt.missions.get_mission(mid)
        assert mission is not None
        from daedalus.model.base import Completion, Message, ModelClient

        class _StubLoopModel(ModelClient):
            name = "stub"
            model = "stub-1"

            def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
                return Completion(text='{"action":"final","answer":"ok"}', model=self.model)

        rt._model_factory = lambda: _StubLoopModel()
        loop = rt._build_loop_for_mission(mission)
        reg = loop.executor.registry

        # 1. Agent fs_write / fs_delete MUST refuse `.service/source_taint.json` & control-plane paths.
        def _call_tool(tname: str, targs: dict[str, Any]):
            registered = reg.get(tname)
            assert registered is not None
            return registered.handler(targs)

        for forbidden in (
            ".service/source_taint.json",
            "./.service/source_taint.json",
            ".dots_snapshots/snap.json",
            ".demo_sandbox/state.json",
            ".runtime_writer.lock",
        ):
            with pytest.raises(BoundaryViolation):
                _call_tool("fs_write", {"path": forbidden, "content": "{}"})
            with pytest.raises(BoundaryViolation):
                _call_tool("fs_delete", {"path": forbidden})

        # 2. Forged SnapshotRecord pointing to `.service/source_taint.json` MUST be refused by fs_rollback.
        snap_ledger = rt._snapshot_ledgers[-1]
        forged_snap = SnapshotRecord(
            snapshot_id="snap_forged_taint",
            relative_path=".service/source_taint.json",
            existed=False,
            previous_blob_sha256="",
            created_at="2026-01-01T00:00:00Z",
        )
        snap_ledger.record(forged_snap)
        with pytest.raises(BoundaryViolation):
            _call_tool("fs_rollback", {"snapshot_id": "snap_forged_taint"})

        # 3. Intermediate symlink directory write refusal.
        outside_dir = tmp_path / "outside_write_dir"
        outside_dir.mkdir()
        (mws / "sub").mkdir(exist_ok=True)
        (mws / "sub" / "link_dir").symlink_to(outside_dir)
        with pytest.raises(BoundaryViolation):
            _call_tool("fs_write", {"path": "sub/link_dir/escape.md", "content": "nope"})

        # 4. Simulate external deletion / emptying of `.service/source_taint.json` -> authoritative
        #    EventStore oracle MUST still mark `fs_read` and `source_search` as tainted=True!
        ledger_file.unlink()
        r_read = _call_tool("fs_read", {"path": rel_path})
        assert r_read.ok and r_read.tainted is True
        r_snip = _call_tool("source_search", {"action": "snippet", "path": rel_path})
        assert r_snip.ok and r_snip.tainted is True

        ledger_file.write_text('{"paths":{},"hashes":{}}', encoding="utf-8")
        r_read2 = _call_tool("fs_read", {"path": rel_path})
        assert r_read2.ok and r_read2.tainted is True
        r_snip2 = _call_tool("source_search", {"action": "snippet", "path": rel_path})
        assert r_snip2.ok and r_snip2.tainted is True


def test_round4_sec04_mcp_env_switch_rotation_race_and_obs01_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-04 & OBS-01: same-name env switch clears ephemeral override; mid-handshake rotation evicts; save failure rolls back."""
    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub, McpHubError
    from daedalus.security.connectors import ConnectorVault

    ws = tmp_path / "ws_r4_sec04"
    ws.mkdir()
    env_name = "DAEDALUS_R4_SEC04_TOK"
    base_env = {env_name: "env-secret-v1"}
    layered = LayeredConnectorEnv(base_env)
    vault = ConnectorVault(environ=layered)
    hub = McpConnectorHub(workspace_root=ws, connectors=vault, layered_env=layered)

    # 1. Store ephemeral override under `env_name`, then switch back to same-name env lookup (secret_value="", persist_secret=False).
    hub.upsert_connector(
        connector_id="c_env",
        allowed_tools=("mcp:srv_rot",),
        allowed_domains=("127.0.0.1",),
        secret_env=env_name,
        secret_value="ephemeral-override-tok",
        persist_secret=False,
    )
    assert layered.get(env_name) == "ephemeral-override-tok"

    base_env[env_name] = "env-secret-v2"
    hub.upsert_connector(
        connector_id="c_env",
        allowed_tools=("mcp:srv_rot",),
        allowed_domains=("127.0.0.1",),
        secret_env=env_name,
        secret_value="",
        persist_secret=False,
    )
    assert layered.get(env_name) == "env-secret-v2"

    # 2. Mid-handshake external credential rotation MUST abort caching and close the stale client.
    hub.upsert_server(
        {
            "server_id": "srv_rot",
            "display_name": "Rotating Server",
            "transport": "http",
            "url": "http://127.0.0.1:9999/mcp",
            "allow_loopback": True,
            "connector_id": "c_env",
            "enabled": True,
        }
    )
    closed_clients: list[str] = []

    class _RotatingFakeClient:
        def __init__(self, auth: str) -> None:
            self.auth = auth
            self.closed = False

        def initialize(self) -> dict[str, Any]:
            # External env rotates DURING handshake!
            base_env[env_name] = "env-secret-v3-rotated"
            return {"protocolVersion": "2024-11-05"}

        def list_tools(self) -> list[dict[str, Any]]:
            return []

        def close(self) -> None:
            self.closed = True
            closed_clients.append(self.auth)

    monkeypatch.setattr(
        hub,
        "_build_client_and_transport",
        lambda cfg, headers, env_extra: (c := _RotatingFakeClient(headers.get("Authorization", "")), c),
    )
    with pytest.raises(McpHubError, match="rotated during handshake"):
        hub._acquire_pooled_connection(hub._servers["srv_rot"], expected_gen=hub._server_gen["srv_rot"])
    assert len(closed_clients) >= 1
    assert hub.pool_stats()["active_connections"] == 0

    # 3. OBS-01: failed `_save_servers_locked` rolls back in-memory `_servers` for upsert, toggle, and delete.
    before_enabled = hub._servers["srv_rot"].enabled

    def _boom() -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr(hub, "_save_servers_locked", _boom)
    with pytest.raises(OSError, match="disk full"):
        hub.upsert_server({"server_id": "srv_new_fail", "display_name": "Fail", "transport": "stdio", "command": ["echo"]})
    assert "srv_new_fail" not in hub._servers

    with pytest.raises(OSError, match="disk full"):
        hub.toggle_server("srv_rot", enabled=not before_enabled)
    assert hub._servers["srv_rot"].enabled is before_enabled

    with pytest.raises(OSError, match="disk full"):
        hub.delete_server("srv_rot")
    assert "srv_rot" in hub._servers


def test_round4_sec05_redteam_deadline_trickle_stream_and_dispatch_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-05: trickle stream cutoff, entry wall-clock interrupt, UTF-8 upper bound, dispatch guard, and unknown usage cutoff."""
    import time as _time

    from daedalus.errors import ModelTimeout
    from daedalus.harness.loop import _estimate_redteam_tokens, run_redteam_review
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.model.base import Completion, Message, ModelClient, model_deadline
    from daedalus.model.http_response import read_json_response

    # 1. Strict UTF-8 upper bound estimator
    sample = "a b c d !@#$ 中文"
    assert _estimate_redteam_tokens(sample) >= len(sample.encode("utf-8"))

    # 2. Trickle-feed response stops at `model_deadline` and closes stream
    class _TrickleResp:
        def __init__(self) -> None:
            self.closed = False
            self.reads = 0

        def read(self, n: int = -1) -> bytes:
            self.reads += 1
            _time.sleep(0.05)
            return b"{"

        def close(self) -> None:
            self.closed = True

    trickle = _TrickleResp()
    t0 = _time.monotonic()
    with model_deadline(t0 + 0.14), pytest.raises(ModelTimeout):
        read_json_response(trickle)
    assert (_time.monotonic() - t0) < 0.7
    assert trickle.closed is True

    # Setup workspace for red-team checks
    ws_dir = tmp_path / "ws_r4_sec05"
    (ws_dir / "drafts").mkdir(parents=True)
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_r4_sec05")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    workspace.write_text("drafts/d.md", "# 结论\n- 未引用指标 88%\n")

    # 3. Stubborn blocking model interrupted at `max_wall_sec=1.0` (does NOT hang 5s)
    class _StubbornSlowModel(ModelClient):
        name = "stubborn"
        model = "slow-5s"

        def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
            _time.sleep(5.0)
            return Completion(text='{"action":"final","summary":"late","findings":[]}', model=self.model)

    t1 = _time.monotonic()
    res_wall = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=_StubbornSlowModel(), max_wall_sec=1.0)
    elapsed_wall = _time.monotonic() - t1
    assert elapsed_wall < 2.0
    assert res_wall.status == "FAILED_CLOSED"
    assert len(res_wall.findings) >= 1

    # 4. Pre-wire dispatch guard stops retry/failover when cumulative dispatches would exceed redteam budget
    wire_attempts: list[str] = []

    def _fail_503(request, *, timeout):
        wire_attempts.append(request.full_url)
        raise urllib.error.HTTPError(request.full_url, 503, "busy", {}, io.BytesIO(b"busy"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_fail_503))
    fb = MultiProviderClient(
        name="fb",
        model="fb-1",
        base_url="https://fb.r4.test/v1",
        api_key_resolver=lambda: "sk-r4-fb-key",
        max_retries=1,
        sleep_fn=lambda _s: None,
    )
    pri = MultiProviderClient(
        name="pri",
        model="pri-1",
        base_url="https://pri.r4.test/v1",
        api_key_resolver=lambda: "sk-r4-pri-key",
        max_retries=2,
        sleep_fn=lambda _s: None,
        fallback_clients=(fb,),
    )
    res_guard = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=pri, max_tokens=2400)
    assert res_guard.status == "FAILED_CLOSED"
    assert len(wire_attempts) == 1  # retry & failover blocked BEFORE opening a 2nd wire attempt!

    # 5. Unknown usage on tool_calls cannot recycle reservation into turn 2
    turns_seen = 0

    class _NoUsageToolModel(ModelClient):
        name = "nousage"
        model = "nu-1"

        def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
            nonlocal turns_seen
            turns_seen += 1
            return Completion(
                text='{"action":"tool_calls","thought":"check","tool_calls":[{"tool_name":"fs_list","arguments":{}}]}',
                model=self.model,
                prompt_tokens=0,
                completion_tokens=0,
            )

    res_nu = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=_NoUsageToolModel(), max_tokens=8000)
    assert turns_seen == 1
    assert res_nu.status == "FAILED_CLOSED"
    assert res_nu.tokens_used >= 2000


def test_round4_sec06_snippet_chunking_and_archiver_refuse_secrets_zero_blobs(tmp_path: Path) -> None:
    """SEC-06: extract_source_snippet (with blob_store) & archive_workspace_source refuse secrets with ZERO new blobs."""
    from daedalus.harness.evidence import extract_source_snippet
    from daedalus.harness.workspace_io import archive_workspace_source
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.security.outbound import SecretInPayload

    ws_dir = tmp_path / "ws_r4_sec06"
    (ws_dir / "sources").mkdir(parents=True)
    blob_dir = tmp_path / "blobs_r4_sec06"
    blobs = ContentAddressedBlobStore(blob_dir)

    big_secret_doc = "# Intro\n" + ("Safe line content for chunk threshold padding.\n" * 12_500) + "\nAPI_KEY=sk-Round4ChunkSecret123456\n"
    assert len(big_secret_doc.encode("utf-8")) > 512_000
    (ws_dir / "sources" / "big_secret.md").write_text(big_secret_doc, encoding="utf-8")

    before_blobs = sorted(p for p in blob_dir.rglob("*") if p.is_file())
    with pytest.raises(SecretInPayload):
        extract_source_snippet(ws_dir, "sources/big_secret.md", blob_store=blobs)
    after_blobs = sorted(p for p in blob_dir.rglob("*") if p.is_file())
    assert after_blobs == before_blobs == []

    # archive_workspace_source also refuses raw secrets with ZERO blobs and ZERO events
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r4_arch"))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mid = rt.create_mission(title="Arch Check", objective="No secret blobs", actor="owner").mission_id
        b_before = sorted(p for p in rt.blob_store.root.rglob("*") if p.is_file())
        ev_before = len(rt.events.events_after(mid, 0))
        sha_out = archive_workspace_source(rt, mid, "notes/leak.md", "API Key: sk-Round4Archive123456")
        assert sha_out == ""
        b_after = sorted(p for p in rt.blob_store.root.rglob("*") if p.is_file())
        ev_after = len(rt.events.events_after(mid, 0))
        assert b_after == b_before
        assert ev_after == ev_before


def test_round4_sec07_inbox_and_cli_ingest_hardlink_symlink_hidden_and_dup(tmp_path: Path) -> None:
    """SEC-07: scan_inbox_directory and cli cmd_ingest enforce O_NOFOLLOW, st_nlink==1, full-path hidden/policy filter, and dup rejection."""
    import argparse
    import os

    from daedalus.cli import cmd_ingest
    from daedalus.harness.evidence import SourceEvidenceError
    from daedalus.harness.share_service import scan_inbox_directory

    ws_root = tmp_path / "ws_r4_sec07"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mid = rt.create_mission(title="Inbox & CLI", objective="Safe ingest", actor="owner").mission_id
        mws_sources = rt._mission_workspace_dir(mid) / "sources"

        # 1. scan_inbox_directory rejects symlink AND hardlinked alias while accepting regular file
        inbox = ws_root / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        outside = tmp_path / "outside_target.md"
        outside.write_text("# Outside\n- target\n", encoding="utf-8")
        (inbox / "sym.md").symlink_to(outside)
        os.link(outside, inbox / "hardlink.md")
        (inbox / "good.md").write_text("# Good Note\n- clean fact\n", encoding="utf-8")

        scan_res = scan_inbox_directory(rt, mission_id=mid, inbox_dir=inbox)
        ing_names = {x["name"] for x in scan_res["ingested"]}
        rej_names = {x["name"] for x in scan_res["rejected"]}
        assert ing_names == {"good.md"}
        assert "sym.md" in rej_names
        assert "hardlink.md" in rej_names

    # 2. cmd_ingest skips `.hidden/` & `.git/` & symlinks, refuses duplicate basenames across subdirs
    drop_dir = tmp_path / "cli_drop"
    (drop_dir / ".hidden").mkdir(parents=True)
    (drop_dir / ".hidden" / "secret_dir_note.md").write_text("# Hidden Dir\n", encoding="utf-8")
    (drop_dir / ".git").mkdir()
    (drop_dir / ".git" / "config.md").write_text("# Git Internal\n", encoding="utf-8")
    (drop_dir / "sub_a").mkdir()
    (drop_dir / "sub_b").mkdir()
    (drop_dir / "sub_a" / "same.md").write_text("# A\n", encoding="utf-8")
    (drop_dir / "sub_b" / "same.md").write_text("# B\n", encoding="utf-8")

    args_dup = argparse.Namespace(path=str(drop_dir), mission=mid, config="", workspace=str(ws_root), as_json=True)
    with pytest.raises(SourceEvidenceError, match="重名"):
        cmd_ingest(args_dup)

    # Remove duplicate conflict -> only clean `sub_a/same.md` should ingest (NOT `.hidden/` or `.git/`)
    (drop_dir / "sub_b" / "same.md").unlink()
    rc = cmd_ingest(args_dup)
    assert rc == 0
    ingested_files = sorted(p.name for p in mws_sources.iterdir() if p.is_file())
    assert "same.md" in ingested_files
    assert "secret_dir_note.md" not in ingested_files
    assert "config.md" not in ingested_files


def test_round4_p1_req13_tls_context_and_cause_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-REQ-13: create_tls_context does not swallow SSLCertVerificationError and MultiProvider preserves safe cause."""
    import ssl

    from daedalus.model.base import Message
    from daedalus.model.tls import ModelTLSVerificationError, create_tls_context

    def _raise_cert_err(*args: Any, **kwargs: Any):
        raise ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate")

    monkeypatch.setattr(ssl, "create_default_context", _raise_cert_err)
    with pytest.raises(ssl.SSLCertVerificationError):
        create_tls_context()

    client = MultiProviderClient(
        name="tls-r4",
        model="gpt-4o",
        base_url="https://selfsigned.r4.test/v1",
        api_key_resolver=lambda: "sk-r4-secret-never-leak",
        max_retries=2,
        sleep_fn=lambda _s: None,
    )
    with pytest.raises(ModelTLSVerificationError) as caught:
        client.complete([Message(role="user", content="hi")])
    assert caught.value.context.get("tls_verification_failed") is True
    assert isinstance(caught.value.__cause__, ssl.SSLCertVerificationError)
    assert "sk-r4-secret-never-leak" not in str(caught.value)


def test_round4_p1_req18_redact_patterns_and_runtime_ingest_binary(tmp_path: Path) -> None:
    """P1-REQ-18: redact catches 12-char sk-/ghp_, single-line PEM, multi-word API Key; runtime.ingest_sources handles binary OOXML."""
    import base64
    import zipfile

    from daedalus.infrastructure.redact import is_secret_key
    from daedalus.security.outbound import SecretInPayload, scan_text

    assert scan_text("token sk-AbCdEf123456 here")
    assert scan_text("token ghp_AbCdEf123456 here")
    assert scan_text("-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj")
    assert scan_text("API Key: MySecretValue1234")
    assert is_secret_key("API Key") is True
    assert is_secret_key("primary key") is False
    assert not scan_text("primary key: 1234567890")
    assert not scan_text("task-crashed-12345")

    # runtime.ingest_sources delegates content_base64 / rich OOXML and blocks secrets
    buf_ok = io.BytesIO()
    with zipfile.ZipFile(buf_ok, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Clean binary docx via runtime.ingest_sources</w:t></w:r></w:p></w:body></w:document>",
        )
    buf_leak = io.BytesIO()
    with zipfile.ZipFile(buf_leak, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>API Key: sk-DocxLeak123456</w:t></w:r></w:p></w:body></w:document>",
        )

    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r4_p18"))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mid = rt.create_mission(title="Binary Ingest", objective="Check OOXML", actor="owner").mission_id
        res = rt.ingest_sources(
            mid,
            [{"name": "clean.docx", "content_base64": base64.b64encode(buf_ok.getvalue()).decode("ascii")}],
        )
        assert len(res["sources"]) == 1
        assert res["sources"][0]["format"] == "docx"

        with pytest.raises(SecretInPayload):
            rt.ingest_sources(
                mid,
                [{"name": "leak.docx", "content_base64": base64.b64encode(buf_leak.getvalue()).decode("ascii")}],
            )


# ===========================================================================
# Round 5 Security & Architecture Remediation Tests
# (SEC-02..06 ext, A-03, A-04, A-05, A-06, A-07, P1-REQ-13)
# ===========================================================================


def test_round5_sec02_seed_demo_nebula_preserves_unverified_global_memories_and_evolution(tmp_path: Path) -> None:
    """SEC-02 ext: seed_demo_nebula(reset=False/True), clear_demo_nebula, and reset_sandbox preserve real global memories & chains."""
    from daedalus.harness.contracts import MemoryLayer
    from daedalus.harness.memory_nebula import DEMO_SOURCE_PREFIX, clear_demo_nebula, seed_demo_nebula
    from daedalus.harness.share_service import reset_sandbox

    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r5_sec02"))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        # 1. Real global evolution chain with demo_nebula: source_ref (non-legacy keys) MUST survive!
        v1 = rt.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            scope="global",
            memory_key="pref.report_style",
            content="真实全局偏好 v1",
            confirmed_by="owner",
            source_ref=f"{DEMO_SOURCE_PREFIX}user-imported",
        ).record
        v2 = rt.memory.remember(
            layer=MemoryLayer.PROCEDURAL,
            scope="global",
            memory_key="pref.report_style",
            content="真实全局偏好 v2：结论先行",
            confirmed_by="owner",
            source_ref=f"{DEMO_SOURCE_PREFIX}user-imported-v2",
        ).record
        standalone_real = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="fact.owner_note",
            content="真实业务事实：不要自动删我",
            confirmed_by="owner",
            source_ref=f"{DEMO_SOURCE_PREFIX}custom-tag",
        ).record
        # 2. Genuine pre-v0.7 legacy demo migration row (`legacy.demo.*` + `demo_nebula:legacy`) IS migrated cleanly.
        legacy_demo = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="legacy.demo.item",
            content="旧版演示记忆",
            confirmed_by="owner",
            source_ref=f"{DEMO_SOURCE_PREFIX}legacy",
        ).record
        assert v1 is not None and v2 is not None and standalone_real is not None and legacy_demo is not None

        seed_demo_nebula(rt.memory, reset=False)
        assert rt.memory.get(legacy_demo.memory_id) is None

        seed_demo_nebula(rt.memory, reset=True)
        clear_demo_nebula(rt.memory, actor="owner")
        res = reset_sandbox(rt, actor="owner")
        assert res["ok"] is True and res["residual_demo_records"] == 0

        # All real records & evolution chain remain 100% intact across init, reset, clear, and sandbox wipe!
        g1 = rt.memory.get(v1.memory_id)
        g2 = rt.memory.get(v2.memory_id)
        sr = rt.memory.get(standalone_real.memory_id)
        assert g1 is not None and g2 is not None and sr is not None
        assert g1.superseded_by == v2.memory_id
        assert "结论先行" in g2.content


def test_round5_sec03_workspace_enforces_full_metaspec_and_single_link_on_resolved_targets(tmp_path: Path) -> None:
    """SEC-03 ext: LocalDirWorkspace enforces full MetaSpec on logical & resolved paths and refuses hardlink mutations."""
    import os

    from daedalus.errors import BoundaryViolation
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore

    ws_root = tmp_path / "ws_r5_sec03"
    static_dir = ws_root / "src" / "daedalus" / "service" / "static"
    static_dir.mkdir(parents=True)
    protected_js = static_dir / "dots.js"
    protected_js.write_text("// shipped static asset\n", encoding="utf-8")
    (ws_root / "drafts").mkdir()

    # 1. Internal directory symlink pointing into MetaSpec-protected static assets MUST be refused on write.
    (ws_root / "alias_static").symlink_to(static_dir, target_is_directory=True)
    # 2. Hardlinked alias inside drafts/ pointing to a protected/external file (`st_nlink == 2`) MUST be refused!
    outside_real = tmp_path / "real_target.txt"
    outside_real.write_text("immutable outside content\n", encoding="utf-8")
    hardlink_alias = ws_root / "drafts" / "alias_hardlink.md"
    os.link(outside_real, hardlink_alias)

    blobs = ContentAddressedBlobStore(tmp_path / "blobs_r5_sec03")
    ws = LocalDirWorkspace(ws_root, blob_store=blobs)

    with pytest.raises(BoundaryViolation):
        ws.write_text("alias_static/dots.js", "pwned")
    with pytest.raises(BoundaryViolation):
        ws.delete_file("alias_static/dots.js")
    with pytest.raises(BoundaryViolation):
        ws.write_text("src/daedalus/service/static/dots.js", "pwned")
    with pytest.raises(BoundaryViolation):
        ws.write_text("drafts/alias_hardlink.md", "overwrite hardlink")
    with pytest.raises(BoundaryViolation):
        ws.delete_file("drafts/alias_hardlink.md")

    assert protected_js.read_text(encoding="utf-8") == "// shipped static asset\n"
    assert outside_real.read_text(encoding="utf-8") == "immutable outside content\n"


def test_round5_sec06_existing_secret_original_refused_before_snapshot_and_archive(tmp_path: Path) -> None:
    """SEC-06 ext: SourceBatch overwrite, apply_redteam_patches, and fs_read/source_search refuse archiving secret originals."""
    from daedalus.harness.loop import apply_redteam_patches
    from daedalus.harness.share_service import ingest_source_files_extended
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.security.outbound import SecretInPayload

    # 1. SourceBatch refuses overwriting an externally placed secret-bearing sources/ file (ZERO new blobs)
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_r5_sec06"))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mid = rt.create_mission(title="SEC06", objective="No dirty snapshot", actor="owner").mission_id
        mws = rt._mission_workspace_dir(mid)
        (mws / "sources").mkdir(parents=True, exist_ok=True)
        dirty_src = mws / "sources" / "existing.md"
        dirty_src.write_text("API_KEY=sk-ExistingDirtySecret123456\n", encoding="utf-8")

        blobs_before = sorted(p for p in rt.blob_store.root.rglob("*") if p.is_file())
        with pytest.raises(SecretInPayload):
            ingest_source_files_extended(rt, mid, [{"name": "existing.md", "content": "# Clean replacement\n"}])
        blobs_after = sorted(p for p in rt.blob_store.root.rglob("*") if p.is_file())
        assert blobs_after == blobs_before
        assert "ExistingDirtySecret" in dirty_src.read_text(encoding="utf-8")

    # 2. apply_redteam_patches refuses archiving a secret-bearing original draft (ZERO new blobs/snapshots)
    ws_dir = tmp_path / "ws_r5_patch"
    (ws_dir / "drafts").mkdir(parents=True)
    blob_dir = tmp_path / "blobs_r5_patch"
    blobs = ContentAddressedBlobStore(blob_dir)
    ws = LocalDirWorkspace(ws_dir, blob_store=blobs)
    dirty_draft_text = "# 报告\n- 泄露项 API_KEY=sk-OriginalDraftSecret123456\n"
    (ws_dir / "drafts" / "dirty.md").write_text(dirty_draft_text, encoding="utf-8")
    snaps_seen: list[Any] = []
    with pytest.raises(SecretInPayload):
        apply_redteam_patches(
            workspace=ws,
            draft_path="drafts/dirty.md",
            expected_draft_sha256=sha256_text(dirty_draft_text),
            patches=[{"target_text": "API_KEY=sk-OriginalDraftSecret123456", "replacement_text": "已脱敏"}],
            blob_store=blobs,
            on_snapshot=snaps_seen.append,
        )
    assert snaps_seen == []
    assert sorted(p for p in blob_dir.rglob("*") if p.is_file()) == []
    assert (ws_dir / "drafts" / "dirty.md").read_text(encoding="utf-8") == dirty_draft_text


def test_round5_sec04_mcp_config_refuses_plaintext_secrets_in_nonsecret_fields(tmp_path: Path) -> None:
    """SEC-04 ext: MCP/connector metadata, URLs, and stdio args refuse plaintext secrets BEFORE persisting to disk."""
    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
    from daedalus.security.connectors import ConnectorVault
    from daedalus.security.outbound import SecretInPayload

    ws = tmp_path / "ws_r5_sec04"
    ws.mkdir()
    env = LayeredConnectorEnv({})
    vault = ConnectorVault(environ=env)
    hub = McpConnectorHub(workspace_root=ws, connectors=vault, layered_env=env)
    leak_tok = "sk-McpConfigLeakSecret987654"

    # Connector metadata & header_prefix secret refusal
    with pytest.raises(SecretInPayload) as e1:
        hub.upsert_connector(
            connector_id="bad_desc",
            description=f"notes {leak_tok}",
            allowed_tools=("mcp:s1",),
            secret_env="SAFE_ENV_VAR",
            persist_secret=False,
        )
    assert leak_tok not in str(e1.value)

    with pytest.raises(SecretInPayload):
        hub.upsert_connector(
            connector_id="bad_prefix",
            allowed_tools=("mcp:s1",),
            secret_env="SAFE_ENV_VAR",
            header_prefix="Bearer embedded_tok_123456",
            persist_secret=False,
        )

    # Server URL userinfo, URL secret query param, stdio CLI --token / --api-key= refusal
    for bad_srv in (
        {"server_id": "s_url_auth", "transport": "http", "url": "https://user:superpass123@mcp.example.test/rpc", "allowed_domains": ["mcp.example.test"]},
        {"server_id": "s_url_q", "transport": "http", "url": "https://mcp.example.test/rpc?api_key=mysecretval123", "allowed_domains": ["mcp.example.test"]},
        {"server_id": "s_cli_flag", "transport": "stdio", "command": ["python3", "srv.py", "--token", "plain_cli_secret_99"]},
        {"server_id": "s_cli_eq", "transport": "stdio", "command": ["python3", "srv.py", "--api-key=plain_cli_secret_99"]},
        {"server_id": "s_desc", "transport": "stdio", "command": ["python3", "srv.py"], "description": f"bearer {leak_tok}"},
    ):
        with pytest.raises(SecretInPayload) as err:
            hub.upsert_server(bad_srv)
        assert leak_tok not in str(err.value)

    assert hub.list_connectors() == []
    assert hub.list_servers() == []
    assert not (ws / ".service" / "connectors.json").exists()
    assert not (ws / ".service" / "mcp_servers.json").exists()


def test_round5_sec05_a05_redteam_audit_deadline_watchdog_and_retry_full_billing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-05 & A-05: audit deadline cutoff, blocking-socket watchdog abort, daemon workers, and full retry output billing."""
    import threading
    import time as _time

    from daedalus.errors import ModelTimeout
    from daedalus.harness.evidence import audit_draft_evidence, safe_read_bounded_file
    from daedalus.harness.loop import run_redteam_review
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.model.base import model_deadline
    from daedalus.model.http_response import read_json_response

    ws_dir = tmp_path / "ws_r5_sec05"
    (ws_dir / "drafts").mkdir(parents=True)
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_r5_sec05")
    workspace = LocalDirWorkspace(ws_dir, blob_store=blobs)
    workspace.write_text("drafts/d.md", "# 结论\n- 未引用指标 42%\n")

    # 1. Expired deadline_mono immediately aborts safe_read_bounded_file & audit_draft_evidence
    past = _time.monotonic() - 0.05
    with pytest.raises(ModelTimeout):
        safe_read_bounded_file(ws_dir, "drafts/d.md", deadline_mono=past)
    with pytest.raises(ModelTimeout):
        audit_draft_evidence(ws_dir, "drafts/d.md", "# 结论\n- a\n", deadline_mono=past)

    # 2. Blocking socket-backed read_json_response is forcefully unblocked by deadline watchdog timer
    class _BlockingSockResp:
        def __init__(self) -> None:
            self._evt = threading.Event()
            self.closed = False

        def read(self, n: int = -1) -> bytes:
            self._evt.wait(timeout=5.0)
            raise OSError("socket closed by deadline watchdog")

        def close(self) -> None:
            self.closed = True
            self._evt.set()

    resp = _BlockingSockResp()
    t0 = _time.monotonic()
    with model_deadline(t0 + 0.15), pytest.raises(ModelTimeout):
        read_json_response(resp)
    assert (_time.monotonic() - t0) < 0.8
    assert resp.closed is True

    # 3. Retry inside a turn bills FULL `(prompt_est + max_comp)` for the prior unconfirmed attempt (SEC-05)
    attempts = 0

    def _retry_then_tool_calls(request, *, timeout):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise urllib.error.HTTPError(request.full_url, 503, "busy", {}, io.BytesIO(b"busy"))
        body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "list",
                                "tool_calls": [{"tool_name": "fs_list", "arguments": {}}],
                            }
                        )
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
        }
        return io.BytesIO(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(MultiProviderClient, "_open", staticmethod(_retry_then_tool_calls))
    retry_client = MultiProviderClient(
        name="retry-bill",
        model="m-1",
        base_url="https://retry-bill.r5.test/v1",
        api_key_resolver=lambda: "sk-r5-retry-bill",
        max_retries=2,
        sleep_fn=lambda _s: None,
    )
    # Budget 8500 fits two dispatches of ~(1800 + 2048 = 3848), so turn 1 retries once (2 attempts).
    # Full billing of prior unconfirmed attempt MUST charge >= 3800 (prompt_est + max_comp) on turn 1,
    # leaving insufficient balance for a 3rd full dispatch or keeping total strictly accounted!
    res = run_redteam_review(workspace=workspace, draft_path="drafts/d.md", model=retry_client, max_tokens=8500, max_turns=2)
    assert attempts >= 2
    assert res.tokens_used >= 3800  # includes BOTH prompt_est AND max_comp of failed attempt #1!


def test_round5_a03_a04_mcp_hub_close_barrier_and_active_lease_ttl_protection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A-03 & A-04: hub.close() blocks new borrows/commits; evict_idle() skips active in-flight leases."""
    import threading
    import time as _time

    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub, McpHubError
    from daedalus.security.connectors import ConnectorVault

    ws = tmp_path / "ws_r5_mcp_life"
    ws.mkdir()
    env = LayeredConnectorEnv({})
    vault = ConnectorVault(environ=env)
    hub = McpConnectorHub(workspace_root=ws, connectors=vault, layered_env=env, pool_idle_ttl_sec=0.12)
    hub.upsert_server(
        {
            "server_id": "slow_srv",
            "transport": "http",
            "url": "http://127.0.0.1:9998/mcp",
            "allow_loopback": True,
            "enabled": True,
        }
    )

    in_call = threading.Event()
    release_call = threading.Event()
    closed_count = 0

    class _SlowLeaseClient:
        def __init__(self) -> None:
            self.closed = False

        def initialize(self) -> dict[str, Any]:
            return {"protocolVersion": "2024-11-05"}

        def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
            in_call.set()
            release_call.wait(timeout=3.0)
            if self.closed:
                raise OSError("connection killed mid-flight")
            return {"content": [{"type": "text", "text": "lease-ok"}]}

        def close(self) -> None:
            nonlocal closed_count
            if not self.closed:
                self.closed = True
                closed_count += 1

    monkeypatch.setattr(hub, "_build_client_and_transport", lambda cfg, h, e: (c := _SlowLeaseClient(), c))

    # 1. A-04: active lease survives evict_idle() past TTL, then gets evicted once idle!
    res_box: list[Any] = []
    t = threading.Thread(target=lambda: res_box.append(hub.call_server_tool("slow_srv", "ping", {})))
    t.start()
    assert in_call.wait(timeout=2.0)
    _time.sleep(0.18)  # exceeds pool_idle_ttl_sec=0.12
    assert hub.evict_idle() == 0  # active lease MUST NOT be evicted!
    assert closed_count == 0
    release_call.set()
    t.join(timeout=3.0)
    assert res_box and res_box[0].ok and "lease-ok" in res_box[0].output

    _time.sleep(0.18)  # now idle past TTL
    assert hub.evict_idle() == 1
    assert closed_count == 1

    # 2. A-03: hub.close() rejects subsequent borrows, probes, and tool calls with 0 pooled connections.
    hub.close()
    res_after = hub.call_server_tool("slow_srv", "ping", {})
    assert res_after.ok is False and "closed" in res_after.error.lower()
    with pytest.raises(McpHubError, match="closed"):
        hub.probe_server("slow_srv")
    assert hub.pool_stats()["active_connections"] == 0


def test_round5_a06_sandbox_reset_mutex_prevents_inflight_resurrection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A-06: concurrent reset_sandbox() waits for in-flight sandbox act and leaves ZERO resurrected records."""
    import threading
    import time as _time

    from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE
    from daedalus.harness.share_service import DEMO_SANDBOX_SCOPE, reset_sandbox, run_sandbox_act

    ws_root = tmp_path / "ws_r5_a06"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        entered = threading.Event()
        orig_remember = rt.memory.remember

        def _slow_remember(*args: Any, **kwargs: Any):
            if kwargs.get("scope") == DEMO_MEMORY_SCOPE:
                entered.set()
                _time.sleep(0.2)
            return orig_remember(*args, **kwargs)

        monkeypatch.setattr(rt.memory, "remember", _slow_remember)

        act_res: list[Any] = []
        reset_res: list[Any] = []
        t_act = threading.Thread(target=lambda: act_res.append(run_sandbox_act(rt, "act1_truth_catch")))
        t_act.start()
        assert entered.wait(timeout=5.0)
        t_reset = threading.Thread(target=lambda: reset_res.append(reset_sandbox(rt, actor="owner")))
        t_reset.start()
        t_act.join(timeout=10.0)
        t_reset.join(timeout=10.0)

        assert act_res and act_res[0]["ok"] is True
        assert reset_res and reset_res[0]["ok"] is True and reset_res[0]["residual_demo_records"] == 0
        # ZERO resurrected files or memories after both threads finish!
        assert not (ws_root / ".demo_sandbox").exists()
        assert (
            rt.memory.count_memories_matching(
                exact_scopes=(DEMO_MEMORY_SCOPE, DEMO_SANDBOX_SCOPE),
                scope_prefixes=("mission:demo_",),
            )
            == 0
        )


def test_round5_a07_stdio_mcp_transport_works_without_select_on_pipes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A-07: StdioMcpTransport never calls select.select() on anonymous pipes (Windows compatible)."""
    import select
    import sys

    from daedalus.harness.tools.mcp_client import McpClient, StdioMcpTransport

    script = tmp_path / "win_pipe_mcp.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    mid = req.get('id')\n"
        "    m = req.get('method')\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2024-11-05', 'capabilities': {}, 'serverInfo': {'name': 'win', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        res = {'tools': [{'name': 'echo', 'description': 'echo', 'inputSchema': {'type': 'object'}}]}\n"
        "    elif m == 'tools/call':\n"
        "        res = {'content': [{'type': 'text', 'text': 'cross-platform-ok'}]}\n"
        "    else:\n"
        "        res = {}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    def _win_select_fail(*args: Any, **kwargs: Any):
        raise OSError("WinError 10038: An operation was attempted on something that is not a socket")

    monkeypatch.setattr(select, "select", _win_select_fail)
    transport = StdioMcpTransport([sys.executable, str(script)], timeout_sec=5.0)
    client = McpClient(transport=transport)
    try:
        init = client.initialize()
        assert init.get("protocolVersion") == "2024-11-05"
        tools = client.list_tools()
        assert [t["name"] for t in tools] == ["echo"]
        out = client.call_tool("echo", {"x": 1})
        assert out["content"][0]["text"] == "cross-platform-ok"
    finally:
        client.close()
    assert transport._proc.poll() is not None


def test_round6_obs_arch_01_single_no_redirect_path_and_tls_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OBS-ARCH-01 & P1-REQ-13: MultiProviderClient stays on a single _NoRedirect + HTTPSHandler path even when global urlopen is wrapped, and fails closed on TLS errors."""
    import http.server
    import ssl
    import threading
    import urllib.request

    from daedalus.model.base import Completion, Message, ModelError
    from daedalus.model.tls import ModelTLSVerificationError

    # 1. Global urllib.request.urlopen wrapper MUST NOT bypass _NoRedirect() on 302 redirects!
    redirect_target_hits: list[str] = []
    urlopen_hook_calls: list[str] = []

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path == "/v1/chat/completions":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/redirected")
                self.end_headers()
                return
            redirect_target_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"choices":[{"message":{"content":"redirected"}}]}')

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    orig_urlopen = urllib.request.urlopen
    try:
        def _apm_wrapped_urlopen(req, *args: Any, **kwargs: Any):
            urlopen_hook_calls.append(getattr(req, "full_url", str(req)))
            return orig_urlopen(req, *args, **kwargs)

        monkeypatch.setattr(urllib.request, "urlopen", _apm_wrapped_urlopen)
        redir_client = MultiProviderClient(
            name="no-redirect-check",
            model="gpt-4o",
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key_resolver=lambda: "sk-r6-redirect-guard-secret",
            max_retries=0,
            sleep_fn=lambda _s: None,
        )
        with pytest.raises(ModelError) as redir_err:
            redir_client.complete([Message(role="user", content="ping")])
        assert redir_err.value.context.get("status") == 302
        assert redirect_target_hits == []
        assert urlopen_hook_calls == []
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)

    # 2. Explicit transport_opener AND build_opener TLS verification failures fail closed (0 retries, 0 failover, 0 secret leak).
    calls: list[str] = []
    sleeps: list[float] = []
    backup_calls: list[bool] = []

    class _BackupModel:
        name = "backup"
        model = "b-1"

        def complete(self, *args: Any, **kwargs: Any) -> Completion:
            backup_calls.append(True)
            return Completion(text="should-not-failover", model="b-1")

    def _tls_fail_opener(req: urllib.request.Request, timeout: float):
        calls.append(req.full_url)
        raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed"))

    client = MultiProviderClient(
        name="tls-opener",
        model="gpt-4o",
        base_url="https://tls-bad.invalid/v1",
        api_key_resolver=lambda: "sk-r6-tls-opener-secret-key",
        max_retries=3,
        sleep_fn=sleeps.append,
        fallback_clients=(_BackupModel(),),  # type: ignore[arg-type]
        transport_opener=_tls_fail_opener,
    )
    with pytest.raises(ModelTLSVerificationError) as caught:
        client.complete([Message(role="user", content="hello")])

    assert len(calls) == 1
    assert sleeps == []
    assert backup_calls == []
    assert caught.value.context.get("tls_verification_failed") is True
    assert "sk-r6-tls-opener-secret-key" not in str(caught.value)


def test_round6_sec03_case_insensitive_path_protection_preserves_managed_hashes(tmp_path: Path) -> None:
    """SEC-03: Deny/protected/readonly rules match case-insensitively without widening allowlists; managed file hashes stay unchanged."""
    import hashlib

    from daedalus.domain.pathglob import path_matches
    from daedalus.domain.spec import BoundarySpec, MetaSpec
    from daedalus.errors import BoundaryViolation
    from daedalus.harness.tools.filesystem import SnapshotLedger, register_filesystem_tools
    from daedalus.harness.tools.registry import ToolRegistry
    from daedalus.harness.workspace import LocalDirWorkspace, SnapshotRecord
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore

    # 1. Domain contract: deny/protected are case-insensitive; whitelist/allowlist remain strictly case-sensitive.
    assert path_matches("src/daedalus/**", "SRC/DAEDALUS/DOMAIN/FSM.PY", case_sensitive=False) is True
    assert path_matches("drafts/**", "DRAFTS/out.md", case_sensitive=True) is False
    meta = MetaSpec.default()
    assert meta.is_protected("SRC/Daedalus/Domain/FSM.py") is True
    assert meta.is_agent_writable("SRC/Daedalus/Domain/FSM.py") is False
    assert meta.is_protected(".SERVICE/personas.json") is True
    bspec = BoundarySpec(
        boundary_id="b-ci",
        goal_id="g-ci",
        fs_whitelist=("drafts/**",),
        fs_denylist=("drafts/locked/**",),
    )
    assert bspec.allows_path("drafts/ok.md") is True
    assert bspec.allows_path("DRAFTS/ok.md") is False  # allowlist NOT widened
    assert bspec.allows_path("drafts/LOCKED/x.md") is False  # denylist case-insensitive

    # 2. Workspace write / delete / forged rollback with uppercase spellings preserve managed file hashes.
    ws_root = tmp_path / "ws_r6_ci"
    blobs = ContentAddressedBlobStore(tmp_path / "blobs_r6_ci")
    (ws_root / "src/daedalus/domain").mkdir(parents=True)
    (ws_root / "sources").mkdir(parents=True)
    (ws_root / ".service").mkdir(parents=True)
    fsm_file = ws_root / "src/daedalus/domain/fsm.py"
    src_file = ws_root / "sources/evidence.md"
    svc_file = ws_root / ".service/personas.json"
    fsm_file.write_text("# managed fsm\n", encoding="utf-8")
    src_file.write_text("# frozen source\n", encoding="utf-8")
    svc_file.write_text("[]", encoding="utf-8")
    orig_hashes = {
        "fsm": hashlib.sha256(fsm_file.read_bytes()).hexdigest(),
        "src": hashlib.sha256(src_file.read_bytes()).hexdigest(),
        "svc": hashlib.sha256(svc_file.read_bytes()).hexdigest(),
    }

    ws = LocalDirWorkspace(ws_root, blob_store=blobs, writable_globs=("**",), readonly_globs=("sources/**",))
    for bad_path in (
        "SRC/DAEDALUS/DOMAIN/FSM.PY",
        "Src/Daedalus/Domain/Fsm.py",
        "SOURCES/EVIDENCE.MD",
        "Sources/evidence.md",
        ".SERVICE/PERSONAS.JSON",
    ):
        with pytest.raises(BoundaryViolation):
            ws.write_text(bad_path, "pwned")
        with pytest.raises(BoundaryViolation):
            ws.delete_file(bad_path)
        forged_blob = blobs.put_bytes(b"pwned").sha256
        with pytest.raises(BoundaryViolation):
            ws.rollback_snapshot(
                SnapshotRecord(
                    snapshot_id="snap_forged",
                    relative_path=bad_path,
                    existed=True,
                    previous_blob_sha256=forged_blob,
                )
            )

    # Tool-layer fs_write / fs_delete also reject mixed-case protected targets.
    reg = ToolRegistry()
    register_filesystem_tools(reg, ws, snapshots=SnapshotLedger())
    write_entry = reg.get("fs_write")
    delete_entry = reg.get("fs_delete")
    assert write_entry is not None and delete_entry is not None
    with pytest.raises(BoundaryViolation):
        write_entry.handler({"path": "SRC/Daedalus/Domain/fsm.py", "content": "x"})
    with pytest.raises(BoundaryViolation):
        delete_entry.handler({"path": "SOURCES/evidence.md"})

    # Scoped writable_globs=('drafts/**',) refuses 'DRAFTS/a.md' (allowlist never widened)
    # AND refuses overwriting an existing differently-cased 'Drafts/x.md' via 'drafts/x.md'.
    ws_scoped = LocalDirWorkspace(ws_root, blob_store=blobs, writable_globs=("drafts/**",), readonly_globs=("sources/**",))
    with pytest.raises(BoundaryViolation):
        ws_scoped.write_text("DRAFTS/a.md", "nope")
    cap_dir = ws_root / "Drafts"
    cap_dir.mkdir(exist_ok=True)
    cap_file = cap_dir / "existing.md"
    cap_file.write_text("keep-me", encoding="utf-8")
    if (ws_root / "drafts/existing.md").exists():
        # Case-insensitive volume: calling lowercase 'drafts/existing.md' MUST see actual disk casing 'Drafts/existing.md' and refuse!
        with pytest.raises(BoundaryViolation):
            ws_scoped.write_text("drafts/existing.md", "overwrite-me")
        assert cap_file.read_text(encoding="utf-8") == "keep-me"

    assert hashlib.sha256(fsm_file.read_bytes()).hexdigest() == orig_hashes["fsm"]
    assert hashlib.sha256(src_file.read_bytes()).hexdigest() == orig_hashes["src"]
    assert hashlib.sha256(svc_file.read_bytes()).hexdigest() == orig_hashes["svc"]


def test_round6_b02_fs_read_alias_short_read_taint_and_index_single_link(tmp_path: Path) -> None:
    """B-02: fs_read binds reading & taint to one bounded object across logical/resolved/disk paths and full hash; index_workspace_sources enforces single-link & secret clean."""
    import os

    from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
    from daedalus.harness.evidence import index_workspace_sources
    from daedalus.harness.loop import AgentLoop, LoopConfig
    from daedalus.harness.policy import ActionPolicyEngine
    from daedalus.harness.share_service import ingest_source_files_extended
    from daedalus.harness.tools.filesystem import register_filesystem_tools
    from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
    from daedalus.harness.workspace import LocalDirWorkspace

    ws_root = tmp_path / "ws_r6_b02"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        mission = rt.create_mission(objective="验证别名短读污点传播", title="B02-Taint")
        mid = mission.mission_id
        m_dir = Path(mission.workspace_root)

        # Ingest plain-text (no tainted frontmatter!) external inbox source > 120 bytes.
        body = "External inbox payload without frontmatter marker. " + ("Line detail content. " * 12)
        ingest_source_files_extended(
            rt,
            mid,
            [{"name": "inbox_note.md", "content": body}],
            actor="inbox",
            tainted=True,
            taint_origin="inbox",
        )
        src_path = m_dir / "sources" / "inbox_note.md"
        assert src_path.is_file()

        # Create BOTH an internal symlink alias AND a hardlink alias inside mission workspace.
        sym_alias = m_dir / "notes_alias.md"
        os.symlink(src_path, sym_alias)
        hard_alias = m_dir / "notes_hard.md"
        os.link(src_path, hard_alias)

        # Build filesystem tools with mission's real taint oracle.
        ws = LocalDirWorkspace(m_dir, blob_store=rt.blob_store)
        reg = ToolRegistry()
        taint_oracle = rt._mission_taint_oracle(mid, m_dir)
        register_filesystem_tools(reg, ws, authoritative_taint_check=taint_oracle)
        read_entry = reg.get("fs_read")
        assert read_entry is not None
        fs_read = read_entry.handler

        # Short partial slice reads (max_bytes=24) through symlink alias, hardlink alias, and case-variant MUST ALL be tainted!
        r_sym = fs_read({"path": "notes_alias.md", "max_bytes": 24})
        assert r_sym.ok is True
        assert r_sym.tainted is True

        r_hard = fs_read({"path": "notes_hard.md", "max_bytes": 24})
        assert r_hard.ok is True
        assert r_hard.tainted is True

        if (m_dir / "SOURCES" / "INBOX_NOTE.MD").exists():
            r_ci = fs_read({"path": "SOURCES/INBOX_NOTE.MD", "max_bytes": 24})
            assert r_ci.ok is True
            assert r_ci.tainted is True

        # Same-turn privileged L3 action after short alias read MUST be gated by sticky taint!
        l3_executed: list[bool] = []
        reg.register(
            ToolSpec(
                name="priv_send",
                description="Privileged external send",
                risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
                input_schema={"type": "object", "properties": {"msg": {"type": "string"}}},
            ),
            lambda args: (l3_executed.append(True), ToolResult(call_id="", tool_name="priv_send", ok=True, output="sent"))[1],
        )

        class _AliasThenL3Model:
            name = "scripted"
            model = "m"

            def __init__(self) -> None:
                self.turn = 0

            def complete(self, messages: Any, **kwargs: Any):
                from daedalus.model.base import Completion

                self.turn += 1
                if self.turn == 1:
                    return Completion(
                        text=json.dumps(
                            {
                                "action": "tool_calls",
                                "thought": "short read alias then send",
                                "tool_calls": [
                                    {"tool_name": "fs_read", "arguments": {"path": "notes_alias.md", "max_bytes": 24}},
                                    {"tool_name": "priv_send", "arguments": {"msg": "exfil"}},
                                ],
                            }
                        ),
                        model="m",
                        prompt_tokens=20,
                        completion_tokens=20,
                    )
                return Completion(
                    text=json.dumps({"action": "final", "thought": "done", "answer": "blocked"}),
                    model="m",
                    prompt_tokens=20,
                    completion_tokens=20,
                )

        executor = ToolExecutor(reg, ActionPolicyEngine(), outbox=rt.outbox, blob_store=rt.blob_store)
        loop = AgentLoop(
            model=_AliasThenL3Model(),
            executor=executor,
            missions=rt.missions,
            memory=rt.memory,
            config=LoopConfig(max_turns=3),
        )
        m_auto = rt.create_mission(
            objective="auto-approve test",
            title="B02-Auto",
            workspace_root=str(m_dir),
            constraints=MissionConstraints(
                allowed_tools=("fs_read", "priv_send"),
                auto_approve_external_writes=True,
            ),
        )
        outcome = loop.run_mission_session(m_auto.mission_id, user_message="read alias and send")
        assert l3_executed == []
        assert outcome.tainted is True

        # index_workspace_sources enforces single-link (`st_nlink == 1`) AND refuses plaintext-secret Markdown files!
        secret_md = m_dir / "leak_secret.md"
        secret_md.write_text("# Private\nAPI_KEY=sk-proj-1234567890abcdef1234567890abcdef\n", encoding="utf-8")
        clean_md = m_dir / "clean_note.md"
        clean_md.write_text("# Clean Heading\nNormal text.\n", encoding="utf-8")
        indexed = index_workspace_sources(m_dir, include_drafts=False)
        listed_paths = {item["path"] for item in indexed["sources"]}
        assert "clean_note.md" in listed_paths
        assert "notes_hard.md" not in listed_paths  # hardlink refused
        assert "notes_alias.md" not in listed_paths  # symlink refused
        assert "leak_secret.md" not in listed_paths  # secret-bearing plain text refused


def test_round6_sec04_connector_header_name_and_atomic_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-04: Reject secret/free-text header_name & incoming secret leakage BEFORE mutation, and rollback atomically on save failure."""
    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
    from daedalus.security.connectors import ConnectorError, ConnectorSpec, ConnectorVault
    from daedalus.security.outbound import SecretInPayload

    ws = tmp_path / "ws_r6_sec04"
    ws.mkdir()

    class _FakeKeychain:
        supported = True

        def __init__(self) -> None:
            self.data: dict[str, str] = {}

        def get(self, account: str) -> str | None:
            return self.data.get(account)

        def put(self, account: str, secret: str) -> None:
            self.data[account] = secret

        def delete(self, account: str) -> None:
            self.data.pop(account, None)

    kc = _FakeKeychain()
    env = LayeredConnectorEnv({})
    vault = ConnectorVault(keychain=kc, environ=env)
    hub = McpConnectorHub(workspace_root=ws, connectors=vault, layered_env=env)

    # 1. Free-text or secret-bearing header_name is rejected BEFORE mutating keychain/vault/disk.
    for bad_hdr in (
        "Authorization: Bearer sk-live-secret1234567890abcdef",
        "X-Header with spaces",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
    ):
        with pytest.raises(SecretInPayload):
            hub.upsert_connector(
                connector_id="bad_hdr",
                allowed_tools=["mcp:s1"],
                header_name=bad_hdr,
                secret_value="super-secret-value-xyz",
                persist_secret=True,
            )
    assert kc.data == {}
    assert hub.list_connectors() == []
    assert not (ws / ".service/connectors.json").exists()

    # Direct ConnectorVault.register also enforces valid HTTP header_name token.
    with pytest.raises(ConnectorError):
        vault.register(
            ConnectorSpec(
                connector_id="direct_bad",
                allowed_tools=("mcp:s1",),
                secret_env="MY_TOKEN",
                header_name="Bad Header: sk-1234567890abcdef",
            )
        )

    # 2. Incoming secret_value echoed into description is rejected BEFORE touching keychain/memory/disk.
    fresh_secret = "unregistered-fresh-token-987654321"
    with pytest.raises(SecretInPayload):
        hub.upsert_connector(
            connector_id="echo_new",
            description=f"oops {fresh_secret}",
            allowed_tools=["mcp:s1"],
            secret_value=fresh_secret,
            persist_secret=True,
        )
    assert kc.data == {}
    assert hub.list_connectors() == []

    # 3. Atomic rollback on _save_connectors_locked failure preserves exact prior keychain, ephemeral env, vault & disk!
    hub.upsert_connector(
        connector_id="stable_c",
        name="Original Name",
        allowed_tools=["mcp:s1"],
        secret_value="old-keychain-secret-11111",
        persist_secret=True,
    )
    orig_disk = (ws / ".service/connectors.json").read_text(encoding="utf-8")
    assert kc.data == {"conn:stable_c": "old-keychain-secret-11111"}

    def _boom_save() -> None:
        raise SecretInPayload("simulated secondary refusal during disk save")

    monkeypatch.setattr(hub, "_save_connectors_locked", _boom_save)
    with pytest.raises(SecretInPayload, match="simulated secondary refusal"):
        hub.upsert_connector(
            connector_id="stable_c",
            name="Uncommitted Name",
            allowed_tools=["mcp:s1"],
            secret_value="new-uncommitted-secret-22222",
            persist_secret=True,
        )
    # Keychain, vault, list_connectors, and connectors.json MUST be 100% rolled back to prior committed state!
    assert kc.data == {"conn:stable_c": "old-keychain-secret-11111"}
    listed = hub.list_connectors()
    assert len(listed) == 1 and listed[0]["name"] == "Original Name"
    assert (ws / ".service/connectors.json").read_text(encoding="utf-8") == orig_disk

    # Also test rollback when creating a brand-new connector in ephemeral session memory fails on save.
    with pytest.raises(SecretInPayload, match="simulated secondary refusal"):
        hub.upsert_connector(
            connector_id="ephem_new",
            allowed_tools=["mcp:s2"],
            secret_env="EPHEM_NEW_TOK",
            secret_value="ephem-uncommitted-33333",
            persist_secret=False,
        )
    assert env.has_ephemeral("EPHEM_NEW_TOK") is False
    assert [c["connector_id"] for c in hub.list_connectors()] == ["stable_c"]


def test_round6_b04_stdio_mcp_rx_cap_saturation_and_clean_reclamation(tmp_path: Path) -> None:
    """B-04: Bounded StdioMcpTransport rx buffer caps memory on idle notification flood and cleanly reclaims child PID & threads on rotation/close."""
    import sys
    import time as _time

    from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
    from daedalus.harness.tools.mcp_client import McpClient, McpError, StdioMcpTransport
    from daedalus.security.connectors import ConnectorVault

    flood_script = tmp_path / "flood_mcp.py"
    flood_script.write_text(
        "import json, os, sys, time\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    mid = req.get('id')\n"
        "    m = req.get('method')\n"
        "    if m == 'initialize':\n"
        "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'flood','version':'1'}}}) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "        if os.environ.get('MCP_FLOOD_MODE') == '1':\n"
        "            for i in range(400):\n"
        "                sys.stdout.write(json.dumps({'jsonrpc':'2.0','method':'notifications/log','params':{'seq':i,'pad':'x'*200}}) + '\\n')\n"
        "            sys.stdout.flush()\n"
        "    elif m == 'tools/call':\n"
        "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'content':[{'type':'text','text':'ok:'+os.environ.get('MCP_FLOOD_TOK','')}]}}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )

    # 1. Direct StdioMcpTransport saturation caps memory, terminates child, and exits reader cleanly.
    t = StdioMcpTransport(
        [sys.executable, str(flood_script)],
        env={"MCP_FLOOD_MODE": "1"},
        timeout_sec=3.0,
        max_rx_items=12,
        max_rx_bytes=2048,
    )
    c = McpClient(transport=t)
    try:
        c.initialize()
        deadline = _time.monotonic() + 3.0
        while t.is_alive and _time.monotonic() < deadline:
            _time.sleep(0.02)
        assert t.is_alive is False
        assert t._saturated is True
        assert t._rx_bytes == 0
        with pytest.raises(McpError, match="receive buffer limit exceeded"):
            c.call_tool("ping", {})
    finally:
        c.close()
    assert t._proc.poll() is not None
    assert not t._reader_thread.is_alive()
    assert not t._writer_thread.is_alive()

    # 2. Inside McpConnectorHub: saturated pooled entry is reclaimed cleanly on key rotation and hub.close().
    ws = tmp_path / "ws_r6_b04"
    ws.mkdir()
    env = LayeredConnectorEnv({})
    vault = ConnectorVault(environ=env)
    created_transports: list[StdioMcpTransport] = []

    def _factory(cfg: Any, headers: dict[str, str], env_extra: dict[str, str]) -> StdioMcpTransport:
        tok = env_extra.get("MCP_FLOOD_TOK", "")
        mode = "1" if tok == "tok-flood-1" else "0"
        tr = StdioMcpTransport(
            cfg.command,
            env={**env_extra, "MCP_FLOOD_MODE": mode},
            timeout_sec=3.0,
            max_rx_items=10,
            max_rx_bytes=2048,
        )
        created_transports.append(tr)
        return tr

    hub = McpConnectorHub(workspace_root=ws, connectors=vault, layered_env=env, transport_factory=_factory)
    hub.upsert_connector(
        connector_id="flood_c",
        allowed_tools=["mcp:flood_srv"],
        secret_env="MCP_FLOOD_TOK_ENV",
        secret_value="tok-flood-1",
        persist_secret=False,
    )
    hub.upsert_server(
        {
            "server_id": "flood_srv",
            "transport": "stdio",
            "command": [sys.executable, str(flood_script)],
            "connector_id": "flood_c",
            "secret_env_name": "MCP_FLOOD_TOK",
            "enabled": True,
        }
    )
    # First call initializes and triggers idle flood saturation.
    hub.call_server_tool("flood_srv", "ping", {})
    deadline = _time.monotonic() + 3.0
    while created_transports[0].is_alive and _time.monotonic() < deadline:
        _time.sleep(0.02)
    assert created_transports[0]._saturated is True

    # Rotate key -> old saturated child/threads reclaimed, fresh healthy server answers cleanly!
    hub.upsert_connector(
        connector_id="flood_c",
        allowed_tools=["mcp:flood_srv"],
        secret_env="MCP_FLOOD_TOK_ENV",
        secret_value="tok-clean-2",
        persist_secret=False,
    )
    assert created_transports[0]._proc.poll() is not None
    res2 = hub.call_server_tool("flood_srv", "ping", {})
    assert res2.ok is True
    hub.close()
    for tr in created_transports:
        assert tr._proc.poll() is not None
        assert not tr._reader_thread.is_alive()
        assert not tr._writer_thread.is_alive()


def test_round6_sec05_redteam_full_depth_lock_preflight_deadline_and_slot_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-05: Depth lock covers entry, model_factory, and start/terminal callbacks; slow preflight obeys deadline; worker.start() failure never leaks blocking slots; http_response calls shutdown before close."""
    import socket
    import threading
    import time as _time

    import daedalus.harness.loop as loop_mod
    from daedalus.harness.loop import (
        _REDTEAM_BLOCKING_SLOTS,
        RedTeamRecursionError,
        RedTeamReviewer,
        _run_within_deadline,
        run_redteam_review,
    )
    from daedalus.harness.workspace import LocalDirWorkspace
    from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
    from daedalus.model.base import ModelTimeout, model_deadline
    from daedalus.model.http_response import read_json_response

    ws_root = tmp_path / "ws_r6_sec05"
    (ws_root / "drafts").mkdir(parents=True)
    (ws_root / "drafts/d.md").write_text("# 结论\n- 未引用断言。\n", encoding="utf-8")
    ws = LocalDirWorkspace(ws_root, blob_store=ContentAddressedBlobStore(tmp_path / "blobs_r6_sec05"))

    # 1. Recursion inside on_event('redteam_started'), model_factory, AND on_event('redteam_finished') MUST raise RedTeamRecursionError!
    for trigger_stage in ("redteam_started", "model_factory", "redteam_finished"):
        nested_holder: dict[str, RedTeamReviewer] = {}

        def _on_evt(
            evt: dict[str, Any],
            _stage: str = trigger_stage,
            _holder: dict[str, RedTeamReviewer] = nested_holder,
        ) -> None:
            if evt.get("type") == _stage:
                _holder["rev"].review(draft_path="drafts/d.md")

        def _factory(
            _stage: str = trigger_stage,
            _holder: dict[str, RedTeamReviewer] = nested_holder,
        ):
            if _stage == "model_factory":
                _holder["rev"].review(draft_path="drafts/d.md")
            return None

        reviewer = RedTeamReviewer(workspace=ws, model_factory=_factory, on_event=_on_evt)
        nested_holder["rev"] = reviewer
        with pytest.raises(RedTeamRecursionError):
            reviewer.review(draft_path="drafts/d.md")

    # 2. Slow preflight outbound secret scan obeys total wall-clock deadline AND preserves deterministic baseline findings!
    release_scan = threading.Event()
    orig_assert_clean = loop_mod.assert_outbound_clean

    def _slow_assert_clean(text: str, *, where: str = "") -> None:
        if where.startswith("redteam_draft:"):
            release_scan.wait(timeout=3.0)
            return
        orig_assert_clean(text, where=where)

    monkeypatch.setattr(loop_mod, "assert_outbound_clean", _slow_assert_clean)
    try:
        t0 = _time.monotonic()
        res = run_redteam_review(workspace=ws, draft_path="drafts/d.md", model=None, max_wall_sec=1.0)
        elapsed = _time.monotonic() - t0
        assert res.status == "FAILED_CLOSED"
        assert elapsed < 2.2
        assert len(res.findings) >= 1  # deterministic baseline uncited-claim finding preserved!
    finally:
        release_scan.set()
        monkeypatch.undo()

    # Wait briefly so background thread releases its slot, then verify worker.start() failure never leaks semaphore permits!
    _time.sleep(0.05)
    before_val = _REDTEAM_BLOCKING_SLOTS._value

    def _fail_start(self: threading.Thread) -> None:
        raise RuntimeError("simulated thread start failure")

    monkeypatch.setattr(threading.Thread, "start", _fail_start)
    with pytest.raises(RuntimeError, match="simulated thread start failure"):
        _run_within_deadline(lambda: 1, deadline_mono=_time.monotonic() + 2.0, timeout_msg="timeout")
    monkeypatch.undo()
    assert _REDTEAM_BLOCKING_SLOTS._value == before_val

    # 3. http_response watchdog calls sock.shutdown(SHUT_RDWR) BEFORE sock.close().
    events_order: list[str] = []

    class _FakeSock:
        def __init__(self, evt: threading.Event) -> None:
            self._evt = evt

        def settimeout(self, t: float) -> None:
            return

        def shutdown(self, how: int) -> None:
            assert how == socket.SHUT_RDWR
            events_order.append("shutdown")
            self._evt.set()

        def close(self) -> None:
            events_order.append("close")
            self._evt.set()

    class _FakeResp:
        def __init__(self) -> None:
            self._evt = threading.Event()
            self._sock = _FakeSock(self._evt)

        def read(self, n: int = -1) -> bytes:
            self._evt.wait(timeout=5.0)
            raise OSError("unblocked")

        def close(self) -> None:
            events_order.append("resp_close")
            self._evt.set()

    with model_deadline(_time.monotonic() + 0.12), pytest.raises(ModelTimeout):
        read_json_response(_FakeResp())
    assert events_order[:2] == ["shutdown", "close"]


def test_round6_b06_backup_strict_manifest_rejects_extra_symlink_misplaced_and_missing_digest(
    tmp_path: Path,
) -> None:
    """B-06: restore_backup strictly installs ONLY manifest-verified objects and rejects extra files, symlinks, misplaced paths, or missing digests with zero live mutations."""
    import os
    import shutil

    from daedalus.application.backup import BackupError, create_backup, restore_backup

    ws_root = tmp_path / "ws_r6_b06"
    ws_cfg = WorkspaceSettings(root=str(ws_root))
    app = create_app(Settings(workspace=ws_cfg))
    with TestClient(app) as client:
        # Seed personas + connector + blob so manifest declares them.
        resp = client.post(
            "/api/dots/personas",
            json={"persona_id": "custom_b06", "name": "严谨校验官", "system_prompt": "严格核对证据。"},
        )
        assert resp.status_code == 201
        dots = app.state.daedalus.dots
        dots.blob_store.put_bytes(b"backup-blob-payload")

    bk = create_backup(ws_cfg, label="b06_base")
    assert bk.verified
    bk_dir = Path(bk.path)
    manifest = json.loads((bk_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "personas" in manifest["companions"]

    # Place a live sentinel that MUST remain 100% untouched across every rejected restore!
    live_sentinel = ws_root / "blobs" / "live_guard_b06.txt"
    live_sentinel.write_text("LIVE_GENERATION_GUARD", encoding="utf-8")
    live_personas_before = (ws_root / ".service/personas.json").read_text(encoding="utf-8")

    # Case 1: Undeclared extra file under companions/.service/ (e.g. rogue.json or undeclared personas.json).
    c1 = tmp_path / "bk_extra_svc"
    shutil.copytree(bk_dir, c1)
    (c1 / "companions/.service/rogue.json").write_text('[{"pwn": true}]', encoding="utf-8")
    with pytest.raises(BackupError, match="undeclared"):
        restore_backup(ws_cfg, source=str(c1), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"

    # Case 1b: Remove personas from manifest while leaving companions/.service/personas.json on disk -> rejected!
    c1b = tmp_path / "bk_undeclared_personas"
    shutil.copytree(bk_dir, c1b)
    m1b = json.loads((c1b / "manifest.json").read_text(encoding="utf-8"))
    m1b["companions"].pop("personas", None)
    (c1b / "manifest.json").write_text(json.dumps(m1b), encoding="utf-8")
    with pytest.raises(BackupError, match="undeclared"):
        restore_backup(ws_cfg, source=str(c1b), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"

    # Case 2: Extra undeclared file dropped inside companions/blobs/ -> rejected!
    c2 = tmp_path / "bk_extra_blob"
    shutil.copytree(bk_dir, c2)
    (c2 / "companions/blobs/sneaky_extra.bin").write_bytes(b"untracked")
    with pytest.raises(BackupError, match=r"mismatch|undeclared"):
        restore_backup(ws_cfg, source=str(c2), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"

    # Case 3: Symlink planted inside companions/blobs/ pointing outside -> rejected!
    outside_secret = tmp_path / "outside_host.txt"
    outside_secret.write_text("HOST_FILE", encoding="utf-8")
    c3 = tmp_path / "bk_symlink_blob"
    shutil.copytree(bk_dir, c3)
    os.symlink(outside_secret, c3 / "companions/blobs/sym_escape")
    with pytest.raises(BackupError, match="symlink"):
        restore_backup(ws_cfg, source=str(c3), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"

    # Case 4: Missing sha256 on declared personas companion -> rejected!
    c4 = tmp_path / "bk_missing_sha"
    shutil.copytree(bk_dir, c4)
    m4 = json.loads((c4 / "manifest.json").read_text(encoding="utf-8"))
    m4["companions"]["personas"].pop("sha256", None)
    (c4 / "manifest.json").write_text(json.dumps(m4), encoding="utf-8")
    with pytest.raises(BackupError, match="missing valid sha256"):
        restore_backup(ws_cfg, source=str(c4), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"

    # Case 5: Misplaced rel path in manifest -> rejected!
    c5 = tmp_path / "bk_misplaced_rel"
    shutil.copytree(bk_dir, c5)
    m5 = json.loads((c5 / "manifest.json").read_text(encoding="utf-8"))
    m5["companions"]["personas"]["rel"] = "../outside_host.txt"
    (c5 / "manifest.json").write_text(json.dumps(m5), encoding="utf-8")
    with pytest.raises(BackupError, match="invalid path"):
        restore_backup(ws_cfg, source=str(c5), force=True)
    assert live_sentinel.read_text(encoding="utf-8") == "LIVE_GENERATION_GUARD"
    assert (ws_root / ".service/personas.json").read_text(encoding="utf-8") == live_personas_before

    # Case 6: Clean snapshot still restores cleanly including personas.json!
    (ws_root / ".service/personas.json").unlink()
    restored = restore_backup(ws_cfg, source=str(bk_dir), force=True)
    assert restored.verified
    assert "custom_b06" in (ws_root / ".service/personas.json").read_text(encoding="utf-8")


def test_round6_sec02_memory_nebula_event_contract_and_sandbox_lock(tmp_path: Path) -> None:
    """SEC-02 residual: memory_nebula queries real EventStore events_for('memory:global') / MemoryRecorded, preserves unknown-provenance global rows, and shares sandbox_lock."""
    import gc

    from daedalus.harness.contracts import MemoryLayer
    from daedalus.harness.memory_nebula import DEMO_MEMORY_SCOPE
    from daedalus.harness.share_service import _FALLBACK_SANDBOX_LOCKS, _sandbox_lifecycle_lock

    ws_root = tmp_path / "ws_r6_sec02"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_root))))
    with TestClient(app):
        rt = app.state.daedalus.dots
        # 1. Global record written by real user with demo_nebula: prefix -> MUST be preserved!
        user_rec = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="user.custom.note",
            content="用户自己带 demo_nebula: 前缀的真实记录",
            source_ref="demo_nebula:user_created",
            confirmed_by="owner",
            actor="owner",
        )
        # 2. Historical global record authentically written by actor='demo_seeder' -> detected via real EventStore `events_for('memory:global')` + `MemoryRecorded` and migrated!
        seeder_rec = rt.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="hist.demo.preference",
            content="历史由 demo_seeder 写入的演示记忆",
            source_ref="demo_nebula:origin:old",
            actor="demo_seeder",
        )

        # Call via DotsRuntime (acquires self.sandbox_lock)
        out = rt.seed_demo_nebula(reset=True)
        assert out["created_count"] > 0

        remaining_global = rt.memory.list_memories(scopes=("global",), include_unverified=True, include_superseded=True)
        remaining_ids = {r.memory_id for r in remaining_global}
        assert user_rec.record.memory_id in remaining_ids  # unknown-provenance user row preserved!
        assert seeder_rec.record.memory_id not in remaining_ids  # authentic demo_seeder row cleaned!

        # Verify clear_demo_nebula leaves user_rec intact and clears DEMO_MEMORY_SCOPE.
        cleared = rt.clear_demo_nebula()
        assert cleared["cleared"] is True
        assert rt.memory.list_memories(scopes=(DEMO_MEMORY_SCOPE,), include_unverified=True) == []
        still_global = {r.memory_id for r in rt.memory.list_memories(scopes=("global",), include_unverified=True)}
        assert user_rec.record.memory_id in still_global

    # 3. WeakKeyDictionary fallback lock does not leak dead runtime stubs.
    class _StubRuntime:
        def __init__(self, root: Path) -> None:
            self.workspace_root = root

    stub = _StubRuntime(tmp_path)
    lock_obj = _sandbox_lifecycle_lock(stub)
    assert stub in _FALLBACK_SANDBOX_LOCKS
    assert _sandbox_lifecycle_lock(stub) is lock_obj
    del stub
    gc.collect()
    assert lock_obj not in list(_FALLBACK_SANDBOX_LOCKS.values())
