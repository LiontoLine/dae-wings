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
