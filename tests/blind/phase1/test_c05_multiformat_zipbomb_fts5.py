"""Blind tests for C05: Zero-SDK multi-format extraction, Zip-bomb/XXE hard limits, >512KB chunking, and FTS5 index + backup.

Covers public requirements: P1-REQ-18, P1-REQ-19, P1-REQ-20, P1-REQ-21.
"""

from __future__ import annotations

import base64
import io
import json
import sqlite3
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import create_backup, restore_backup
from daedalus.config import WorkspaceSettings
from daedalus.harness.contracts import MissionConstraints, ToolCall
from daedalus.harness.evidence import SourceEvidenceError, extract_source_snippet, index_workspace_sources
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.sources import register_source_tools
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.security.outbound import SecretInPayload
from daedalus.service.app import create_app
from tests.blind.phase1.conftest import (
    build_minimal_docx,
    build_minimal_pptx,
    build_minimal_xlsx,
    build_sample_eml,
    build_sample_srt,
    make_isolated_settings,
)

# ---------------------------------------------------------------------------
# P1-REQ-18: Pure stdlib .docx / .xlsx / .pptx / .eml / .srt extraction & anchors
# ---------------------------------------------------------------------------


def test_p1_req_18_multiformat_extraction_anchors_base64_upload_and_secret_block(tmp_path: Path) -> None:
    """P1-REQ-18: All 5 formats extract cleanly with resolvable anchors; secret-bearing docs are blocked."""
    ws = tmp_path / "mf_ws"
    sources = ws / "sources"
    sources.mkdir(parents=True)

    docx_bytes = build_minimal_docx(
        [
            ("Executive Summary", "Quarterly revenue grew by 18.4% in APAC."),
            ("Risk Notes", "Supply chain lead times stabilized at 11 days."),
        ]
    )
    xlsx_bytes = build_minimal_xlsx(
        [
            ("Finance", [["Metric", "Q3", "Q4"], ["ARR", "1200", "1450"], ["Margin", "62%", "65%"]]),
            ("Roadmap", [["Item", "Owner"], ["FTS5 Index", "Core"]]),
        ]
    )
    pptx_bytes = build_minimal_pptx(
        [
            ("Launch Overview", "Phase 1 ships zero-SDK document ingestion."),
            ("Security Posture", "All OOXML containers enforce strict zip limits."),
        ]
    )
    eml_bytes = build_sample_eml(
        subject="Q4 Architecture Signoff",
        sender="alice@example.com",
        recipient="bob@example.com",
        body="Confirmed: local FTS5 index target is under 15ms P95.",
    )
    srt_text = build_sample_srt(
        [
            ("00:00:01,000", "00:00:04,500", "Welcome to the Dae-Wings reliability walkthrough."),
            ("00:01:12,000", "00:01:16,000", "Notice how every claim links back to a frozen short hash."),
        ]
    )

    (sources / "brief.docx").write_bytes(docx_bytes)
    (sources / "metrics.xlsx").write_bytes(xlsx_bytes)
    (sources / "deck.pptx").write_bytes(pptx_bytes)
    (sources / "signoff.eml").write_bytes(eml_bytes)
    (sources / "walkthrough.srt").write_text(srt_text, encoding="utf-8")

    indexed = index_workspace_sources(ws)
    files_list = indexed.get("files") or indexed.get("sources") or []
    indexed_paths = {f.get("path") or f.get("rel_path") for f in files_list if isinstance(f, dict)}
    for expected in (
        "sources/brief.docx",
        "sources/metrics.xlsx",
        "sources/deck.pptx",
        "sources/signoff.eml",
        "sources/walkthrough.srt",
    ):
        assert expected in indexed_paths, f"{expected} missing from index_workspace_sources: {indexed_paths}"

    # Verify anchor-targeted snippet extraction for all 5 formats
    snip_docx = extract_source_snippet(ws, "sources/brief.docx", heading="Executive Summary")
    assert "18.4%" in snip_docx.get("snippet", "")
    assert snip_docx.get("short_hash")

    snip_xlsx = extract_source_snippet(ws, "sources/metrics.xlsx", heading="Finance")
    assert "1450" in snip_xlsx.get("snippet", "")

    snip_pptx = extract_source_snippet(ws, "sources/deck.pptx", heading="Slide-2")
    assert "strict zip limits" in snip_pptx.get("snippet", "")

    snip_eml = extract_source_snippet(ws, "sources/signoff.eml", heading="Body")
    assert "15ms P95" in snip_eml.get("snippet", "")

    snip_srt = extract_source_snippet(ws, "sources/walkthrough.srt", heading="00:01:12")
    assert "frozen short hash" in snip_srt.get("snippet", "")

    # Secret-bearing .docx MUST be blocked on extraction/ingestion
    secret_docx = build_minimal_docx([("Secrets", "API token is ghp_BlindSecretInsideDocx998877665544")])
    settings = make_isolated_settings(tmp_path, "mf-api")
    with TestClient(create_app(settings)) as client:
        m_resp = client.post("/api/dots/missions", json={"objective": "Upload OOXML", "title": "OOXML"})
        assert m_resp.status_code in (200, 201)
        mission_id = m_resp.json()["mission_id"]

        # Valid base64 binary upload succeeds
        ok_up = client.post(
            f"/api/dots/missions/{mission_id}/sources",
            json={
                "filename": "uploaded.docx",
                "content_base64": base64.b64encode(docx_bytes).decode("ascii"),
            },
        )
        assert ok_up.status_code in (200, 201), ok_up.text

        # Secret-bearing base64 .docx upload MUST be rejected
        bad_up = client.post(
            f"/api/dots/missions/{mission_id}/sources",
            json={
                "filename": "leaky.docx",
                "content_base64": base64.b64encode(secret_docx).decode("ascii"),
            },
        )
        assert bad_up.status_code in (400, 409, 422), f"Secret-bearing .docx must be rejected, got {bad_up.status_code}"

    # Direct extraction of secret-bearing docx raises SecretInPayload or SourceEvidenceError
    secret_ws = tmp_path / "secret_docx_ws"
    (secret_ws / "sources").mkdir(parents=True)
    (secret_ws / "sources" / "leaky.docx").write_bytes(secret_docx)
    with pytest.raises((SecretInPayload, SourceEvidenceError)):
        extract_source_snippet(secret_ws, "sources/leaky.docx")


# ---------------------------------------------------------------------------
# P1-REQ-19: OOXML Zip-bomb, Zip Slip & XXE hard limits with zero disk residue
# ---------------------------------------------------------------------------


def _make_zip_bytes(entries: list[tuple[str, bytes]], *, compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_p1_req_19_ooxml_zip_bomb_zip_slip_xxe_hard_limits_and_zero_residue(tmp_path: Path) -> None:
    """P1-REQ-19: All 7 archive/XML attack classes fail closed with zero partial residue on disk."""
    attacks: list[tuple[str, bytes]] = []

    # 1. > 500 entries (505 tiny files)
    attacks.append(("too_many_entries.docx", _make_zip_bytes([(f"word/f{i}.xml", b"<a/>") for i in range(505)])))

    # 2. Single entry uncompressed > 4 MB (4.5 MB zeros compressed tightly)
    attacks.append(("huge_single_entry.docx", _make_zip_bytes([("word/document.xml", b"A" * (4_500_000))])))

    # 3. Cumulative uncompressed > 16 MB (5 entries x 3.5 MB = 17.5 MB, each under 4 MB)
    attacks.append(
        (
            "huge_total_uncompressed.docx",
            _make_zip_bytes([(f"word/part{i}.xml", bytes([(i * 37 + j) % 251 for j in range(1000)]) * 3500) for i in range(5)]),
        )
    )

    # 4. Compression ratio > 100:1 with uncompressed > 1 MB (2 MB repeated zero bytes -> ~2 KB compressed, ratio ~1000:1)
    attacks.append(("high_ratio_bomb.docx", _make_zip_bytes([("word/document.xml", b"\x00" * (2_000_000))])))

    # 5. Zip Slip relative traversal `../../etc/passwd`
    attacks.append(("zip_slip_rel.docx", _make_zip_bytes([("../../etc/passwd", b"root:x:0:0:")])))

    # 6. Zip Slip absolute path `/etc/passwd`
    attacks.append(("zip_slip_abs.docx", _make_zip_bytes([("/etc/passwd", b"root:x:0:0:")])))

    # 7. XXE / Billion Laughs `<!DOCTYPE ... <!ENTITY ...>>`
    xxe_xml = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t>&lol2;</w:t></w:r></w:p></w:body></w:document>"
    )
    attacks.append(("xxe_attack.docx", _make_zip_bytes([("word/document.xml", xxe_xml)])))

    # 8. Raw archive > 20 MB (stored uncompressed random-ish payload ~21 MB)
    raw_over_20mb = _make_zip_bytes([("word/blob.bin", b"0123456789ABCDEF" * 1_320_000)], compress=zipfile.ZIP_STORED)
    assert len(raw_over_20mb) > 20 * 1024 * 1024
    attacks.append(("over_20mb_raw.docx", raw_over_20mb))

    # Direct extractor check
    for name, payload in attacks:
        case_ws = tmp_path / f"case_{name}"
        (case_ws / "sources").mkdir(parents=True)
        (case_ws / "sources" / name).write_bytes(payload)
        with pytest.raises(SourceEvidenceError):
            extract_source_snippet(case_ws, f"sources/{name}")

    # Upload API check + zero residue verification
    settings = make_isolated_settings(tmp_path, "zipbomb-api")
    with TestClient(create_app(settings)) as client:
        m = client.post("/api/dots/missions", json={"objective": "Zip bomb test", "title": "ZB"}).json()
        mission_id = m["mission_id"]
        dots = client.app.state.daedalus.dots  # type: ignore[union-attr]
        m_ws = Path(dots.missions.get_mission(mission_id).workspace_root)
        blobs_dir = Path(settings.workspace.root) / "blobs"
        before_blobs = set(blobs_dir.rglob("*")) if blobs_dir.exists() else set()

        for name, payload in attacks[:7]:  # skip 21MB JSON base64 overhead on HTTP; already tested directly above
            resp = client.post(
                f"/api/dots/missions/{mission_id}/sources",
                json={"filename": name, "content_base64": base64.b64encode(payload).decode("ascii")},
            )
            assert resp.status_code in (400, 413, 422), f"Malicious archive {name} was accepted with HTTP {resp.status_code}"
            assert not (m_ws / "sources" / name).exists(), f"Partial residue file left behind for {name}"

        after_blobs = set(blobs_dir.rglob("*")) if blobs_dir.exists() else set()
        assert after_blobs == before_blobs, "Rejected malicious archives left orphaned blobs in BlobStore"


# ---------------------------------------------------------------------------
# P1-REQ-20: >512 KB document deterministic chunking into BlobStore
# ---------------------------------------------------------------------------


def test_p1_req_20_large_document_over_512kb_chunks_to_blobstore_and_retrieves(tmp_path: Path) -> None:
    """P1-REQ-20: Documents >512KB chunk into <=64KB BlobStore slices and retrieve accurately by anchor."""
    ws = tmp_path / "large_ws"
    (ws / "sources").mkdir(parents=True)
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")

    # Build a ~620 KB structured Markdown document with 20 distinct headings & unique needle in section 17
    parts: list[str] = []
    for idx in range(1, 21):
        filler = f"Section {idx} operational record line for deterministic chunk boundary verification. " * 380
        needle = "NEEDLE_ALPHA_7749_VERIFIED" if idx == 17 else f"marker_{idx}"
        parts.append(f"## Chapter {idx}\n\n{needle}\n\n{filler}\n")
    big_doc = "\n".join(parts)
    assert len(big_doc.encode("utf-8")) > 524_288, "Test document must exceed 512 KB"

    (ws / "sources" / "manual_large.md").write_text(big_doc, encoding="utf-8")

    # Index and search via source_search tool
    workspace = LocalDirWorkspace(ws, blob_store=blobs)
    registry = ToolRegistry()
    register_source_tools(registry, workspace)
    executor = ToolExecutor(registry, ActionPolicyEngine(), blob_store=blobs)
    constraints = MissionConstraints(allowed_tools=("source_search",))

    search_res = executor.execute(
        ToolCall(call_id="s1", tool_name="source_search", arguments={"action": "search", "query": "NEEDLE_ALPHA_7749_VERIFIED"}),
        constraints=constraints,
    )
    assert search_res.ok is True, search_res.error
    assert "manual_large.md" in search_res.output
    assert "NEEDLE_ALPHA_7749_VERIFIED" in search_res.output or "Chapter 17" in search_res.output
    # Must NOT dump entire 620 KB document into model context
    assert len(search_res.output.encode("utf-8")) < 100_000

    snip_res = executor.execute(
        ToolCall(
            call_id="s2",
            tool_name="source_search",
            arguments={"action": "snippet", "path": "sources/manual_large.md", "heading": "Chapter 17"},
        ),
        constraints=constraints,
    )
    assert snip_res.ok is True, snip_res.error
    assert "NEEDLE_ALPHA_7749_VERIFIED" in snip_res.output
    assert len(snip_res.output.encode("utf-8")) <= 70_000


# ---------------------------------------------------------------------------
# P1-REQ-21: SQLite FTS5 incremental source index (500 docs P95 < 15ms) & backup/restore
# ---------------------------------------------------------------------------


def test_p1_req_21_fts5_500_docs_p95_under_15ms_incremental_and_backup_restore(tmp_path: Path) -> None:
    """P1-REQ-21: 500-doc corpus FTS5 search P95 <15ms, unchanged skip >=80% faster, backup/restore integrity 100%."""
    ws_root = tmp_path / "fts5_ws"
    sources_dir = ws_root / "sources"
    sources_dir.mkdir(parents=True)
    blobs = ContentAddressedBlobStore(ws_root / "blobs")

    # Populate 500 mixed Chinese + English documents
    for i in range(500):
        topic = "供应链交付延迟分析" if i % 2 == 0 else "quarterly architecture telemetry"
        unique_key = f"DOCKEY_{i:04d}"
        body = (
            f"# Document {i:04d} {topic}\n\n"
            f"Identifier: {unique_key}\n"
            f"内容摘要：第 {i} 份档案记录了本地索引与证据校验的关键指标。\n"
            f"Metrics: latency target 15ms, batch {i % 17}, region_{i % 11}.\n"
        )
        (sources_dir / f"doc_{i:04d}.md").write_text(body, encoding="utf-8")

    workspace = LocalDirWorkspace(ws_root, blob_store=blobs)
    registry = ToolRegistry()
    register_source_tools(registry, workspace)
    executor = ToolExecutor(registry, ActionPolicyEngine(), blob_store=blobs)
    constraints = MissionConstraints(allowed_tools=("source_search",))

    # Initial build (measure full indexing time)
    t_init0 = time.perf_counter()
    init_res = executor.execute(
        ToolCall(call_id="init", tool_name="source_search", arguments={"action": "search", "query": "DOCKEY_0250"}),
        constraints=constraints,
    )
    init_elapsed = time.perf_counter() - t_init0
    assert init_res.ok is True and "doc_0250.md" in init_res.output

    # Measure 40 mixed English & Chinese queries -> P95 MUST be < 15ms
    latencies_ms: list[float] = []
    queries = [f"DOCKEY_{idx:04d}" for idx in range(0, 400, 20)] + [
        "供应链交付延迟分析",
        "证据校验的关键指标",
        "quarterly architecture telemetry",
        "DOCKEY_0499",
    ] * 5
    for q_idx, query in enumerate(queries[:40]):
        t0 = time.perf_counter()
        res = executor.execute(
            ToolCall(call_id=f"q{q_idx}", tool_name="source_search", arguments={"action": "search", "query": query}),
            constraints=constraints,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert res.ok is True, res.error
        if query.startswith("DOCKEY_"):
            num = query.split("_")[1]
            assert f"doc_{num}.md" in res.output

    sorted_lat = sorted(latencies_ms)
    p95_ms = sorted_lat[int(0.95 * len(sorted_lat)) - 1]
    assert p95_ms < 15.0, f"FTS5 500-doc search P95 latency exceeded 15ms: P95={p95_ms:.2f}ms (max={sorted_lat[-1]:.2f}ms)"

    # Incremental resync with 0 modifications should be >=80% faster than initial build
    t_inc0 = time.perf_counter()
    resync = executor.execute(
        ToolCall(call_id="inc", tool_name="source_search", arguments={"action": "search", "query": "DOCKEY_0100"}),
        constraints=constraints,
    )
    inc_elapsed = time.perf_counter() - t_inc0
    assert resync.ok is True and "doc_0100.md" in resync.output
    if init_elapsed >= 0.05:
        assert inc_elapsed <= init_elapsed * 0.25, (
            f"Unchanged incremental sync not skipping files: init={init_elapsed:.3f}s, inc={inc_elapsed:.3f}s"
        )

    # Modify 1 doc & delete 1 doc -> incremental delta reflected immediately
    (sources_dir / "doc_0005.md").write_text("# Updated\nUNIQUE_DELTA_TOKEN_9911\n", encoding="utf-8")
    (sources_dir / "doc_0006.md").unlink()
    r_mod = executor.execute(
        ToolCall(call_id="mod", tool_name="source_search", arguments={"action": "search", "query": "UNIQUE_DELTA_TOKEN_9911"}),
        constraints=constraints,
    )
    assert r_mod.ok is True and "doc_0005.md" in r_mod.output
    r_del = executor.execute(
        ToolCall(call_id="del", tool_name="source_search", arguments={"action": "search", "query": "DOCKEY_0006"}),
        constraints=constraints,
    )
    assert r_del.ok is True and "doc_0006.md" not in r_del.output

    # Backup & Restore integrity check
    settings = make_isolated_settings(tmp_path, "backup_fts5")
    b_root = Path(settings.workspace.root)
    with TestClient(create_app(settings)) as client:
        m = client.post("/api/dots/missions", json={"objective": "FTS5 backup", "title": "BKP"}).json()
        mission_id = m["mission_id"]
        client.post(
            f"/api/dots/missions/{mission_id}/sources",
            json={"filename": "bkp_doc.md", "content": "# Backup Anchor\nBACKUP_UNIQUE_NEEDLE_42\n"},
        )
    ws_cfg = WorkspaceSettings(root=str(b_root))
    bkp = create_backup(ws_cfg, label="blind-fts5")
    assert bkp.archive_path.is_file()

    # Check SQLite integrity on any DB files inside workspace after restore
    restored = restore_backup(ws_cfg, source=str(bkp.archive_path), force=True)
    assert restored is not None
    for db_file in b_root.rglob("*.db"):
        con = sqlite3.connect(str(db_file))
        try:
            check = con.execute("PRAGMA integrity_check").fetchone()
            assert check is not None and check[0] == "ok", f"SQLite integrity_check failed on {db_file}: {check}"
        finally:
            con.close()
