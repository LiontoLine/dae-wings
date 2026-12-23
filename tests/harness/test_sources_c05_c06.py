"""Tests for Phase 1 Track C: C05 multi-format extraction, Zip-bomb/XXE guards, >512KB chunking,
SQLite FTS5 incremental indexing (500-doc P95 < 15ms), C06 web_fetch purification, capture clip/inbox,
and practical CLI subcommands (doctor/brief/ingest/recipe/approvals).
"""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.identity import Role
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolCall
from daedalus.harness.evidence import (
    CHUNK_MAX_BYTES,
    CHUNK_THRESHOLD_BYTES,
    SourceEvidenceError,
    SourceIndex,
    chunk_document_to_blobs,
    extract_source_document,
    extract_source_snippet,
)
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.tools.sources import register_source_tools
from daedalus.harness.tools.web import clean_html_to_markdown, register_web_fetch_tool
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store import EventStore
from daedalus.security.outbound import SecretInPayload
from daedalus.service.app import create_app


def _make_docx_bytes(paragraphs: list[tuple[str, str]], table: list[list[str]] | None = None) -> bytes:
    """Build a minimal valid `.docx` archive with `(style, text)` paragraphs and optional table."""
    body_xml: list[str] = []
    for style, text in paragraphs:
        if style:
            body_xml.append(
                f'<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>'
            )
        else:
            body_xml.append(f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
    if table:
        rows = "".join(
            "<w:tr>"
            + "".join(f"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>" for cell in row)
            + "</w:tr>"
            for row in table
        )
        body_xml.append(f"<w:tbl>{rows}</w:tbl>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>" + "".join(body_xml) + "</w:body></w:document>",
        )
    return buf.getvalue()


def _make_xlsx_bytes(sheet_name: str, rows: list[list[str]]) -> bytes:
    shared: list[str] = []
    shared_idx: dict[str, int] = {}

    def _sid(val: str) -> int:
        if val not in shared_idx:
            shared_idx[val] = len(shared)
            shared.append(val)
        return shared_idx[val]

    row_xml: list[str] = []
    for r_i, row in enumerate(rows, start=1):
        cells: list[str] = []
        for c_i, val in enumerate(row):
            col = chr(ord("A") + c_i)
            cells.append(f'<c r="{col}{r_i}" t="s"><v>{_sid(val)}</v></c>')
        row_xml.append(f'<row r="{r_i}">{"".join(cells)}</row>')

    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s}</t></si>" for s in shared)
        + "</sst>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{sheet_name}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )
    ws_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>" + "".join(row_xml) + "</sheetData></worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", ws_xml)
    return buf.getvalue()


def _make_pptx_bytes(slides: list[tuple[str, list[str]]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx, (title, bullets) in enumerate(slides, start=1):
            bullet_xml = "".join(f"<a:p><a:r><a:t>{b}</a:t></a:r></a:p>" for b in bullets)
            slide_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                '<p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>'
                f"<p:txBody><a:p><a:r><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>"
                f"<p:sp><p:txBody>{bullet_xml}</p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>"
            )
            zf.writestr(f"ppt/slides/slide{idx}.xml", slide_xml)
    return buf.getvalue()


def test_c05_all_five_formats_extraction_and_anchors(tmp_path: Path) -> None:
    sources_dir = tmp_path / "sources"
    sources_dir.mkdir(parents=True)

    # 1. .docx
    docx_bytes = _make_docx_bytes(
        [("Heading1", "项目里程碑"), ("", "第一阶段完成多格式直读与增量检索。")],
        table=[["模块", "状态"], ["C05", "已完成"]],
    )
    (sources_dir / "plan.docx").write_bytes(docx_bytes)
    doc_docx = extract_source_document(sources_dir / "plan.docx")
    assert doc_docx["format"] == "docx"
    assert "项目里程碑" in doc_docx["metadata"]["headings"]
    assert doc_docx["metadata"]["paragraphs_count"] == 2
    snip_docx = extract_source_snippet(tmp_path, "sources/plan.docx", heading="项目里程碑")
    assert snip_docx["heading_found"] is True
    assert "多格式直读" in snip_docx["snippet"]

    # 2. .xlsx
    xlsx_bytes = _make_xlsx_bytes("Budget", [["Item", "Amount"], ["Infra", "12000"], ["QA", "8000"]])
    (sources_dir / "budget.xlsx").write_bytes(xlsx_bytes)
    doc_xlsx = extract_source_document(sources_dir / "budget.xlsx")
    assert doc_xlsx["format"] == "xlsx"
    assert doc_xlsx["metadata"]["sheets"] == ["Budget"]
    assert doc_xlsx["metadata"]["row_counts"]["Budget"] == 3
    snip_xlsx = extract_source_snippet(tmp_path, "sources/budget.xlsx", heading="Budget!R2-R3")
    assert snip_xlsx["heading_found"] is True
    assert "12000" in snip_xlsx["snippet"]

    # 3. .pptx
    pptx_bytes = _make_pptx_bytes([("架构演进", ["纯标准库零重型依赖"]), ("安全边界", ["Zip-bomb 硬上限"])])
    (sources_dir / "deck.pptx").write_bytes(pptx_bytes)
    doc_pptx = extract_source_document(sources_dir / "deck.pptx")
    assert doc_pptx["format"] == "pptx"
    assert doc_pptx["metadata"]["slides_count"] == 2
    snip_pptx = extract_source_snippet(tmp_path, "sources/deck.pptx", heading="Slide-2")
    assert snip_pptx["heading_found"] is True
    assert "Zip-bomb" in snip_pptx["snippet"]

    # 4. .eml
    eml_bytes = (
        b"From: alice@example.com\r\n"
        b"To: bob@example.com\r\n"
        b"Subject: Release Checklist\r\n"
        b"Date: Tue, 23 Dec 2026 10:00:00 +0800\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"All offline gates passed.\r\n"
    )
    (sources_dir / "mail.eml").write_bytes(eml_bytes)
    doc_eml = extract_source_document(sources_dir / "mail.eml")
    assert doc_eml["format"] == "eml"
    assert doc_eml["metadata"]["subject"] == "Release Checklist"
    snip_eml = extract_source_snippet(tmp_path, "sources/mail.eml", heading="Body")
    assert snip_eml["heading_found"] is True
    assert "offline gates" in snip_eml["snippet"]

    # 5. .srt
    srt_bytes = (
        "1\n00:00:05,000 --> 00:00:09,500\n欢迎体验 Dae-Wings 离线证据工作台。\n\n"
        "2\n00:01:12,000 --> 00:01:16,250\n所有引用都会自动核验哈希。\n"
    ).encode()
    (sources_dir / "meeting.srt").write_bytes(srt_bytes)
    doc_srt = extract_source_document(sources_dir / "meeting.srt")
    assert doc_srt["format"] == "srt"
    assert doc_srt["metadata"]["cue_count"] == 2
    assert doc_srt["metadata"]["duration_sec"] >= 76.0
    snip_srt = extract_source_snippet(tmp_path, "sources/meeting.srt", heading="00:01:12")
    assert snip_srt["heading_found"] is True
    assert "核验哈希" in snip_srt["snippet"]

    # Secret inside .docx MUST raise SecretInPayload
    secret_tok = "sk-" + "FakeDocxSecretToken" + "1234567890abcdef"
    secret_docx = _make_docx_bytes([("Heading1", "Secrets"), ("", f"token={secret_tok}")])
    with pytest.raises(SecretInPayload):
        extract_source_document(secret_docx, filename="leak.docx", scan_secrets=True)


def test_c05_ooxml_zip_bomb_zip_slip_and_xxe_guards(tmp_path: Path) -> None:
    # 1. >500 entries refused
    buf_many = io.BytesIO()
    with zipfile.ZipFile(buf_many, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(505):
            zf.writestr(f"word/f{i}.xml", "<x/>")
    with pytest.raises(SourceEvidenceError, match="条目数"):
        extract_source_document(buf_many.getvalue(), filename="many.docx")

    # 2. Zip Slip (`../`) refused
    buf_slip = io.BytesIO()
    with zipfile.ZipFile(buf_slip, "w") as zf:
        zf.writestr("../evil.xml", "<x/>")
    with pytest.raises(SourceEvidenceError, match="Zip Slip"):
        extract_source_document(buf_slip.getvalue(), filename="slip.docx")

    # 3. Single entry > 4 MB & Zip-bomb high compression ratio refused
    buf_bomb = io.BytesIO()
    with zipfile.ZipFile(buf_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"A" * (5 * 1024 * 1024))
    with pytest.raises(SourceEvidenceError):
        extract_source_document(buf_bomb.getvalue(), filename="bomb.docx")

    # 4. >100:1 compression ratio (>1MB uncompressed) refused
    buf_ratio = io.BytesIO()
    with zipfile.ZipFile(buf_ratio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"0" * (2 * 1024 * 1024))
    with pytest.raises(SourceEvidenceError, match="压缩比"):
        extract_source_document(buf_ratio.getvalue(), filename="ratio.docx")

    # 5. XXE <!DOCTYPE / <!ENTITY refused
    buf_xxe = io.BytesIO()
    with zipfile.ZipFile(buf_xxe, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document/>',
        )
    with pytest.raises(SourceEvidenceError, match="XXE"):
        extract_source_document(buf_xxe.getvalue(), filename="xxe.docx")

    # 6. Verify zero residual files on upload rejection via API
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_api")))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "upload guard"}).json()["mission"]["mission_id"]
        resp = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={
                "files": [
                    {
                        "name": "evil.docx",
                        "content_base64": base64.b64encode(buf_xxe.getvalue()).decode("ascii"),
                    }
                ]
            },
        )
        assert resp.status_code == 422
        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        assert not (m_ws / "sources" / "evil.docx").exists()


def test_c05_large_document_chunking_and_fts5_500_doc_latency(tmp_path: Path) -> None:
    # 1. >512 KB document chunked into <= 64 KB blobs and retrievable by anchor
    ws_large = tmp_path / "large_ws"
    (ws_large / "sources").mkdir(parents=True)
    blob_store = ContentAddressedBlobStore(tmp_path / "blobs_large")
    sections = []
    for i in range(40):
        body = f"第 {i} 节核心内容：指标 Alpha_{i} 保持稳定。\n" + ("长文本数据填充内容用于测试分片边界。" * 450)
        sections.append(f"# Section-{i}\n{body}\n")
    big_text = "\n".join(sections)
    assert len(big_text.encode("utf-8")) > CHUNK_THRESHOLD_BYTES
    (ws_large / "sources" / "giant_spec.md").write_text(big_text, encoding="utf-8")

    manifest = chunk_document_to_blobs("sources/giant_spec.md", big_text, blob_store)
    assert manifest["chunk_count"] >= 9
    assert all(c["byte_len"] <= CHUNK_MAX_BYTES for c in manifest["chunks"])

    with SourceIndex(ws_large, blob_store=blob_store) as sidx:
        sync_res = sidx.sync()
        assert sync_res["indexed"] == 1
        rec = sidx.get_file_record("sources/giant_spec.md")
        assert rec is not None and rec["chunk_manifest"] is not None

    snip = extract_source_snippet(ws_large, "sources/giant_spec.md", heading="Section-25", blob_store=blob_store)
    assert snip["heading_found"] is True
    assert "Alpha_25" in snip["snippet"]

    # 2. 500-document FTS5 search P95 < 15ms & unchanged-file skip 100% + fallback_scan
    ws_500 = tmp_path / "ws_500"
    (ws_500 / "sources").mkdir(parents=True)
    for idx in range(500):
        (ws_500 / "sources" / f"doc_{idx:04d}.md").write_text(
            f"# 文档 {idx}\n\n## 指标汇总\n- 批次编号 BATCH_{idx:04d}，离线吞吐提升 {idx % 50 + 10}%。\n",
            encoding="utf-8",
        )

    ws_obj = LocalDirWorkspace(ws_500, blob_store=ContentAddressedBlobStore(tmp_path / "blobs_500"))
    with SourceIndex(ws_500, blob_store=ws_obj.blob_store) as sidx:
        first_sync = sidx.sync()
        assert first_sync["index_engine"] == "fts5"
        assert first_sync["indexed"] == 500
        assert first_sync["skipped"] == 0

        second_sync = sidx.sync()
        assert second_sync["indexed"] == 0
        assert second_sync["skipped"] == 500
        assert second_sync["elapsed_ms"] < first_sync["elapsed_ms"] * 0.5

        latencies: list[float] = []
        for q_idx in range(20):
            q = f"BATCH_{q_idx * 23:04d}"
            t0 = time.perf_counter()
            res = sidx.search(q, max_results=10)
            latencies.append((time.perf_counter() - t0) * 1000.0)
            assert res["count"] >= 1
            assert any(f"doc_{q_idx * 23:04d}.md" in h["path"] for h in res["hits"])

        p95 = sorted(latencies)[int(len(latencies) * 0.95) - 1]
        assert p95 < 15.0, f"FTS5 P95 latency {p95:.2f}ms exceeded 15ms"

        # Chinese phrase recall via FTS5
        zh_res = sidx.search("离线吞吐提升", max_results=10)
        assert zh_res["count"] >= 1

    # Transparent fallback_scan when FTS5 unavailable
    with SourceIndex(ws_500, db_path=tmp_path / "fallback.db", force_fallback=True) as fb:
        fb_sync = fb.sync()
        assert fb_sync["index_engine"] == "fallback_scan"
        assert fb_sync["indexed"] == 500
        fb_res = fb.search("BATCH_0123", max_results=5)
        assert fb_res["index_engine"] == "fallback_scan"
        assert fb_res["count"] >= 1

    # Verify source_search tool uses FTS5 transparently
    reg = ToolRegistry()
    register_source_tools(reg, ws_obj)
    tool = reg.get("source_search")
    assert tool is not None
    out = tool.handler({"action": "search", "query": "BATCH_0042"})
    assert out.ok is True
    payload = json.loads(out.output)
    assert payload["index_engine"] == "fts5"
    assert payload["count"] >= 1


def test_c06_web_fetch_clean_mode_and_redirect_ssrf_guard() -> None:
    noisy_html = (
        "<!DOCTYPE html><html><head><title>Noise</title>"
        "<style>" + ("body{color:#111;margin:0;padding:0;}" * 120) + "</style>"
        "<script>" + ("console.log('tracking_pixel_noise_payload');" * 120) + "</script>"
        "</head><body>"
        "<nav><a href='/a'>Home</a><a href='/b'>Pricing</a><a href='/c'>Login</a>" + ("<span>nav</span>" * 80) + "</nav>"
        "<aside>" + ("<p>Sidebar advertisement content</p>" * 40) + "</aside>"
        "<main><h1>Dae-Wings Architecture</h1><p>Deterministic control plane keeps agent actions verifiable.</p>"
        "<ul><li>Zero heavy SDK</li><li>Strict CSP</li></ul></main>"
        "<footer>Copyright 2026</footer></body></html>"
    )
    cleaned = clean_html_to_markdown(noisy_html)
    reduction = 1.0 - (len(cleaned.encode("utf-8")) / len(noisy_html.encode("utf-8")))
    assert reduction >= 0.50
    assert "# Dae-Wings Architecture" in cleaned
    assert "Deterministic control plane" in cleaned
    assert "tracking_pixel_noise_payload" not in cleaned

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/bounce":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            data = noisy_html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        _, port = srv.server_address[:2]
        reg = ToolRegistry()
        register_web_fetch_tool(reg, allowed_domains=("127.0.0.1",), allow_loopback=True, resolve_dns=False)
        wf = reg.get("web_fetch")
        assert wf is not None

        res_clean = wf.handler({"url": f"http://127.0.0.1:{port}/article"})
        assert res_clean.ok is True
        assert res_clean.tainted is True
        assert len(res_clean.output.encode("utf-8")) < len(noisy_html.encode("utf-8")) * 0.5
        assert "Dae-Wings Architecture" in res_clean.output

        res_raw = wf.handler({"url": f"http://127.0.0.1:{port}/article", "extract_mode": "raw"})
        assert res_raw.ok is True
        assert res_raw.tainted is True
        assert "<script>" in res_raw.output

        with pytest.raises(BoundaryViolation, match="redirect target blocked"):
            wf.handler({"url": f"http://127.0.0.1:{port}/bounce"})
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3)


def test_c06_capture_clip_bookmarklet_and_inbox_scan(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        # Bookmarklet metadata: zero polling, zero CDN
        bm = client.get("/api/dots/capture/bookmarklet")
        assert bm.status_code == 200
        bm_data = bm.json()
        assert bm_data["background_clipboard_polling"] is False
        assert bm_data["external_cdn"] is False
        assert "/api/dots/capture/clip" in bm_data["bookmarklet_url"]

        # Clip content succeeds, marks tainted, idempotent on duplicate
        clip_req = {
            "url": "https://example.com/notes",
            "title": "Architecture Note",
            "content": "Deterministic harnesses prevent silent drift.",
            "tags": ["arch", "security"],
        }
        r1 = client.post("/api/dots/capture/clip", json=clip_req)
        assert r1.status_code == 201
        d1 = r1.json()
        assert d1["tainted"] is True
        assert d1["deduplicated"] is False

        r2 = client.post("/api/dots/capture/clip", json=clip_req)
        assert r2.status_code == 201
        assert r2.json()["deduplicated"] is True

        # Clip with credential rejected
        secret_tok = "sk-" + "ClipLeakSecretValue" + "9876543210abcdef"
        r_bad = client.post(
            "/api/dots/capture/clip",
            json={"url": "https://example.com", "title": "Leak", "content": f"api_key={secret_tok}"},
        )
        assert r_bad.status_code == 422

        # Inbox scan: valid .docx + .md ingested idempotently; .env & secret file rejected in place
        inbox = Path(settings.workspace.root_path) / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        (inbox / "memo.md").write_text("# Inbox Memo\nKey fact for quarterly review.\n", encoding="utf-8")
        (inbox / "sheet.xlsx").write_bytes(_make_xlsx_bytes("Data", [["K", "V"], ["A", "1"]]))
        (inbox / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (inbox / "leak.txt").write_text(f"token={secret_tok}\n", encoding="utf-8")

        scan1 = client.post("/api/dots/capture/inbox/scan", json={})
        assert scan1.status_code == 200
        s1 = scan1.json()
        assert s1["tainted"] is True
        assert len(s1["ingested"]) == 2
        assert any(r["name"] == "leak.txt" for r in s1["rejected"])
        assert (inbox / "leak.txt").exists()  # rejected file stays in place

        # Re-putting identical content is skipped idempotently
        (inbox / "memo.md").write_text("# Inbox Memo\nKey fact for quarterly review.\n", encoding="utf-8")
        scan2 = client.post("/api/dots/capture/inbox/scan", json={"mission_id": s1["mission_id"]})
        assert scan2.status_code == 200
        assert len(scan2.json()["ingested"]) == 0
        assert len(scan2.json()["skipped"]) == 1


def test_c06_cli_doctor_brief_ingest_recipe_approvals(tmp_path: Path) -> None:
    ws = tmp_path / "cli_ws"
    ws.mkdir(parents=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    env["DAEDALUS_OWNER_SECRET"] = "cli-owner-test-secret-phrase"

    def _run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "daedalus", *cli_args],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    # 1. doctor --json
    doc = _run_cli("doctor", "--workspace", str(ws), "--json")
    assert doc.returncode == 0, doc.stderr
    doc_json = json.loads(doc.stdout)
    assert doc_json["ok"] is True
    assert doc_json["startup_manifest"]["ok"] is True
    assert "sqlite_version" in doc_json
    assert "fts5_available" in doc_json
    assert doc_json["isolation"]["selected"]

    # 2. brief --json
    br = _run_cli("brief", "--workspace", str(ws), "--json")
    assert br.returncode == 0, br.stderr
    br_json = json.loads(br.stdout)
    assert "summary" in br_json and "rendered_markdown" in br_json

    # 3. recipe list --json
    rec = _run_cli("recipe", "list", "--workspace", str(ws), "--json")
    assert rec.returncode == 0, rec.stderr
    rec_json = json.loads(rec.stdout)
    assert rec_json["ok"] is True
    assert rec_json["count"] >= 1

    # 4. ingest <file> --mission <mid> --json
    # Create a mission via EventStore/DotsRuntime first, plus an outbox approval + enrolled owner.
    with EventStore(ws / "daedalus.db") as store:
        from daedalus.harness.handoff import MissionManager
        from daedalus.harness.outbox import ToolOutbox

        blobs = ContentAddressedBlobStore(ws / "blobs")
        mm = MissionManager(store, blobs)
        mission = mm.create_mission(objective="CLI test mission", title="CLI", workspace_root=str(ws / "m1"))
        mid = mission.mission_id

        from daedalus.harness.contracts import ToolSpec

        outbox = ToolOutbox(store, blobs)
        prep = outbox.prepare(
            ToolCall(call_id="c_cli", tool_name="external_webhook", arguments={"url": "https://example.com"}),
            ToolSpec(
                name="external_webhook",
                description="External webhook",
                risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            ),
            mission_id=mid,
            session_id="sess_cli",
            turn=1,
            tainted_context=False,
            require_approval=True,
        )
        outbox_id = prep.record.outbox_id
        args_digest = prep.record.args_digest

        registry = OwnerRegistry(store=store, required=True, environ=env)
        registry.enroll("alice", role=Role.OWNER, secret_env="DAEDALUS_OWNER_SECRET", display_name="Alice")
        from daedalus.harness.runtime import approval_sign_subject

        valid_sig = registry.sign("alice", approval_sign_subject(outbox_id, args_digest))

    sample_docx = tmp_path / "cli_input.docx"
    sample_docx.write_bytes(_make_docx_bytes([("Heading1", "CLI Ingest"), ("", "Ingested via CLI successfully.")]))
    ing = _run_cli("ingest", str(sample_docx), "--mission", mid, "--workspace", str(ws), "--json")
    assert ing.returncode == 0, ing.stderr
    ing_json = json.loads(ing.stdout)
    assert ing_json["ok"] is True
    assert ing_json["sources"][0]["format"] == "docx"

    # 5. approvals list / approve (enforcing OwnerRegistry signature!) / reject
    al = _run_cli("approvals", "list", "--workspace", str(ws), "--json")
    assert al.returncode == 0, al.stderr
    al_json = json.loads(al.stdout)
    assert al_json["signature_enforced"] is True
    assert any(a["outbox_id"] == outbox_id for a in al_json["approvals"])

    # Missing token MUST fail closed with non-zero exit code
    bad_ap = _run_cli("approvals", "approve", outbox_id, "--actor", "alice", "--no-resume", "--workspace", str(ws), "--json")
    assert bad_ap.returncode != 0

    # Valid OwnerRegistry signature succeeds
    good_ap = _run_cli(
        "approvals",
        "approve",
        outbox_id,
        "--actor",
        "alice",
        "--token",
        valid_sig,
        "--no-resume",
        "--workspace",
        str(ws),
        "--json",
    )
    assert good_ap.returncode == 0, good_ap.stderr
    assert json.loads(good_ap.stdout)["ok"] is True
