"""Blind tests for C07: Truth Seal metrics & anti-hallucination downgrade, Evidence Studio view, and 6 zero-SDK export formats.

Covers public requirements: P1-REQ-25, P1-REQ-26, P1-REQ-27.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.harness.evidence import extract_source_snippet
from daedalus.service.app import create_app
from tests.blind.phase1.conftest import (
    STATIC_ROOT,
    make_isolated_settings,
)

# ---------------------------------------------------------------------------
# P1-REQ-25: Truth Seal quantitative metrics & fail-closed downgrade rules
# ---------------------------------------------------------------------------


def test_p1_req_25_truth_seal_metrics_determinism_and_downgrade_laws(tmp_path: Path) -> None:
    """P1-REQ-25: Truth Seal exposes full metrics, deterministic seal_digest, and downgrades broken/stale claims."""
    settings = make_isolated_settings(tmp_path, "truth-seal-ws")
    with TestClient(create_app(settings)) as client:
        dots = client.app.state.daedalus.dots  # type: ignore[union-attr]
        m = client.post("/api/dots/missions", json={"objective": "Draft verified report", "title": "SealTest"}).json()
        mission_id = m["mission_id"]
        m_ws = Path(dots.missions.get_mission(mission_id).workspace_root)
        (m_ws / "sources").mkdir(parents=True, exist_ok=True)
        (m_ws / "drafts").mkdir(parents=True, exist_ok=True)

        # Seed a real source & retrieve its true short hash
        (m_ws / "sources" / "metrics.md").write_text(
            "# Q4 Revenue\n\nTotal Q4 revenue reached $9.4M with 64% gross margin.\n",
            encoding="utf-8",
        )
        snip = extract_source_snippet(m_ws, "sources/metrics.md", heading="Q4 Revenue")
        real_hash = snip["short_hash"]
        assert real_hash

        # 1. Valid cited draft -> full truth_seal schema + deterministic seal_digest
        valid_draft = (
            "# Executive Brief\n\n"
            f"Total Q4 revenue reached $9.4M with 64% gross margin [来源: sources/metrics.md#Q4 Revenue @{real_hash}].\n"
        )
        (m_ws / "drafts" / "brief.md").write_text(valid_draft, encoding="utf-8")

        v1 = client.post(
            f"/api/dots/missions/{mission_id}/verify",
            json={"draft_path": "drafts/brief.md", "expected_files": ["drafts/brief.md"]},
        )
        assert v1.status_code == 200, v1.text
        seal_get = client.get(f"/api/dots/missions/{mission_id}/truth-seal", params={"draft_path": "drafts/brief.md"})
        assert seal_get.status_code == 200, seal_get.text
        seal = seal_get.json()
        if "truth_seal" in seal and isinstance(seal["truth_seal"], dict):
            seal = seal["truth_seal"]

        required_fields = (
            "mission_id",
            "seal_grade",
            "seal_label",
            "verification_status",
            "evidence_coverage_ratio",
            "cited_claims",
            "total_checked_claims",
            "verified_citations",
            "total_citations",
            "broken_citations_count",
            "stale_citations_count",
            "missing_heading_count",
            "uncited_claims_count",
            "conflict_count",
            "tainted_context",
            "verified_files",
            "missing_files",
            "stale_unwritten_files",
            "seal_digest",
            "verified_at",
        )
        for field in required_fields:
            assert field in seal, f"truth_seal missing required contract field {field!r}: {seal}"
        assert len(str(seal["seal_digest"])) == 64
        assert int(seal["verified_citations"]) >= 1
        assert int(seal["broken_citations_count"]) == 0

        # Deterministic digest check across repeated calls
        seal_again = client.get(f"/api/dots/missions/{mission_id}/truth-seal", params={"draft_path": "drafts/brief.md"}).json()
        if "truth_seal" in seal_again and isinstance(seal_again["truth_seal"], dict):
            seal_again = seal_again["truth_seal"]
        assert seal_again["seal_digest"] == seal["seal_digest"], "seal_digest must be 100% deterministic for identical state"

        # 2. Forged citation -> MUST set verification_status=DRIFT_DETECTED and seal_grade=PARTIAL (NEVER VERIFIED)
        forged_draft = (
            "# Forged Brief\n\n"
            "Revenue doubled to $99M [来源: sources/phantom.md#FakeSection @deadbeef].\n"
        )
        (m_ws / "drafts" / "forged.md").write_text(forged_draft, encoding="utf-8")
        vf = client.post(
            f"/api/dots/missions/{mission_id}/verify",
            json={"draft_path": "drafts/forged.md", "expected_files": ["drafts/forged.md"]},
        )
        assert vf.status_code == 200, vf.text
        sf = client.get(f"/api/dots/missions/{mission_id}/truth-seal", params={"draft_path": "drafts/forged.md"}).json()
        if "truth_seal" in sf and isinstance(sf["truth_seal"], dict):
            sf = sf["truth_seal"]
        assert int(sf["broken_citations_count"]) >= 1
        assert sf["verification_status"] == "DRIFT_DETECTED"
        assert sf["seal_grade"] == "PARTIAL", f"Broken citation MUST downgrade seal_grade to PARTIAL, got {sf['seal_grade']}"

        # 3. Stale citation (source mutated after draft was written) -> MUST NOT be VERIFIED
        (m_ws / "sources" / "metrics.md").write_text(
            "# Q4 Revenue\n\nRevised Q4 revenue is $8.9M after audit adjustments.\n",
            encoding="utf-8",
        )
        vs = client.post(
            f"/api/dots/missions/{mission_id}/verify",
            json={"draft_path": "drafts/brief.md", "expected_files": ["drafts/brief.md"]},
        )
        assert vs.status_code == 200, vs.text
        ss = client.get(f"/api/dots/missions/{mission_id}/truth-seal", params={"draft_path": "drafts/brief.md"}).json()
        if "truth_seal" in ss and isinstance(ss["truth_seal"], dict):
            ss = ss["truth_seal"]
        assert int(ss["stale_citations_count"]) >= 1
        assert ss["seal_grade"] != "VERIFIED", f"Stale citation MUST NOT receive VERIFIED grade: {ss}"


# ---------------------------------------------------------------------------
# P1-REQ-26: Dual-pane Evidence & Revision Studio frontend view
# ---------------------------------------------------------------------------


def test_p1_req_26_evidence_studio_frontend_view_contract() -> None:
    """P1-REQ-26: evidence_studio.js exists, uses safe DOM only, links citations to anchors & displays Truth Seal."""
    studio_path = STATIC_ROOT / "js" / "views" / "evidence_studio.js"
    assert studio_path.is_file(), "Missing static/js/views/evidence_studio.js"
    src = studio_path.read_text(encoding="utf-8")

    assert ".innerHTML" not in src, "evidence_studio.js must use safe dom.js construction, never .innerHTML"
    assert "truth" in src.lower() and "seal" in src.lower(), "evidence_studio.js must render Truth Seal panel"
    assert "citation" in src.lower() or "anchor" in src.lower() or "source" in src.lower()


# ---------------------------------------------------------------------------
# P1-REQ-27: 6 zero-dependency export formats + self-verifying ZIP manifest + secret block
# ---------------------------------------------------------------------------


def test_p1_req_27_six_export_formats_zip_manifest_and_secret_refusal(tmp_path: Path) -> None:
    """P1-REQ-27: html/md/docx/xlsx/ics/zip exports are valid, zip manifest.sha256 self-verifies, secrets & traversal blocked."""
    settings = make_isolated_settings(tmp_path, "export-ws")
    with TestClient(create_app(settings)) as client:
        dots = client.app.state.daedalus.dots  # type: ignore[union-attr]
        m = client.post("/api/dots/missions", json={"objective": "Export deliverables", "title": "ExportTest"}).json()
        mission_id = m["mission_id"]
        m_ws = Path(dots.missions.get_mission(mission_id).workspace_root)
        (m_ws / "sources").mkdir(parents=True, exist_ok=True)
        (m_ws / "drafts").mkdir(parents=True, exist_ok=True)

        (m_ws / "sources" / "plan.md").write_text(
            "# Milestones\n\nPhase 1 ships on 2026-12-30 with zero external SDKs.\n",
            encoding="utf-8",
        )
        snip = extract_source_snippet(m_ws, "sources/plan.md", heading="Milestones")
        h = snip["short_hash"]

        draft_body = (
            "# Phase 1 Delivery Report\n\n"
            f"Phase 1 ships on 2026-12-30 [来源: sources/plan.md#Milestones @{h}].\n\n"
            "XSS check token: <script>alert('xss')</script>\n\n"
            "| Metric | Target | Status |\n"
            "| --- | --- | --- |\n"
            "| FTS5 P95 | <15ms | Ready |\n"
            "| Zip Bomb Guard | 100% | Ready |\n\n"
            "- [ ] 2026-12-30 Sign off Phase 1 release\n"
            "- [ ] 2026-12-31 Publish v0.8.2 tag\n"
        )
        (m_ws / "drafts" / "delivery.md").write_text(draft_body, encoding="utf-8")

        # 1. HTML export (self-contained, zero <script>, XSS escaped, nosniff)
        r_html = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "html", "strip_citations": False},
        )
        assert r_html.status_code == 200, r_html.text
        assert r_html.headers.get("X-Content-Type-Options", "").lower() == "nosniff"
        assert "content-disposition" in {k.lower() for k in r_html.headers}
        html_out = r_html.text
        assert "<script>" not in html_out.lower()
        assert "&lt;script&gt;" in html_out
        assert "cdn.jsdelivr.net" not in html_out and "unpkg.com" not in html_out

        # 2. Markdown export (strip_citations=True vs False)
        r_md_keep = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "md", "strip_citations": False},
        )
        r_md_strip = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "md", "strip_citations": True},
        )
        assert r_md_keep.status_code == 200 and r_md_strip.status_code == 200
        assert "[来源:" in r_md_keep.text
        assert "[来源:" not in r_md_strip.text
        assert "Phase 1 Delivery Report" in r_md_strip.text

        # 3. DOCX export (valid OOXML zip & round-trip readable via C05 extractor)
        r_docx = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "docx"},
        )
        assert r_docx.status_code == 200, r_docx.text
        with zipfile.ZipFile(io.BytesIO(r_docx.content)) as zf:
            names = set(zf.namelist())
            assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml"}.issubset(names)
        rt_ws = tmp_path / "roundtrip_ws"
        (rt_ws / "sources").mkdir(parents=True)
        (rt_ws / "sources" / "rt.docx").write_bytes(r_docx.content)
        rt_docx_snip = extract_source_snippet(rt_ws, "sources/rt.docx")
        assert "Phase 1 Delivery Report" in rt_docx_snip.get("snippet", "")

        # 4. XLSX export (valid OOXML zip & round-trip readable via C05 extractor)
        r_xlsx = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "xlsx"},
        )
        assert r_xlsx.status_code == 200, r_xlsx.text
        with zipfile.ZipFile(io.BytesIO(r_xlsx.content)) as zf:
            names = set(zf.namelist())
            assert {"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/worksheets/sheet1.xml"}.issubset(names)
        (rt_ws / "sources" / "rt.xlsx").write_bytes(r_xlsx.content)
        rt_xlsx_snip = extract_source_snippet(rt_ws, "sources/rt.xlsx")
        assert "FTS5 P95" in rt_xlsx_snip.get("snippet", "") or "Metric" in rt_xlsx_snip.get("snippet", "")

        # 5. ICS export (RFC 5545 text/calendar with VCALENDAR & VEVENT/VTODO)
        r_ics = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "ics"},
        )
        assert r_ics.status_code == 200, r_ics.text
        ics_text = r_ics.text
        assert "BEGIN:VCALENDAR" in ics_text and "END:VCALENDAR" in ics_text
        assert "BEGIN:VEVENT" in ics_text or "BEGIN:VTODO" in ics_text

        # 6. ZIP self-verifying evidence bundle (draft.md, sources/*, truth_seal.json, manifest.sha256)
        r_zip = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "drafts/delivery.md", "format": "zip"},
        )
        assert r_zip.status_code == 200, r_zip.text
        with zipfile.ZipFile(io.BytesIO(r_zip.content)) as zf:
            znames = set(zf.namelist())
            assert "draft.md" in znames
            assert "truth_seal.json" in znames
            assert "manifest.sha256" in znames
            assert any(n.startswith("sources/") and n.endswith("plan.md") for n in znames), (
                f"Referenced source missing from evidence zip: {znames}"
            )
            seal_json = json.loads(zf.read("truth_seal.json").decode("utf-8"))
            assert "seal_digest" in seal_json

            # Independently verify every hash in manifest.sha256
            manifest_lines = [ln.strip() for ln in zf.read("manifest.sha256").decode("utf-8").splitlines() if ln.strip()]
            assert len(manifest_lines) >= 3
            for line in manifest_lines:
                m_line = re.match(r"^([0-9a-f]{64})\s+\*?(.+)$", line)
                assert m_line is not None, f"Invalid manifest.sha256 line format: {line!r}"
                expected_hex, rel = m_line.group(1), m_line.group(2).strip()
                assert rel in znames, f"manifest.sha256 references missing archive entry {rel!r}"
                actual_hex = hashlib.sha256(zf.read(rel)).hexdigest()
                assert actual_hex == expected_hex, f"Hash mismatch for {rel} in evidence zip"

        # 7. Path traversal rejected
        r_trav = client.post(
            f"/api/dots/missions/{mission_id}/export",
            json={"path": "../etc/passwd", "format": "md"},
        )
        assert r_trav.status_code in (400, 403, 404, 422)

        # 8. Draft containing plaintext secret MUST be refused on ALL 6 export formats
        (m_ws / "drafts" / "leaky.md").write_text(
            "# Secret Draft\nToken: ghp_BlindExportSecretRefused998877665544\n",
            encoding="utf-8",
        )
        for fmt in ("html", "md", "docx", "xlsx", "ics", "zip"):
            r_leak = client.post(
                f"/api/dots/missions/{mission_id}/export",
                json={"path": "drafts/leaky.md", "format": fmt},
            )
            assert r_leak.status_code in (409, 422), (
                f"Export format {fmt!r} failed to block secret-bearing draft (HTTP {r_leak.status_code})"
            )
