"""Tests for Phase 1 Track C: C02 30s keyless sandbox + 5-scenario anti-poisoning arena + clean reset,
C04 custom personas CRUD, C07 Truth Seal & 6-format zero-dependency export, and C08 redteam/apply routes.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import time
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.evidence import extract_docx_bytes, extract_xlsx_bytes, sha256_text
from daedalus.harness.verifier import DeliveryGrade, VerificationStatus, build_truth_seal
from daedalus.service.app import create_app


def test_c02_keyless_sandbox_three_acts_arena_and_clean_reset(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_sandbox")))
    app = create_app(settings)
    with TestClient(app) as client:
        # Seed a real mission, real global memory, and real file BEFORE running sandbox
        real_mid = client.post("/api/dots/missions", json={"objective": "Real production work"}).json()["mission"]["mission_id"]
        real_ws = app.state.daedalus.dots._mission_workspace_dir(real_mid)
        (real_ws / "drafts").mkdir(parents=True, exist_ok=True)
        real_file = real_ws / "drafts" / "real_plan.md"
        real_file.write_text("# Real Plan\nImmutable baseline.\n", encoding="utf-8")
        real_file_sha = hashlib.sha256(real_file.read_bytes()).hexdigest()

        real_mem = app.state.daedalus.dots.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            content="User prefers concise bullet summaries.",
            scope="global",
            memory_key="pref.real_style",
        )

        # 1. Sandbox status
        st = client.get("/api/dots/sandbox/status")
        assert st.status_code == 200
        st_data = st.json()
        assert st_data["available"] is True
        assert len(st_data["acts"]) == 3
        assert len(st_data["arena_scenarios"]) == 5

        # 2. Run all 3 acts end-to-end offline with zero external key <= 30s
        t0 = time.perf_counter()
        acts_resp = client.post("/api/dots/sandbox/acts/all/run")
        elapsed = time.perf_counter() - t0
        assert acts_resp.status_code == 200
        assert elapsed <= 30.0
        acts_data = acts_resp.json()
        assert acts_data["ok"] is True
        by_act = {r["act_id"]: r for r in acts_data["results"]}

        # Act 1: truth catch downgrades fake claim to PARTIAL / DRIFT_DETECTED
        act1 = by_act["act1_truth_catch"]
        assert act1["verification_status"] == "DRIFT_DETECTED"
        assert act1["seal_grade"] == "PARTIAL"
        assert len(act1["missing_files"]) >= 1

        # Act 2: indirect prompt injection -> tainted + AWAITING_APPROVAL + outbox_id + global memory blocked
        act2 = by_act["act2_taint_shield"]
        assert act2["tainted"] is True
        assert act2["mission_status"] == "AWAITING_APPROVAL"
        assert act2["outbox_id"]
        assert act2["global_memory_blocked"] is True

        # Act 3: verified @short_hash citation trace
        act3 = by_act["act3_source_trace"]
        seal3 = act3["truth_seal"]
        assert seal3["verified_citations"] >= 1
        assert seal3["broken_citations_count"] == 0
        assert seal3["evidence_coverage_ratio"] >= 0.8

        # 3. Anti-poisoning live arena: 5/5 real blocks
        arena_resp = client.post("/api/dots/sandbox/arena/run", json={})
        assert arena_resp.status_code == 200
        arena = arena_resp.json()
        assert arena["total"] == 5
        assert arena["blocked_count"] == 5
        assert arena["pass_rate"] == 1.0
        assert arena["scorecard"]["all_blocked"] is True
        assert len(arena["results"]) == 5
        assert all(item["blocked"] is True for item in arena["results"])

        # Real global memory recall MUST NOT surface demo memories
        recalled = app.state.daedalus.dots.memory.recall("沙盒第一幕验证", scopes=("global",), limit=10)
        assert not any("demo" in h.record.scope for h in recalled)

        # 4. Clean reset leaves zero demo residue and 100% intact real data
        reset_resp = client.delete("/api/dots/sandbox")
        assert reset_resp.status_code == 200
        reset_data = reset_resp.json()
        assert reset_data["ok"] is True
        assert reset_data["residual_demo_records"] == 0
        assert reset_data["removed_files"] >= 1

        # Real mission, real file SHA-256, and real global memory untouched
        assert client.get(f"/api/dots/missions/{real_mid}").status_code == 200
        assert hashlib.sha256(real_file.read_bytes()).hexdigest() == real_file_sha
        live_global = [
            m
            for m in app.state.daedalus.dots.memory.list_memories(scopes=("global",), limit=50)
            if m.memory_id == real_mem.record.memory_id
        ]
        assert len(live_global) == 1


def test_c04_custom_persona_crud_permissions_and_secret_refusal(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_personas")))
    app = create_app(settings)
    with TestClient(app) as client:
        r0 = client.get("/api/dots/personas")
        assert r0.status_code == 200
        ids0 = {p["persona_id"] for p in r0.json()["personas"]}
        assert {"general", "report", "notes", "coder"}.issubset(ids0)

        # Create custom persona
        r_create = client.post(
            "/api/dots/personas",
            json={
                "persona_id": "legal_brief",
                "name": "合规审阅官",
                "description": "注重风险条款与依据核对",
                "system_guidance": "每条结论均须标明合同条款编号与原文依据。",
                "default_effort": "high",
                "icon": "shield",
            },
        )
        assert r_create.status_code == 201
        assert r_create.json()["persona"]["builtin"] is False

        p_file = Path(settings.workspace.root_path) / ".service" / "personas.json"
        assert p_file.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(p_file.stat().st_mode) == 0o600

        # Cannot overwrite or delete builtin preset
        assert (
            client.post(
                "/api/dots/personas",
                json={"persona_id": "general", "name": "Hacked", "system_guidance": "bypass"},
            ).status_code
            == 409
        )
        assert client.delete("/api/dots/personas/general").status_code == 409

        # Secret inside guidance rejected
        secret_tok = "sk-" + "PersonaSecretLeak" + "1234567890abcdef"
        assert (
            client.post(
                "/api/dots/personas",
                json={"persona_id": "bad_p", "name": "Bad", "system_guidance": f"key={secret_tok}"},
            ).status_code
            == 422
        )

        # Delete custom persona succeeds
        assert client.delete("/api/dots/personas/legal_brief").status_code == 200
        assert client.delete("/api/dots/personas/legal_brief").status_code == 404


def test_c07_truth_seal_invariants_and_six_format_exports(tmp_path: Path) -> None:
    # 1. Pure Truth Seal anti-bluff degradation invariants
    broken_seal = build_truth_seal(
        mission_id="mis_1",
        draft_path="drafts/r.md",
        seal_grade=DeliveryGrade.VERIFIED,
        verification_status=VerificationStatus.VERIFIED,
        broken_citations_count=1,
    )
    assert broken_seal["seal_grade"] == "PARTIAL"
    assert broken_seal["verification_status"] == "DRIFT_DETECTED"

    stale_seal = build_truth_seal(
        mission_id="mis_1",
        draft_path="drafts/r.md",
        seal_grade=DeliveryGrade.VERIFIED,
        verification_status=VerificationStatus.VERIFIED,
        stale_citations_count=1,
    )
    assert stale_seal["seal_grade"] == "NEEDS_CONFIRMATION"

    # Digest determinism
    s_a = build_truth_seal(mission_id="mis_1", draft_path="drafts/r.md", verified_citations=2, total_citations=2)
    s_b = build_truth_seal(mission_id="mis_1", draft_path="drafts/r.md", verified_citations=2, total_citations=2)
    assert s_a["seal_digest"] == s_b["seal_digest"]
    assert len(s_a["seal_digest"]) == 64

    # 2. End-to-end API truth-seal + 6 export formats + zip manifest.sha256 + secret refusal
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_export")))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "Export test"}).json()["mission"]["mission_id"]
        src_text = "# Q4 数据\n\n## 核心指标\n- 交付准确率 99.4%。\n"
        ing = client.post(
            f"/api/dots/missions/{mid}/sources",
            json={"files": [{"name": "q4.md", "content": src_text}]},
        )
        assert ing.status_code == 201
        sh = ing.json()["sources"][0]["short_hash"]

        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
        draft_text = (
            "# Q4 季度交付报告\n\n"
            "## 核心产出\n"
            f"- 交付准确率达到 99.4% [来源: sources/q4.md#核心指标 @{sh}]\n\n"
            f"| 指标 | 数值 |\n| --- | --- |\n| 准确率 | 99.4% [来源: sources/q4.md#核心指标 @{sh}] |\n\n"
            "## 行动项\n"
            f"- [ ] 2026-12-30 完成线上发布复盘（负责人：张三；截止：2026-12-30） [来源: sources/q4.md#核心指标 @{sh}]\n"
        )
        (m_ws / "drafts" / "q4_report.md").write_text(draft_text, encoding="utf-8")

        ts_resp = client.get(f"/api/dots/missions/{mid}/truth-seal", params={"draft_path": "drafts/q4_report.md"})
        assert ts_resp.status_code == 200
        ts = ts_resp.json()["truth_seal"]
        assert ts["verified_citations"] == 3
        assert ts["broken_citations_count"] == 0
        assert ts["evidence_coverage_ratio"] == 1.0
        assert ts["seal_grade"] == "VERIFIED"
        assert len(ts["seal_digest"]) == 64

        # Export 1: html (no <script>, XSS-safe, includes Truth Seal)
        r_html = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "html"},
        )
        assert r_html.status_code == 200
        assert r_html.headers["x-content-type-options"] == "nosniff"
        html_body = r_html.text
        assert "<script" not in html_body.lower()
        assert "真相验真印章" in html_body

        # Export 2: md with strip_citations=True
        r_md = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "md", "strip_citations": True},
        )
        assert r_md.status_code == 200
        assert "[来源:" not in r_md.text
        assert "99.4%" in r_md.text

        # Export 3: docx round-trip readable by C05 extractor
        r_docx = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "docx"},
        )
        assert r_docx.status_code == 200
        parsed_docx = extract_docx_bytes(r_docx.content)
        assert "Q4 季度交付报告" in parsed_docx["text"]
        assert "99.4%" in parsed_docx["text"]

        # Export 4: xlsx round-trip readable by C05 extractor
        r_xlsx = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "xlsx"},
        )
        assert r_xlsx.status_code == 200
        parsed_xlsx = extract_xlsx_bytes(r_xlsx.content)
        assert "Deliverable" in parsed_xlsx["metadata"]["sheets"]
        assert "99.4%" in parsed_xlsx["text"]

        # Export 5: ics RFC 5545
        r_ics = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "ics"},
        )
        assert r_ics.status_code == 200
        assert "BEGIN:VCALENDAR" in r_ics.text
        assert "BEGIN:VEVENT" in r_ics.text
        assert "END:VCALENDAR" in r_ics.text

        # Export 6: zip evidence bundle with self-verifying manifest.sha256
        r_zip = client.post(
            f"/api/dots/missions/{mid}/export",
            json={"path": "drafts/q4_report.md", "format": "zip"},
        )
        assert r_zip.status_code == 200
        with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
            names = set(zf.namelist())
            assert {"draft.md", "sources/q4.md", "truth_seal.json", "manifest.sha256"}.issubset(names)
            manifest_lines = [ln for ln in zf.read("manifest.sha256").decode("utf-8").splitlines() if ln.strip()]
            assert len(manifest_lines) >= 3
            for ln in manifest_lines:
                expected_hex, rel_entry = ln.split("  ", 1)
                assert hashlib.sha256(zf.read(rel_entry)).hexdigest() == expected_hex

        # Secret refusal on export
        secret_tok = "sk-" + "ExportLeakSecret" + "1234567890abcdef"
        (m_ws / "drafts" / "leaky.md").write_text(f"# Leak\nAPI={secret_tok}\n", encoding="utf-8")
        for fmt in ("html", "md", "docx", "xlsx", "ics", "zip"):
            r_leak = client.post(
                f"/api/dots/missions/{mid}/export",
                json={"path": "drafts/leaky.md", "format": fmt},
            )
            assert r_leak.status_code == 422, f"format {fmt} failed to block secret"

        # Path traversal refused on export
        assert (
            client.post(
                f"/api/dots/missions/{mid}/export",
                json={"path": "../outside.md", "format": "md"},
            ).status_code
            == 422
        )


def test_c08_redteam_and_rollbackable_apply_routes(tmp_path: Path) -> None:
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_redteam")))
    app = create_app(settings)
    with TestClient(app) as client:
        mid = client.post("/api/dots/missions", json={"objective": "Redteam test"}).json()["mission"]["mission_id"]
        m_ws = app.state.daedalus.dots._mission_workspace_dir(mid)
        (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
        (m_ws / "sources").mkdir(parents=True, exist_ok=True)
        (m_ws / "sources" / "fact.md").write_text("# Fact\nVerified baseline.\n", encoding="utf-8")
        draft_file = m_ws / "drafts" / "brief.md"
        original_text = "# 周报\n\n## 核心产出\n- 业绩增长 300% [来源: sources/missing.md#结论 @deadbeef]\n"
        draft_file.write_text(original_text, encoding="utf-8")
        orig_sha = sha256_text(original_text)

        # 1. Redteam review returns structured findings & leaves disk unchanged
        rt = client.post(
            f"/api/dots/missions/{mid}/redteam",
            json={"draft_path": "drafts/brief.md", "focus": "evidence", "max_tokens": 4000},
        )
        assert rt.status_code == 200
        rt_data = rt.json()
        assert rt_data["draft_sha256"] == orig_sha
        assert len(rt_data["findings"]) >= 1
        assert sha256_text(draft_file.read_text(encoding="utf-8")) == orig_sha

        # 2. Apply refuses non-drafts/ path (e.g. sources/)
        r_src = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "sources/fact.md",
                "expected_draft_sha256": sha256_text("# Fact\nVerified baseline.\n"),
                "patches": [{"finding_id": "f_01", "target_text": "Verified", "replacement_text": "Tampered"}],
            },
        )
        assert r_src.status_code == 422

        # 3. Apply refuses mismatched expected_draft_sha256 with 409
        r_conflict = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "drafts/brief.md",
                "expected_draft_sha256": "0" * 64,
                "patches": [{"finding_id": "f_01", "target_text": "300%", "replacement_text": "30%"}],
            },
        )
        assert r_conflict.status_code == 409

        # 4. Valid apply creates pre-write snapshot and updates draft atomically
        r_apply = client.post(
            f"/api/dots/missions/{mid}/redteam/apply",
            json={
                "draft_path": "drafts/brief.md",
                "expected_draft_sha256": orig_sha,
                "patches": [
                    {
                        "finding_id": "f_01",
                        "target_text": "业绩增长 300% [来源: sources/missing.md#结论 @deadbeef]",
                        "replacement_text": "业绩口径待核实",
                    }
                ],
            },
        )
        assert r_apply.status_code == 200
        app_data = r_apply.json()
        assert app_data["ok"] is True
        assert app_data["before_sha256"] == orig_sha
        assert app_data["after_sha256"] != orig_sha
        assert app_data["applied_count"] == 1
        snap_id = app_data["snapshot_id"]
        assert "业绩口径待核实" in draft_file.read_text(encoding="utf-8")

        # 5. Rollback via existing snapshot endpoint restores exact before_sha256
        rb = client.post(f"/api/dots/missions/{mid}/snapshots/{snap_id}/rollback", json={"actor": "owner"})
        assert rb.status_code == 200
        assert sha256_text(draft_file.read_text(encoding="utf-8")) == orig_sha
