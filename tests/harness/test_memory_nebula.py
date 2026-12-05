# ruff: noqa: RUF001
"""End-to-end tests for the Dae-Wings Memory Nebula observatory:
1. Relational graph building (mission origins, evolution chains, semantic & co-domain edges).
2. Automatic thematic + thermodynamic nebula cloud clustering.
3. Reversible demo constellation seeding and surgical clearing (never touches real memories).
4. Standalone `/wings/nebula` route, homepage entry link, offline/zero-CDN/unique-ID integrity.
5. Node verification of `nebula.js` physics layout, constellation tracing & XSS-safe inspector.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.harness.contracts import MemoryLayer
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICE_DIR = REPO_ROOT / "src" / "daedalus" / "service"
STATIC_DIR = SERVICE_DIR / "static"
TEMPLATES_DIR = SERVICE_DIR / "templates"


def _run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_memory_nebula_seed_graph_clusters_edges_and_clean_clear(tmp_path: Path) -> None:
    """Seeding builds rich clouds/origins/evolution/entanglement without polluting real missions,
    and clearing removes strictly demo_nebula:* records while preserving real user memories.
    """
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)
    with TestClient(app) as client:
        # 1. Create 1 real mission and 1 real memory linked to it
        real_mid = client.post(
            "/api/dots/missions",
            json={"title": "真实周报协作", "objective": "整理本周真实项目进展"},
        ).json()["mission"]["mission_id"]

        runtime = app.state.daedalus.dots
        real_rec = runtime.memory.remember(
            layer=MemoryLayer.SEMANTIC,
            scope="global",
            memory_key="profile.real_team",
            content="真实记忆：我们每周四下午做研发周报预演",
            importance=0.75,
            source_ref=f"auto_learned:{real_mid}",
        ).record

        # 2. Seed reversible demo constellation
        seed1 = client.post("/api/dots/memories/nebula/seed-demo")
        assert seed1.status_code == 200
        body1 = seed1.json()
        assert body1["seeded"] is True
        assert body1["created_count"] >= 16

        # Demo seed MUST NOT add fake missions to the user's real chat sidebar!
        missions_list = client.get("/api/dots/missions").json()["missions"]
        assert len(missions_list) == 1
        assert missions_list[0]["mission_id"] == real_mid

        # Idempotent second seed without reset=true creates 0 duplicates
        seed2 = client.post("/api/dots/memories/nebula/seed-demo")
        assert seed2.status_code == 200
        assert seed2.json()["already_present"] is True
        assert seed2.json()["created_count"] == 0

        # 3. Inspect full Nebula Graph API
        neb = client.get("/api/dots/memories/nebula").json()
        summary = neb["summary"]
        assert summary["cluster_count"] >= 5
        assert summary["memory_count"] >= 17
        assert summary["mission_origin_count"] == 5  # 4 demo origins + 1 real mission
        assert summary["origin_edge_count"] >= 17
        assert summary["evolution_edge_count"] >= 2
        assert summary["semantic_edge_count"] >= 8
        assert summary["hot_count"] >= 3
        assert summary["warm_count"] >= 4
        assert summary["cold_count"] >= 2
        assert summary["has_demo"] is True

        # Verify real mission origin has direct jump URL back to `/wings?mission=<id>`
        real_origin = next(
            (n for n in neb["nodes"] if n["kind"] == "mission" and n.get("mission_id") == real_mid),
            None,
        )
        assert real_origin is not None
        assert real_origin["mission_url"] == f"/wings?mission={real_mid}"
        assert real_origin["spawned_count"] == 1

        # Verify every edge references valid node IDs
        node_ids = {n["id"] for n in neb["nodes"]}
        for edge in neb["edges"]:
            assert edge["source"] in node_ids
            assert edge["target"] in node_ids

        # 4. Surgically clear ONLY demo memories -> real memory stays 100% untouched!
        cleared = client.delete("/api/dots/memories/nebula/seed-demo")
        assert cleared.status_code == 200
        cdata = cleared.json()
        assert cdata["cleared"] is True
        assert cdata["removed_count"] >= 16
        after = cdata["nebula"]
        assert after["summary"]["has_demo"] is False
        assert after["summary"]["memory_count"] == 1
        assert any(n["id"] == real_rec.memory_id for n in after["nodes"])


def test_nebula_html_route_offline_integrity_and_homepage_entry(tmp_path: Path) -> None:
    """`/wings/nebula` serves standalone offline HTML with unique IDs & homepage navigation link."""
    html_src = (TEMPLATES_DIR / "nebula.html").read_text(encoding="utf-8")
    js_src = (STATIC_DIR / "nebula.js").read_text(encoding="utf-8")

    # Zero CDN, zero legacy Daedalus branding, explicit honest observatory labeling, zero fake astronomy
    assert "Daedalus" not in html_src
    assert "cdn.jsdelivr.net" not in html_src
    assert "unpkg.com" not in html_src
    assert "https://fonts." not in html_src
    assert "记忆数据模拟观测图" in html_src
    assert "相对信号强度" in html_src
    for fake_unit in ("GHz", "MHz", "Jy/beam", "J2000"):
        assert fake_unit not in html_src and fake_unit not in js_src

    # Unique IDs in nebula.html and every getElementById in nebula.js exists
    class _IdParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: list[str] = []

        def handle_starttag(self, _tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.ids.extend(v for k, v in attrs if k == "id" and v is not None)

    parser = _IdParser()
    parser.feed(html_src)
    dups = sorted({i for i in parser.ids if parser.ids.count(i) > 1})
    assert not dups, f"duplicate HTML ids in nebula.html: {dups}"

    queried = set(re.findall(r'getElementById\("([A-Za-z0-9_-]+)"\)', js_src))
    missing = sorted(queried - set(parser.ids))
    assert not missing, f"nebula.js queries missing DOM ids: {missing}"

    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_ui")))
    app = create_app(settings)
    with TestClient(app) as client:
        wings_resp = client.get("/wings")
        assert wings_resp.status_code == 200
        assert 'href="/wings/nebula"' in wings_resp.text

        neb_resp = client.get("/wings/nebula")
        assert neb_resp.status_code == 200
        assert "nebula-canvas" in neb_resp.text
        assert 'href="/wings"' in neb_resp.text

        css_resp = client.get("/static/nebula.css")
        assert css_resp.status_code == 200
        js_resp = client.get("/static/nebula.js")
        assert js_resp.status_code == 200


def test_nebula_js_layout_physics_connected_set_and_inspector_xss_safety() -> None:
    """Verify 2D orthographic continuum field, log stretch, Marching Squares contours, slice zoom & XSS safety."""
    _run_node(
        f"""
        const assert = require("assert");
        const ui = require({json.dumps(str(STATIC_DIR / "nebula.js"))});

        const sampleGraph = {{
          clusters: [
            {{ cluster_id: "core_principles", name: "核心底色与原则", icon: "🔥", color: "#ff9f43", glow: "rgba(255,159,67,0.22)", memory_count: 2, avg_temperature: 0.9 }},
            {{ cluster_id: "identity_org", name: "个人画像与团队", icon: "🏢", color: "#54a0ff", glow: "rgba(84,160,255,0.22)", memory_count: 1, avg_temperature: 0.7 }}
          ],
          nodes: [
            {{ id: "origin:m1", kind: "mission", label: "周报任务", title: "周报任务", mission_id: "mission_1", mission_url: "/wings?mission=mission_1", cluster_id: "core_principles", spawned_count: 2, radius: 13 }},
            {{ id: "mem_1", kind: "memory", label: "pref.lead", memory_key: "pref.lead", content: "结论先行<script>alert(1)</script>", layer: "procedural", cluster_id: "core_principles", temperature: 0.92, temperature_band: "hot", importance: 0.9, access_count: 6, pinned: true, verified: true, origin_id: "origin:m1", origin_title: "周报任务", origin_mission_id: "mission_1", radius: 12 }},
            {{ id: "mem_2", kind: "memory", label: "profile.org", memory_key: "profile.org", content: "我在基础架构组", layer: "semantic", cluster_id: "identity_org", temperature: 0.72, temperature_band: "warm", importance: 0.7, access_count: 3, pinned: false, verified: true, origin_id: "origin:m1", origin_title: "周报任务", radius: 10 }}
          ],
          edges: [
            {{ source: "origin:m1", target: "mem_1", kind: "origin", weight: 0.92, label: "由该任务长出" }},
            {{ source: "mem_1", target: "mem_2", kind: "semantic", weight: 0.65, label: "语义缠绕 · 周报" }}
          ]
        }};

        const layout = ui.computeContinuumLayout(sampleGraph);
        assert.strictEqual(layout.nodes.length, 3);
        layout.nodes.forEach((n) => {{
          assert(Number.isFinite(n.x) && Number.isFinite(n.y), "2D orthographic coords must be finite");
          assert(n.signalStrength >= 0.1 && n.signalStrength <= 1.0, "relative signal strength bounded");
        }});

        // Synthesize 2D scalar continuum field & verify generous dark floor + selected cluster contours
        const field = ui.synthesizeContinuumField(layout, {{ width: 120, height: 80, activeClusterId: "core_principles" }});
        assert.strictEqual(field.grid.length, 120 * 80);
        let darkCells = 0;
        let peakVal = 0;
        for (let i = 0; i < field.grid.length; i++) {{
          if (field.grid[i] < 0.08) darkCells++;
          if (field.grid[i] > peakVal) peakVal = field.grid[i];
        }}
        assert(darkCells / field.grid.length > 0.5, "continuum map must preserve generous dark floor");
        assert(peakVal > 0.65, "bright signal cores must register strong relative peak: " + peakVal);
        assert(field.selectedClusterGrid && field.selectedPeak > 0.3, "selected cluster field must exist");

        const contours = ui.extractIsoContours(
          field.selectedClusterGrid,
          field.width,
          field.height,
          field,
          [field.selectedPeak * 0.2, field.selectedPeak * 0.55]
        );
        assert.strictEqual(contours.length, 2);
        assert(contours[0].segments.length > 8, "Marching Squares must extract irregular iso-intensity contours");

        // Logarithmic brightness stretch + restrained continuum LUT (near-black -> indigo -> slate -> rare warm-white)
        assert.strictEqual(ui.logStretch(0.0, 0.03, 0.98), 0);
        assert(ui.logStretch(0.25, 0.03, 0.98) > 0.45, "log stretch must lift faint diffused skirts");
        assert.strictEqual(ui.logStretch(1.0, 0.03, 0.98), 1);
        const bgRgb = ui.sampleContinuumLut(0.0);
        const midRgb = ui.sampleContinuumLut(0.5);
        const pkRgb = ui.sampleContinuumLut(1.0);
        assert(bgRgb[0] < 12 && bgRgb[1] < 12 && bgRgb[2] < 18, "noise floor must be near-black");
        assert(midRgb[2] > midRgb[0], "mid-range continuum must sit in restrained indigo/slate blue");
        assert(pkRgb[0] >= 250 && pkRgb[1] >= 240 && pkRgb[2] >= 220, "peak must approach warm-white");

        // Pointer-centered orthographic slice zoom preserves exact world point under cursor
        const view0 = {{ cx: 0, cy: 0, zoom: 1.0 }};
        const beforeW = ui.screenToWorld(910, 260, view0, 1280, 760);
        const view1 = ui.zoomAtScreenPoint(view0, 910, 260, 1.5, 1280, 760);
        const afterW = ui.screenToWorld(910, 260, view1, 1280, 760);
        assert(Math.abs(beforeW.wx - afterW.wx) < 1e-6 && Math.abs(beforeW.wy - afterW.wy) < 1e-6);

        // Progressive slice detail: default panoramic view hides labels; zoomed slices disclose progressively
        assert.strictEqual(ui.getSliceTier(1.0).showLabels, false);
        assert.strictEqual(ui.getSliceTier(1.6).majorOnly, true);
        assert.strictEqual(ui.getSliceTier(2.6).majorOnly, false);

        const connected = ui.computeConnectedSet("mem_1", layout.edges, {{ origin: true, semantic: true }});
        assert(connected["mem_1"] && connected["origin:m1"] && connected["mem_2"]);

        const originOnly = ui.computeConnectedSet("mem_1", layout.edges, {{ origin: true, semantic: false }});
        assert(originOnly["origin:m1"] && !originOnly["mem_2"]);

        const clustersById = {{}};
        sampleGraph.clusters.forEach((c) => (clustersById[c.cluster_id] = c));

        const memHtml = ui.renderInspectorHtml(layout.byId["mem_1"], layout.edges, layout.byId, clustersById);
        assert(memHtml.includes("结论先行"));
        assert(!memHtml.includes("<script>alert(1)</script>"), "XSS payload must be escaped");
        assert(memHtml.includes("data-neb-reinforce=\\"mem_1\\""));
        assert(memHtml.includes("/wings?mission=mission_1"));

        const msnHtml = ui.renderInspectorHtml(layout.byId["origin:m1"], layout.edges, layout.byId, clustersById);
        assert(msnHtml.includes("前往原对话 ↗"));
        assert(msnHtml.includes("data-focus-node=\\"mem_1\\""));
        console.log("NEBULA_JS_VERIFIED_OK");
        """
    )
