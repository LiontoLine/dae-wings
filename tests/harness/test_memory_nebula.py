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
    """Verify 3D Corona Australis volumetric cloud layout, 3D projection/pan, depth LOD & XSS safety."""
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

        const layout = ui.computeNebula3DLayout(sampleGraph);
        assert.strictEqual(layout.nodes.length, 3);
        const zSpan = Math.max(...layout.nodes.map((n) => n.z)) - Math.min(...layout.nodes.map((n) => n.z));
        assert(zSpan > 20, "3D nebula layout must distribute cores across real Z depth, got zSpan=" + zSpan);
        layout.nodes.forEach((n) => {{
          assert(Number.isFinite(n.x) && Number.isFinite(n.y) && Number.isFinite(n.z), "3D coords must be finite");
          assert(n.signalStrength >= 0.1 && n.signalStrength <= 1.0, "relative signal strength bounded");
        }});

        // Volumetric Corona Australis clouds must include BOTH dark occluding dust AND ice-blue reflection gas
        assert(Array.isArray(layout.cloudVolumes) && layout.cloudVolumes.length >= 20, "expected volumetric 3D cloud puffs");
        const speciesSet = new Set(layout.cloudVolumes.map((v) => v.species));
        assert(speciesSet.has("dark_dust"), "Corona Australis style requires dark molecular dust occlusion");
        assert(speciesSet.has("ice_blue"), "Corona Australis style requires luminous ice-blue reflection dust");
        assert(speciesSet.has("amber_core"), "hot core cluster should carry warm amber reflection pocket");

        // Each cluster carries 3D irregular iso-density contour shells
        layout.clusters.forEach((cl) => {{
          assert(Array.isArray(cl.contourShells) && cl.contourShells.length >= 2, "cluster must carry 3D contour shells");
          assert(cl.contourShells[0].points.length >= 16, "contour shell must contain smooth closed 3D loop");
        }});

        // Corona Australis restrained palette LUT (near-black -> dark umber -> ice-blue -> rare warm-white peak)
        const bgRgb = ui.sampleCoronaLut(0.0);
        const dustRgb = ui.sampleCoronaLut(0.22);
        const blueRgb = ui.sampleCoronaLut(0.72);
        const pkRgb = ui.sampleCoronaLut(1.0);
        assert(bgRgb[0] < 12 && bgRgb[1] < 12 && bgRgb[2] < 18, "deep space floor must be near-black");
        assert(dustRgb[0] >= dustRgb[2], "dark molecular dust band should lean warm charcoal-umber");
        assert(blueRgb[2] > blueRgb[0] + 40, "reflection nebula band must be Corona Australis ice-blue");
        assert(pkRgb[0] >= 250 && pkRgb[1] >= 240 && pkRgb[2] >= 220, "peak must approach warm-white");

        // 3D perspective projection foreshortening + near-plane culling
        const cam = {{ yaw: 0, pitch: 0, distance: 800, tx: 0, ty: 0, tz: 0, focal: 760 }};
        const nearP = ui.project3D(100, 0, -200, cam, 1280, 760);
        const farP = ui.project3D(100, 0, 200, cam, 1280, 760);
        assert(nearP.visible && farP.visible && nearP.scale > farP.scale, "3D projection must apply foreshortening");
        const behindP = ui.project3D(0, 0, -900, cam, 1280, 760);
        assert.strictEqual(behindP.visible, false, "behind-camera points must be culled");

        // 3D screen-space pan shifts camera target cleanly left/right/up/down
        const pRight = ui.panCamera3D(cam, 120, 0);
        assert(pRight.tx < cam.tx - 80, "dragging right pans camera target left so scene follows cursor right");
        const pDown = ui.panCamera3D(cam, 0, 90);
        assert(pDown.ty < cam.ty - 60, "dragging down pans camera target up so scene follows cursor down");

        // Progressive 3D depth detail: panoramic view hides labels; close-up inside cloud discloses all
        assert.strictEqual(ui.getDepthTier(880).showLabels, false);
        assert.strictEqual(ui.getDepthTier(500).majorOnly, true);
        assert.strictEqual(ui.getDepthTier(260).majorOnly, false);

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
