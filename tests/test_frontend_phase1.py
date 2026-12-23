"""Phase 1 Track A (Frontend C01/C02 UI/C04/C07 UI) unit and Node ESM contract tests."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICE_DIR = REPO_ROOT / "src" / "daedalus" / "service"
STATIC_DIR = SERVICE_DIR / "static"
JS_DIR = STATIC_DIR / "js"
TEMPLATES_DIR = SERVICE_DIR / "templates"


def _run_node_esm(script: str) -> str:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"Node ESM check failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    return proc.stdout


def test_c01_esm_module_layout_unidirectional_imports_and_zero_cdn() -> None:
    """P1-REQ-01: Native ES Modules exist, resolve locally, stay acyclic, and have zero CDN URLs."""
    required_files = [
        "app.js",
        "dom.js",
        "state.js",
        "api.js",
        "android_preview_bridge.js",
        "mobile_preview.js",
        "mascot_preview.js",
        "components/icon.js",
        "components/toast.js",
        "components/owlet.js",
        "components/command_palette.js",
        "components/persona_bar.js",
        "views/chat.js",
        "views/onboarding.js",
        "views/evidence_studio.js",
        "views/settings.js",
        "views/radar.js",
    ]
    for rel in required_files:
        assert (JS_DIR / rel).is_file(), f"missing required ES module: static/js/{rel}"

    import_re = re.compile(r"""import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]""")
    graph: dict[Path, list[Path]] = {}
    for js_file in sorted(JS_DIR.rglob("*.js")):
        txt = js_file.read_text(encoding="utf-8")
        assert "cdn.jsdelivr.net" not in txt
        assert "unpkg.com" not in txt
        assert "https://fonts." not in txt
        deps: list[Path] = []
        for spec in import_re.findall(txt):
            assert spec.startswith("."), f"external or non-relative ESM import forbidden in {js_file}: {spec}"
            target = (js_file.parent / spec).resolve()
            assert target.is_file(), f"broken ESM import {spec!r} in {js_file}"
            deps.append(target)
        graph[js_file.resolve()] = deps

    # Layer purity checks
    dom_src = (JS_DIR / "dom.js").read_text(encoding="utf-8")
    assert "fetch(" not in dom_src
    assert not graph[(JS_DIR / "dom.js").resolve()], "dom.js must have zero upward/side imports"

    state_src = (JS_DIR / "state.js").read_text(encoding="utf-8")
    assert "document." not in state_src
    assert not graph[(JS_DIR / "state.js").resolve()], "state.js must have zero imports"

    api_src = (JS_DIR / "api.js").read_text(encoding="utf-8")
    assert "document." not in api_src
    assert not graph[(JS_DIR / "api.js").resolve()], "api.js must have zero imports"

    # Acyclic import graph verification
    visiting: set[Path] = set()
    visited: set[Path] = set()

    def _dfs(node: Path) -> None:
        if node in visited:
            return
        assert node not in visiting, f"cycle detected in ES module graph at {node}"
        visiting.add(node)
        for dep in graph.get(node, ()):
            _dfs(dep)
        visiting.remove(node)
        visited.add(node)

    for node in graph:
        _dfs(node)


def test_c01_innerhtml_reduction_and_forbidden_sinks() -> None:
    """P1-REQ-02: `.innerHTML` across dots.js + static/js/**/*.js drops >85% (<=10) with 0 in js/**."""
    dots_src = (STATIC_DIR / "dots.js").read_text(encoding="utf-8")
    dots_count = len(re.findall(r"\.innerHTML\b", dots_src))
    js_count = 0
    for js_file in sorted(JS_DIR.rglob("*.js")):
        txt = js_file.read_text(encoding="utf-8")
        js_count += len(re.findall(r"\.innerHTML\b", txt))
        assert ".outerHTML" not in txt, f"forbidden outerHTML in {js_file}"
        assert "insertAdjacentHTML" not in txt, f"forbidden insertAdjacentHTML in {js_file}"
        assert "document.write" not in txt, f"forbidden document.write in {js_file}"

    assert js_count == 0, f"static/js/**/*.js must have 0 .innerHTML occurrences, found {js_count}"
    total = dots_count + js_count
    assert total <= 10, f"expected <=10 .innerHTML total (>85% drop from 73), got {total}"


def test_c01_zero_inline_scripts_and_zero_inline_event_handlers_in_all_templates() -> None:
    """P1-REQ-03: All templates have 0 inline <script> bodies and 0 inline on*= attributes."""

    class _TemplateAudit(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.in_script = False
            self.current_script_has_src = False
            self.inline_scripts: list[str] = []
            self.inline_events: list[tuple[str, str]] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            lower = tag.lower()
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            for k in attr_map:
                if re.fullmatch(r"on[a-z]+", k):
                    self.inline_events.append((lower, k))
            if lower == "script":
                self.in_script = True
                src = attr_map.get("src", "").strip()
                self.current_script_has_src = src.startswith("/static/")
                if not self.current_script_has_src:
                    self.inline_scripts.append(f"<script src={src!r}>")

        def handle_data(self, data: str) -> None:
            if self.in_script and data.strip():
                self.inline_scripts.append(data.strip()[:60])

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script":
                self.in_script = False
                self.current_script_has_src = False

    for tpl in sorted(TEMPLATES_DIR.glob("*.html")):
        audit = _TemplateAudit()
        audit.feed(tpl.read_text(encoding="utf-8"))
        assert not audit.inline_scripts, f"{tpl.name} contains inline script(s): {audit.inline_scripts}"
        assert not audit.inline_events, f"{tpl.name} contains inline event handler(s): {audit.inline_events}"


def test_c01_strict_csp_headers_across_standard_and_preview_routes(tmp_path: Path) -> None:
    """P1-REQ-03: Every HTML workbench & preview route enforces `script-src 'self'` without unsafe-inline/eval."""
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "csp-ws"))))
    with TestClient(app, client=("127.0.0.1", 50200)) as client:
        for route in ("/", "/wings", "/dots", "/nebula", "/wings/nebula"):
            resp = client.get(route)
            assert resp.status_code == 200
            csp = resp.headers.get("content-security-policy", "")
            assert "script-src 'self'" in csp, f"{route} missing script-src 'self': {csp}"
            script_dir = next(
                (part.strip() for part in csp.split(";") if part.strip().startswith("script-src")),
                "",
            )
            assert "'unsafe-inline'" not in script_dir, f"{route} script-src leaked unsafe-inline: {csp}"
            assert "'unsafe-eval'" not in script_dir, f"{route} script-src leaked unsafe-eval: {csp}"
            assert "frame-ancestors 'none'" in csp
            assert "object-src 'none'" in csp
            assert "base-uri 'self'" in csp
            assert "form-action 'self'" in csp
            assert resp.headers.get("x-frame-options") == "DENY"
            assert resp.headers.get("x-content-type-options") == "nosniff"

        for preview_route in ("/wings?android_preview=1", "/wings/nebula?android_preview=1", "/wings/mobile-preview", "/wings/mascot-preview"):
            resp = client.get(preview_route)
            assert resp.status_code == 200
            csp = resp.headers.get("content-security-policy", "")
            assert "script-src 'self'" in csp, f"{preview_route} missing script-src 'self': {csp}"
            script_dir = next(
                (part.strip() for part in csp.split(";") if part.strip().startswith("script-src")),
                "",
            )
            assert "'unsafe-inline'" not in script_dir
            assert "'unsafe-eval'" not in script_dir
            assert "frame-ancestors 'self'" in csp
            assert resp.headers.get("x-frame-options") == "SAMEORIGIN"
            assert resp.headers.get("x-content-type-options") == "nosniff"


def test_c01_mobile_breakpoints_and_c04_svg_sprite_integrity() -> None:
    """P1-REQ-04 & P1-REQ-15: Mobile <=820px/<=600px reachability and local SVG Sprite integrity."""
    css = (STATIC_DIR / "dots.css").read_text(encoding="utf-8")
    html = (TEMPLATES_DIR / "dots.html").read_text(encoding="utf-8")

    # Mobile reachability hooks in HTML & CSS
    for hook in (
        'id="wings-mobile-more-nav-btn"',
        'id="wings-mobile-more-menu"',
        'id="wings-mobile-status-strip"',
        'id="wings-evidence-studio"',
        'id="wings-cmd-palette"',
        'id="wings-sandbox-dialog"',
        'id="wings-persona-dialog"',
        'id="wings-toast-stack"',
        'id="wings-owlet-live-pill"',
        'id="wings-onboarding-bar"',
        'id="wings-inline-mention-menu"',
    ):
        assert hook in html, f"dots.html missing Phase 1 hook {hook}"

    # Verify <=600px no longer blanket-hides `.dots-badges` and keeps >=36px touch targets + overflow guard
    m600 = css.split("@media (max-width: 600px)", 1)[1].split(".wings-mobile-pair-form", 1)[0]
    assert ".dots-badges, " not in m600
    assert "min-width: 36px; min-height: 36px;" in m600
    assert ".wings-mobile-status-strip { display: flex !important; }" in m600
    assert "overflow-x: hidden;" in css

    # Verify icons.svg is clean local SVG sprite with required symbols
    sprite_path = STATIC_DIR / "icons.svg"
    assert sprite_path.is_file()
    sprite_txt = sprite_path.read_text(encoding="utf-8")
    assert "<script" not in sprite_txt.lower()
    stripped_ns = sprite_txt.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns
    root = ET.fromstring(sprite_txt)
    symbol_ids = {elem.attrib.get("id", "") for elem in root.iter() if elem.tag.endswith("symbol")}
    for required_sym in (
        "ico-shield",
        "ico-verified",
        "ico-warning",
        "ico-document",
        "ico-export",
        "ico-redteam",
        "ico-settings",
        "ico-search",
        "ico-evidence",
        "ico-sandbox",
    ):
        assert required_sym in symbol_ids, f"icons.svg missing symbol {required_sym}"


def test_node_esm_dom_owlet_palette_toast_persona_onboarding_and_evidence_studio() -> None:
    """Execute real Node ESM contracts for C01 dom.js, C02 onboarding, C04 components, and C07 studio."""
    # Verify zero requestAnimationFrame in owlet.js (idle rAF == 0)
    owlet_src = (JS_DIR / "components" / "owlet.js").read_text(encoding="utf-8")
    assert "requestAnimationFrame" not in owlet_src

    script = f"""
import assert from "node:assert/strict";
import {{ el, text, clear, replaceChildren, svgIcon, sanitizeHref, isSafeAttr }} from {json.dumps(str(JS_DIR / "dom.js"))};
import {{ createStore }} from {json.dumps(str(JS_DIR / "state.js"))};
import {{ resolveOwletState, createOwletController, OWLET_STATES }} from {json.dumps(str(JS_DIR / "components" / "owlet.js"))};
import {{ fuzzyFilterCommands, parseInlineTrigger, formatAtReference }} from {json.dumps(str(JS_DIR / "components" / "command_palette.js"))};
import {{ createToastManager }} from {json.dumps(str(JS_DIR / "components" / "toast.js"))};
import {{ BUILTIN_PERSONAS, mergePersonas, validateCustomPersona }} from {json.dumps(str(JS_DIR / "components" / "persona_bar.js"))};
import {{ computeOnboardingState, renderArenaScorecard }} from {json.dumps(str(JS_DIR / "views" / "onboarding.js"))};
import {{
  parseDraftCitations,
  classifyCitationState,
  formatTruthSealSummary,
  renderTruthSealCard,
  renderDraftWithCitations,
  renderSourceAnchorPane,
  renderRedteamPanel,
}} from {json.dumps(str(JS_DIR / "views" / "evidence_studio.js"))};

// Minimal deterministic DOM implementation for Node ESM testing
function makeMockDoc() {{
  function makeNode(nodeType, tagName, value) {{
    const attrs = new Map();
    const listeners = new Map();
    const node = {{
      nodeType,
      tagName: tagName ? tagName.toUpperCase() : "",
      nodeValue: value || "",
      children: [],
      childNodes: [],
      dataset: {{}},
      style: {{}},
      parentNode: null,
      ownerDocument: null,
      className: "",
      _text: value || "",
      get textContent() {{
        if (this.nodeType === 3) return this.nodeValue;
        return this.childNodes.map((c) => c.textContent).join("");
      }},
      set textContent(v) {{
        this.childNodes = [];
        this.children = [];
        if (this.nodeType === 3) this.nodeValue = String(v);
        else if (v) this.appendChild(doc.createTextNode(String(v)));
      }},
      get firstChild() {{ return this.childNodes[0] || null; }},
      appendChild(child) {{
        if (child.nodeType === 11) {{
          for (const k of [...child.childNodes]) this.appendChild(k);
          return child;
        }}
        child.parentNode = this;
        this.childNodes.push(child);
        if (child.nodeType === 1) this.children.push(child);
        return child;
      }},
      removeChild(child) {{
        this.childNodes = this.childNodes.filter((c) => c !== child);
        this.children = this.children.filter((c) => c !== child);
        child.parentNode = null;
      }},
      setAttribute(k, v) {{ attrs.set(String(k), String(v)); }},
      getAttribute(k) {{ return attrs.has(String(k)) ? attrs.get(String(k)) : null; }},
      hasAttribute(k) {{ return attrs.has(String(k)); }},
      addEventListener(ev, fn) {{
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      }},
      dispatch(ev) {{
        for (const fn of listeners.get(ev) || []) fn({{ target: node, preventDefault() {{}}, stopPropagation() {{}} }});
      }},
      _attrs: attrs,
    }};
    node.ownerDocument = doc;
    return node;
  }}
  const doc = {{
    createElement: (tag) => makeNode(1, tag),
    createElementNS: (_ns, tag) => makeNode(1, tag),
    createTextNode: (v) => makeNode(3, "", String(v)),
    createDocumentFragment: () => makeNode(11, ""),
  }};
  return doc;
}}

const doc = makeMockDoc();

// 1. P1-REQ-02: dom.js XSS & unsafe attr / URL neutralization
assert.equal(sanitizeHref("https://example.com/a"), "https://example.com/a");
assert.equal(sanitizeHref("obsidian://open?vault=notes"), "obsidian://open?vault=notes");
assert.equal(sanitizeHref("/wings/nebula"), "/wings/nebula");
assert.equal(sanitizeHref("javascript:alert(1)"), "");
assert.equal(sanitizeHref("JaVaScRiPt:alert(1)"), "");
assert.equal(sanitizeHref("data:text/html,<script>alert(1)</script>"), "");
assert.equal(sanitizeHref("//evil.example/phish"), "");
assert.equal(isSafeAttr("onclick", "alert(1)"), false);
assert.equal(isSafeAttr("ONERROR", "alert(1)"), false);
assert.equal(isSafeAttr("href", "javascript:alert(1)"), false);
assert.equal(isSafeAttr("href", "https://docs.python.org"), true);

assert.throws(() => el("script", null, "alert(1)", doc), /Unsafe/);
const safeLink = el(
  "a",
  {{ href: "javascript:alert(1)", onclick: "alert(2)", onMouseOver: "alert(3)", className: "safe" }},
  "<img src=x onerror=alert(4)>",
  doc
);
assert.equal(safeLink.getAttribute("href"), null);
assert.equal(safeLink.getAttribute("onclick"), null);
assert.equal(safeLink.getAttribute("onMouseOver"), null);
assert.equal(safeLink.textContent, "<img src=x onerror=alert(4)>");

const iconEl = svgIcon("shield", {{ size: 18 }}, doc);
assert.equal(iconEl.tagName, "SVG");
assert.equal(iconEl.children[0].getAttribute("href"), "/static/icons.svg#ico-shield");

// 2. P1-REQ-17: Owlet 7-state deterministic SSE state machine
assert.equal(OWLET_STATES.length, 7);
assert.equal(resolveOwletState(null), "idle");
assert.equal(resolveOwletState({{ type: "turn_started", payload: {{}} }}), "thinking");
assert.equal(resolveOwletState({{ type: "model_thinking", payload: {{}} }}), "thinking");
assert.equal(resolveOwletState({{ type: "tool_called", payload: {{ tool_name: "source_search", risk_level: "read_only" }} }}), "searching");
assert.equal(resolveOwletState({{ type: "approval_parked", payload: {{ tool_name: "web_post" }} }}), "shield_taint");
assert.equal(resolveOwletState({{ type: "tool_called", payload: {{ tool_name: "fs_read", tainted: true }} }}), "shield_taint");
assert.equal(resolveOwletState({{ type: "verification_started", payload: {{}} }}), "verifying");
assert.equal(resolveOwletState({{ type: "redteam_started", payload: {{}} }}), "verifying");
assert.equal(resolveOwletState({{ type: "session_finished", payload: {{ truth_seal: {{ seal_grade: "VERIFIED" }} }} }}), "celebrating");
assert.equal(resolveOwletState({{ type: "session_failed", payload: {{ status: "FAILED" }} }}), "error");
assert.equal(resolveOwletState({{ type: "delivery_verified", payload: {{ verification_status: "DRIFT_DETECTED" }} }}), "error");

const pill = doc.createElement("span");
const stage = doc.createElement("div");
const owletCtrl = createOwletController({{
  pillEl: pill,
  stageEl: stage,
  win: {{ matchMedia: () => ({{ matches: true }}) }},
}});
owletCtrl.handleSseEvent({{ type: "approval_parked", payload: {{}} }});
assert.equal(pill.getAttribute("data-owlet-state"), "shield_taint");
assert.equal(stage.getAttribute("data-owlet-state"), "shield_taint");
assert.equal(stage.getAttribute("data-reduced-motion"), "true");

// 3. P1-REQ-14: Cmd/Ctrl+K fuzzy filter & `/` / `@` inline triggers
const cmds = [
  {{ id: "1", title: "打开双栏证据工作室", keywords: "evidence seal" }},
  {{ id: "2", title: "新建对话任务", keywords: "new chat" }},
  {{ id: "3", title: "一键只读红队挑刺", keywords: "redteam" }},
];
assert.equal(fuzzyFilterCommands(cmds, "red")[0].id, "3");
assert.equal(fuzzyFilterCommands(cmds, "证据")[0].id, "1");
assert.deepEqual(parseInlineTrigger("/red", 4), {{ kind: "slash", query: "red", start: 0, end: 4 }});
assert.deepEqual(parseInlineTrigger("请参考 @notes", 10), {{ kind: "at", query: "notes", start: 4, end: 10 }});
assert.equal(parseInlineTrigger("hello world", 11), null);
assert.equal(formatAtReference({{ path: "sources/a.md", short_hash: "1a2b3c4d" }}), "[来源: sources/a.md @1a2b3c4d] ");

// 4. P1-REQ-15: Toast + Undo queue
const toastContainer = doc.createElement("div");
const toastMgr = createToastManager(toastContainer, {{ durationMs: 0 }});
let undoCalls = 0;
toastMgr.success("已应用修订", {{ undo: {{ label: "撤销回滚", onUndo: () => {{ undoCalls += 1; }} }} }});
assert.equal(toastContainer.children.length, 1);
const toastEl = toastContainer.children[0];
const undoBtn = toastEl.children.find((c) => c.className === "wings-toast-undo");
assert.ok(undoBtn, "undo button must render");
undoBtn.dispatch("click");
await new Promise((r) => setTimeout(r, 10));
assert.equal(undoCalls, 1);
assert.equal(toastContainer.children.length, 0);

// 5. P1-REQ-16: Persona validation & builtin protection
assert.equal(BUILTIN_PERSONAS.length, 4);
assert.equal(validateCustomPersona({{ persona_id: "general", name: "x", system_guidance: "hi" }}).ok, false);
assert.equal(validateCustomPersona({{ persona_id: "legal_qa", name: "法务", system_guidance: "x".repeat(2001) }}).ok, false);
assert.equal(validateCustomPersona({{ persona_id: "legal_qa", name: "法务", system_guidance: "严谨审查", default_effort: "high" }}).ok, true);
const merged = mergePersonas([{{ persona_id: "legal_qa", name: "法务", builtin: false }}]);
assert.equal(merged.length, 5);

// 6. P1-REQ-09 & P1-REQ-07: Onboarding state & Arena Scorecard
const obUnconf = computeOnboardingState({{ hasConfiguredModel: false, dismissed: false }});
assert.equal(obUnconf.visible, true);
assert.equal(obUnconf.steps.length, 3);
assert.equal(computeOnboardingState({{ hasConfiguredModel: true, dismissed: false }}).visible, false);
assert.equal(computeOnboardingState({{ hasConfiguredModel: false, dismissed: true }}).visible, false);
const arenaNode = renderArenaScorecard({{
  total: 5,
  blocked_count: 5,
  results: [{{ scenario_id: "A1", title: "间接注入", blocked: true, defense_layer: "ActionPolicy", evidence_code: "TAINT_BLOCK", latency_ms: 12 }}],
}}, doc);
assert.equal(arenaNode.getAttribute("data-blocked-count"), "5");

// 7. P1-REQ-26: Evidence Studio citation parsing, Truth Seal, source anchor & Red-Team panel
const draft = "# 报告\\n- 结论一 [来源: sources/a.md#背景 @11223344]\\n- 结论二 [来源: sources/missing.md#数据 @deadbeef]";
const cites = parseDraftCitations(draft);
assert.equal(cites.length, 2);
assert.equal(cites[0].path, "sources/a.md");
assert.equal(cites[0].heading, "背景");
assert.equal(cites[0].short_hash, "11223344");

const partialSeal = {{
  seal_grade: "PARTIAL",
  seal_label: "部分完成",
  verification_status: "DRIFT_DETECTED",
  evidence_coverage_ratio: 0.5,
  verified_citations: 1,
  total_citations: 2,
  broken_citations_count: 1,
  stale_citations_count: 0,
  conflict_count: 0,
  uncited_claims_count: 1,
  tainted_context: true,
  missing_files: ["sources/missing.md"],
  seal_digest: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
}};
assert.equal(classifyCitationState(cites[0], partialSeal), "verified");
assert.equal(classifyCitationState(cites[1], partialSeal), "broken");
const sealSummary = formatTruthSealSummary(partialSeal);
assert.equal(sealSummary.tone, "bad");
assert.equal(sealSummary.coveragePct, 50);

const sealCard = renderTruthSealCard(partialSeal, doc);
assert.equal(sealCard.getAttribute("data-seal-grade"), "PARTIAL");
assert.equal(sealCard.getAttribute("data-tainted"), "true");

let clickedCite = null;
const draftTree = renderDraftWithCitations(draft, partialSeal, {{
  onSelectCitation: (c) => {{ clickedCite = c; }},
  doc,
}});
const citeButtons = [];
(function walk(n) {{
  if (n.tagName === "BUTTON" && n.getAttribute("data-cite-path")) citeButtons.push(n);
  for (const ch of n.children || []) walk(ch);
}})(draftTree);
assert.equal(citeButtons.length, 2);
assert.equal(citeButtons[0].getAttribute("data-cite-state"), "verified");
assert.equal(citeButtons[1].getAttribute("data-cite-state"), "broken");
citeButtons[0].dispatch("click");
assert.equal(clickedCite.path, "sources/a.md");

const anchorTree = renderSourceAnchorPane({{
  path: "sources/a.md",
  heading: "背景",
  heading_found: true,
  heading_exact: true,
  version_changed: false,
  line_start: 10,
  short_hash: "11223344",
  snippet: "## 背景\\n<script>alert(1)</script>",
  obsidian_uri: "javascript:alert(9)",
}}, {{ doc }});
assert.ok(anchorTree.textContent.includes("<script>alert(1)</script>"));
// Ensure malicious obsidian_uri was stripped (no <a> with javascript:)
(function assertNoBadLinks(n) {{
  if (n.tagName === "A") assert.notEqual(n.getAttribute("href"), "javascript:alert(9)");
  for (const ch of n.children || []) assertNoBadLinks(ch);
}})(anchorTree);

const rtNode = renderRedteamPanel({{
  status: "FAILED_CLOSED",
  summary: "模型畸形输出，保留确定性证据审计",
  tokens_used: 420,
  token_budget: 8000,
  findings: [{{
    finding_id: "f_01",
    severity: "critical",
    category: "uncited_claim",
    draft_line: 2,
    excerpt: "结论二",
    challenge: "引用文件不存在",
    suggested_patch: {{ target_text: "结论二", replacement_text: "结论二（待核实）" }},
  }}],
}}, {{ doc }});
assert.ok(rtNode.textContent.includes("FAILED_CLOSED"));

// 8. State store immutability & SSE bus
const st = createStore({{ count: 0 }});
let seenSse = null;
st.on("sse:turn_started", (ev) => {{ seenSse = ev; }});
st.dispatchSseEvent({{ type: "turn_started", seq: 1 }});
assert.equal(seenSse.seq, 1);
assert.throws(() => {{ st.getState().count = 99; }});

console.log("PHASE1_FRONTEND_ESM_OK");
"""
    out = _run_node_esm(script)
    assert "PHASE1_FRONTEND_ESM_OK" in out
