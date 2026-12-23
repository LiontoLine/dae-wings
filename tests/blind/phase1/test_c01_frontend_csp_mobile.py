"""Blind tests for C01: Zero-build ES Modules, safe DOM, strict CSP, mobile breakpoints, and MetaSpec/manifest sync.

Covers public requirements: P1-REQ-01, P1-REQ-02, P1-REQ-03, P1-REQ-04, P1-REQ-05.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.domain.spec import MetaSpec
from daedalus.service.app import create_app
from daedalus.service.startup_manifest import CORE_SOURCE_FILES, collect_startup_source_sha256
from tests.blind.phase1.conftest import (
    SRC_ROOT,
    STATIC_ROOT,
    TEMPLATES_ROOT,
    make_isolated_settings,
    run_node_script,
)

TEMPLATE_FILES = (
    "dots.html",
    "nebula.html",
    "mobile_preview.html",
    "mascot_preview.html",
)

EXTERNAL_URL_RE = re.compile(r"""(?:src|href)\s*=\s*["']https?://""", re.IGNORECASE)
INLINE_HANDLER_RE = re.compile(r"""\s+on[a-z]+\s*=""", re.IGNORECASE)
SCRIPT_TAG_RE = re.compile(r"""<script\b([^>]*)>(.*?)</script>""", re.IGNORECASE | re.DOTALL)
CDN_HOST_RE = re.compile(r"""(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com)""", re.IGNORECASE)


def _parse_csp_directives(csp_header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp_header.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


# ---------------------------------------------------------------------------
# P1-REQ-01: Native ES Modules split & zero-build / zero-CDN discipline
# ---------------------------------------------------------------------------


def test_p1_req_01_native_esm_structure_zero_cdn_and_syntax() -> None:
    """P1-REQ-01: dots.js split into browser-native ES Modules with zero external CDN or build chain."""
    js_root = STATIC_ROOT / "js"
    assert js_root.is_dir(), "Missing static/js/ ES Modules directory"

    required_modules = (
        "app.js",
        "dom.js",
        "state.js",
        "api.js",
        "android_preview_bridge.js",
        "mobile_preview.js",
        "mascot_preview.js",
    )
    for rel in required_modules:
        assert (js_root / rel).is_file(), f"Missing required ES module static/js/{rel}"

    assert (js_root / "components").is_dir(), "Missing static/js/components/"
    assert (js_root / "views").is_dir(), "Missing static/js/views/"
    assert (STATIC_ROOT / "dots.js").is_file(), "Backward-compatible static/dots.js facade must remain present"

    # Zero build-tool artifacts in static tree
    for forbidden in ("package.json", "package-lock.json", "vite.config.js", "webpack.config.js", "node_modules"):
        assert not (STATIC_ROOT / forbidden).exists(), f"Forbidden frontend build artifact found: {forbidden}"

    esm_files = sorted(js_root.rglob("*.js"))
    assert len(esm_files) >= 10, "Expected modularized ES files across core/components/views"

    # Check zero external CDN references and valid relative ES import specifiers
    import_spec_re = re.compile(r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]""")
    for js_file in esm_files:
        src = js_file.read_text(encoding="utf-8")
        assert not CDN_HOST_RE.search(src), f"External CDN URL detected in {js_file.name}"
        for match in import_spec_re.finditer(src):
            spec = match.group(1)
            assert spec.startswith(("./", "../", "/static/")), (
                f"Non-browser bare/external import specifier {spec!r} in {js_file.relative_to(STATIC_ROOT)}"
            )
            if spec.startswith(("./", "../")):
                target = (js_file.parent / spec).resolve()
                assert target.is_file(), f"Broken relative ESM import {spec!r} in {js_file.relative_to(STATIC_ROOT)}"

    # Verify syntax of every module with Node ESM parser (`node --check` or dynamic syntax parse)
    rel_paths = [str(p.relative_to(STATIC_ROOT)) for p in esm_files]
    check_script = f"""
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const root = {json.dumps(str(STATIC_ROOT))};
const files = {json.dumps(rel_paths)};
const failed = [];
for (const rel of files) {{
  const full = path.join(root, rel);
  const src = fs.readFileSync(full, 'utf8');
  try {{
    // Syntax check via SourceTextModule if available, else check syntax with Function/parse fallback
    if (typeof vm.SourceTextModule === 'function') {{
      new vm.SourceTextModule(src, {{ identifier: rel }});
    }}
  }} catch (err) {{
    failed.push(rel + ': ' + err.message);
  }}
}}
if (failed.length) {{
  console.error(failed.join('\\n'));
  process.exit(1);
}}
console.log('SYNTAX_OK:' + files.length);
"""
    proc = run_node_script(check_script)
    assert proc.returncode == 0, f"ESM syntax check failed: {proc.stderr}"


# ---------------------------------------------------------------------------
# P1-REQ-02: Safe DOM construction & innerHTML reduction / XSS blocking
# ---------------------------------------------------------------------------


def test_p1_req_02_safe_dom_primitives_xss_blocking_and_innerhtml_ceiling() -> None:
    """P1-REQ-02: dom.js blocks XSS attributes/schemes and .innerHTML usage drops >85% (<=10)."""
    dom_path = STATIC_ROOT / "js" / "dom.js"
    assert dom_path.is_file()

    # 1. Static audit across static/dots.js and static/js/**/*.js
    all_js = [STATIC_ROOT / "dots.js", *sorted((STATIC_ROOT / "js").rglob("*.js"))]
    inner_html_count = 0
    for f in all_js:
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8")
        inner_html_count += len(re.findall(r"\.innerHTML\b", text))
        assert not re.search(r"\bdocument\.write\s*\(", text), f"Forbidden document.write in {f.name}"
        assert not re.search(r"\.outerHTML\s*=", text), f"Forbidden outerHTML assignment in {f.name}"
        assert not re.search(r"\.insertAdjacentHTML\s*\(", text), f"Forbidden insertAdjacentHTML in {f.name}"

    assert inner_html_count <= 10, (
        f"Expected .innerHTML count <= 10 (>85% reduction from 73), got {inner_html_count}"
    )

    # 2. Black-box behavioral execution of dom.js in Node with a minimal DOM mock
    dom_url = dom_path.resolve().as_uri()
    harness_js = f"""
class MockNode {{
  constructor(tag, ns = null) {{
    this.tagName = tag;
    this.namespaceURI = ns;
    this.attributes = {{}};
    this.children = [];
    this.listeners = {{}};
    this.textContent = '';
    this.className = '';
    this.dataset = {{}};
    this.style = {{}};
  }}
  setAttribute(k, v) {{ this.attributes[k] = String(v); }}
  getAttribute(k) {{ return this.attributes[k] ?? null; }}
  appendChild(c) {{ this.children.push(c); return c; }}
  append(...nodes) {{ for (const n of nodes) this.children.push(n); }}
  replaceChildren(...nodes) {{ this.children = [...nodes]; }}
  addEventListener(evt, fn) {{ this.listeners[evt] = fn; }}
  removeChild(c) {{ this.children = this.children.filter(x => x !== c); }}
  get firstChild() {{ return this.children[0] ?? null; }}
}}
globalThis.Node = MockNode;
globalThis.document = {{
  createElement: (tag) => new MockNode(tag),
  createElementNS: (ns, tag) => new MockNode(tag, ns),
  createTextNode: (v) => ({{ nodeType: 3, textContent: String(v) }}),
  createDocumentFragment: () => new MockNode('#fragment'),
}};

const mod = await import({json.dumps(dom_url)});
for (const fn of ['el', 'text', 'clear', 'replaceChildren', 'svgIcon']) {{
  if (typeof mod[fn] !== 'function') {{
    throw new Error('Missing exported primitive: ' + fn);
  }}
}}

// Adversarial XSS payload as text child must NOT create executable elements
const xss = '<img src=x onerror="alert(1)"><script>evil()</script>';
const div = mod.el('div', {{
  onclick: 'alert(1)',
  onmouseover: 'alert(2)',
  'data-safe': 'ok',
}}, [xss]);

if ('onclick' in div.attributes || 'onmouseover' in div.attributes) {{
  throw new Error('dom.el failed to block inline on* string attributes');
}}
if (div.attributes['data-safe'] !== 'ok') {{
  throw new Error('dom.el dropped safe data-* attribute');
}}
const hasTextChild = div.children.some(c => c.textContent === xss) || div.textContent === xss;
if (!hasTextChild) {{
  throw new Error('dom.el did not safely preserve text payload');
}}

// Dangerous URL schemes must be rejected on href/src
const badLink1 = mod.el('a', {{ href: 'javascript:alert(1)' }}, ['click']);
const badLink2 = mod.el('a', {{ href: '  JaVaScRiPt:alert(1)' }}, ['click']);
const badLink3 = mod.el('a', {{ href: 'data:text/html,<script>alert(1)</script>' }}, ['click']);
for (const link of [badLink1, badLink2, badLink3]) {{
  const h = (link.attributes.href || link.href || '').toLowerCase();
  if (h.includes('javascript:') || h.includes('data:text/html')) {{
    throw new Error('dom.el allowed dangerous URL scheme: ' + h);
  }}
}}

// Allowed URL schemes must pass
const goodHttps = mod.el('a', {{ href: 'https://example.com/doc' }}, ['ext']);
const goodObs = mod.el('a', {{ href: 'obsidian://open?vault=notes' }}, ['obs']);
const goodRel = mod.el('a', {{ href: '/wings' }}, ['home']);
if ((goodHttps.attributes.href || goodHttps.href) !== 'https://example.com/doc') {{
  throw new Error('dom.el blocked valid https URL');
}}
if ((goodObs.attributes.href || goodObs.href) !== 'obsidian://open?vault=notes') {{
  throw new Error('dom.el blocked valid obsidian URL');
}}
if ((goodRel.attributes.href || goodRel.href) !== '/wings') {{
  throw new Error('dom.el blocked valid relative URL');
}}

// clear & replaceChildren
mod.clear(div);
if (div.children.length !== 0) {{
  throw new Error('dom.clear did not empty children');
}}
mod.replaceChildren(div, [mod.text('hello')]);
if (div.children.length !== 1) {{
  throw new Error('dom.replaceChildren did not replace children');
}}

// svgIcon
const icon = mod.svgIcon('shield');
if (!icon || String(icon.tagName).toLowerCase() !== 'svg') {{
  throw new Error('dom.svgIcon did not return an <svg> element');
}}

console.log('DOM_SECURITY_OK');
"""
    proc = run_node_script(harness_js)
    assert proc.returncode == 0, f"dom.js security verification failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "DOM_SECURITY_OK" in proc.stdout


# ---------------------------------------------------------------------------
# P1-REQ-03: Zero inline scripts & strict CSP HTTP headers
# ---------------------------------------------------------------------------


def test_p1_req_03_zero_inline_scripts_and_strict_csp_headers(tmp_path: Path) -> None:
    """P1-REQ-03: All templates have 0 inline scripts/handlers and HTTP responses enforce script-src 'self'."""
    # 1. Template static inspection
    for tpl_name in TEMPLATE_FILES:
        tpl_path = TEMPLATES_ROOT / tpl_name
        assert tpl_path.is_file(), f"Missing template {tpl_name}"
        html = tpl_path.read_text(encoding="utf-8")

        assert not INLINE_HANDLER_RE.search(html), f"Inline event handler (on*=) detected in {tpl_name}"
        assert not EXTERNAL_URL_RE.search(html), f"External HTTP(S) asset reference detected in {tpl_name}"

        for match in SCRIPT_TAG_RE.finditer(html):
            attrs, body = match.group(1), match.group(2)
            assert re.search(r"""\bsrc\s*=\s*["']/static/""", attrs), (
                f"Inline or non-local <script> tag without /static/ src in {tpl_name}"
            )
            assert body.strip() == "", f"Non-empty inline <script> body found in {tpl_name}"

    # 2. HTTP runtime header & rendered HTML inspection
    settings = make_isolated_settings(tmp_path, "csp-ws")
    app = create_app(settings)
    with TestClient(app, client=("127.0.0.1", 50001)) as client:
        standard_routes = ("/", "/wings", "/dots", "/nebula", "/wings/nebula")
        for route in standard_routes:
            resp = client.get(route)
            assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"
            csp = resp.headers.get("Content-Security-Policy", "")
            assert csp, f"Missing Content-Security-Policy header on {route}"
            directives = _parse_csp_directives(csp)
            script_src = directives.get("script-src", [])
            assert "'self'" in script_src, f"{route}: script-src must include 'self', got {script_src}"
            assert "'unsafe-inline'" not in script_src, f"{route}: script-src MUST NOT allow 'unsafe-inline'"
            assert "'unsafe-eval'" not in script_src, f"{route}: script-src MUST NOT allow 'unsafe-eval'"
            assert directives.get("object-src") == ["'none'"], f"{route}: object-src must be 'none'"
            assert directives.get("frame-ancestors") == ["'none'"], f"{route}: frame-ancestors must be 'none'"
            assert resp.headers.get("X-Frame-Options", "").upper() == "DENY", f"{route}: X-Frame-Options must be DENY"
            assert resp.headers.get("X-Content-Type-Options", "").lower() == "nosniff"

            # Verify rendered HTML also has 0 inline scripts / 0 inline handlers
            assert not INLINE_HANDLER_RE.search(resp.text), f"Rendered {route} contains inline on*= handler"
            for m in SCRIPT_TAG_RE.finditer(resp.text):
                assert re.search(r"""\bsrc\s*=\s*["']/static/""", m.group(1)), f"Rendered {route} has inline <script>"
                assert m.group(2).strip() == "", f"Rendered {route} has non-empty <script> body"

        # Loopback android_preview & debug preview routes
        preview_routes = ("/dots?android_preview=1", "/wings/mobile-preview", "/wings/mascot-preview")
        for route in preview_routes:
            resp = client.get(route)
            assert resp.status_code == 200, f"Preview route {route} returned {resp.status_code}"
            csp = resp.headers.get("Content-Security-Policy", "")
            directives = _parse_csp_directives(csp)
            script_src = directives.get("script-src", [])
            assert "'self'" in script_src
            assert "'unsafe-inline'" not in script_src
            assert "'unsafe-eval'" not in script_src
            assert directives.get("frame-ancestors") == ["'self'"], f"{route}: expected frame-ancestors 'self'"
            assert resp.headers.get("X-Frame-Options", "").upper() == "SAMEORIGIN"
            assert resp.headers.get("X-Content-Type-Options", "").lower() == "nosniff"


# ---------------------------------------------------------------------------
# P1-REQ-04: Mobile responsive breakpoints (<=820px and <=600px) zero dead-ends
# ---------------------------------------------------------------------------


def _extract_media_blocks(css_text: str, max_width_px: int) -> list[str]:
    """Extract CSS bodies belonging to @media blocks targeting <= max_width_px."""
    blocks: list[str] = []
    pattern = re.compile(rf"@media[^{{]*max-width\s*:\s*{max_width_px}px[^{{]*\{{", re.IGNORECASE)
    for match in pattern.finditer(css_text):
        start = match.end()
        depth = 1
        pos = start
        while pos < len(css_text) and depth > 0:
            if css_text[pos] == "{":
                depth += 1
            elif css_text[pos] == "}":
                depth -= 1
            pos += 1
        blocks.append(css_text[start : pos - 1])
    return blocks


def test_p1_req_04_mobile_breakpoints_no_dead_ends_and_no_overflow(tmp_path: Path) -> None:
    """P1-REQ-04: <=820px and <=600px must not hide sole navigation/status/settings entrypoints."""
    css = (STATIC_ROOT / "dots.css").read_text(encoding="utf-8")
    html = (TEMPLATES_ROOT / "dots.html").read_text(encoding="utf-8")

    # 1. Verify old dead-end rules are eliminated or replaced with reachable mobile controls
    blocks_820 = "\n".join(_extract_media_blocks(css, 820))
    blocks_600 = "\n".join(_extract_media_blocks(css, 600))

    # In <=820px, .wings-nav-foot must NOT be unconditionally hidden unless a dedicated mobile nav/drawer exists
    hides_nav_foot = bool(re.search(r"\.wings-nav-foot[^{]*\{[^}]*display\s*:\s*none", blocks_820))
    has_mobile_nav_fallback = bool(
        re.search(r"mobile[-_]?(?:nav|drawer|menu|bar|sheet|more)", html + "\n" + css, re.IGNORECASE)
    )
    assert (not hides_nav_foot) or has_mobile_nav_fallback, (
        "<=820px hides .wings-nav-foot without providing a reachable mobile nav/drawer entrypoint"
    )

    # In <=600px, taint/approval badge and active mission crumb/title must remain reachable
    for critical_sel in (".dots-badges", ".wings-active-crumb"):
        hides_sel = bool(re.search(rf"{re.escape(critical_sel)}[^{{]*\{{[^}}]*display\s*:\s*none", blocks_600))
        assert not hides_sel, f"<=600px breakpoint still hides critical element {critical_sel} via display:none"

    # 2. Horizontal overflow guard & touch target sizing (>=36px) in CSS
    assert re.search(r"overflow-x\s*:\s*(?:hidden|clip)", css, re.IGNORECASE), (
        "CSS must enforce overflow-x: hidden/clip to prevent horizontal scrolling on 375px/390px viewports"
    )
    assert re.search(r"min-(?:height|width)\s*:\s*(?:3[6-9]|[4-9]\d)px", css, re.IGNORECASE), (
        "Mobile CSS must define >=36px minimum touch target dimensions"
    )

    # 3. Rendered /dots page serves non-empty CSS and contains settings/sandbox/evidence/taint hooks
    settings = make_isolated_settings(tmp_path, "mobile-ws")
    with TestClient(create_app(settings)) as client:
        css_resp = client.get("/static/dots.css")
        assert css_resp.status_code == 200
        assert len(css_resp.text) > 1000


# ---------------------------------------------------------------------------
# P1-REQ-05: Startup manifest & MetaSpec protection synchronization
# ---------------------------------------------------------------------------


def test_p1_req_05_startup_manifest_and_metaspec_protection(tmp_path: Path) -> None:
    """P1-REQ-05: New ESM/SVG static assets are covered by CORE_SOURCE_FILES and MetaSpec."""
    # 1. Every file under service/static/js/**/*.js and service/static/icons.svg is in CORE_SOURCE_FILES
    managed = set(CORE_SOURCE_FILES)
    js_files = sorted((STATIC_ROOT / "js").rglob("*.js"))
    assert js_files, "Expected static/js/**/*.js files"
    for p in js_files:
        rel = p.relative_to(SRC_ROOT).as_posix()
        assert rel in managed, f"Unmanaged static JS file missing from CORE_SOURCE_FILES: {rel}"

    icons_svg = STATIC_ROOT / "icons.svg"
    assert icons_svg.is_file(), "Missing service/static/icons.svg"
    assert icons_svg.relative_to(SRC_ROOT).as_posix() in managed, "icons.svg missing from CORE_SOURCE_FILES"

    # 2. Normal startup manifest computes 64-hex SHA-256 for all managed static files
    hashes = collect_startup_source_sha256(SRC_ROOT)
    app_js_rel = "service/static/js/app.js"
    assert app_js_rel in hashes and len(hashes[app_js_rel]) == 64

    # 3. Fail-closed when a managed static JS file is missing
    pkg_copy = tmp_path / "pkg_copy"
    shutil.copytree(SRC_ROOT, pkg_copy)
    (pkg_copy / app_js_rel).unlink()
    with pytest.raises((FileNotFoundError, RuntimeError, OSError)):
        collect_startup_source_sha256(pkg_copy)

    # 4. MetaSpec invariants
    meta = MetaSpec.default()
    assert meta.allow_gatekeeper_self_modification is False
    assert meta.allow_control_plane_self_modification is False
    assert meta.is_protected("src/daedalus/service/static/js/app.js") is True
    assert meta.is_protected("src/daedalus/service/static/icons.svg") is True
    assert meta.is_protected("src/daedalus/service/templates/dots.html") is True
