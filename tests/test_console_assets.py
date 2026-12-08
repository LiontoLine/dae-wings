"""Static wiring, offline integrity, and zero-legacy checks for the standalone Dae-Wings UI."""

from __future__ import annotations

import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

SERVICE = Path(__file__).resolve().parent.parent / "src" / "daedalus" / "service"
STATIC = SERVICE / "static"
TEMPLATES = SERVICE / "templates"
DOTS_HTML = TEMPLATES / "dots.html"
DOTS_JS = STATIC / "dots.js"
DOTS_CSS = STATIC / "dots.css"
NEBULA_HTML = TEMPLATES / "nebula.html"
NEBULA_JS = STATIC / "nebula.js"
NEBULA_CSS = STATIC / "nebula.css"
WINGS_MD_JS = STATIC / "wings-md.js"
WINGS_ICON = STATIC / "wings-icon.svg"

_GET_BY_ID = re.compile(r'getElementById\("([A-Za-z0-9_-]+)"\)')
_HTML_ID = re.compile(r'id="([A-Za-z0-9_-]+)"')
_API_CALL = re.compile(r'api\(\s*"([^"]+)"')
_STATIC_REF = re.compile(r'["\'](/static/[^"\'?#]+)')


def _normalise(path: str) -> str:
    path = path.split("?", 1)[0]
    path = re.sub(r"\{[^}]*\}", "{}", path)
    return path.rstrip("/") or "/"


def test_legacy_daedalus_frontend_is_fully_retired() -> None:
    """Old Daedalus templates, console.js/css, and diff2html must stay removed."""
    retired = (
        TEMPLATES / "base.html",
        TEMPLATES / "workflow.html",
        TEMPLATES / "board.html",
        TEMPLATES / "operations.html",
        TEMPLATES / "escalations.html",
        TEMPLATES / "_model_settings.html",
        TEMPLATES / "_service_control.html",
        STATIC / "console.js",
        STATIC / "console.css",
        STATIC / "vendor" / "diff2html.min.js",
        STATIC / "vendor" / "diff2html.min.css",
    )
    present = [str(p.relative_to(SERVICE)) for p in retired if p.exists()]
    assert not present, f"retired legacy frontend files still exist: {present}"


def test_every_dom_id_queried_by_dots_js_exists_in_dots_html() -> None:
    """Every `getElementById` call in dots.js must match an id rendered by dots.html."""
    html = DOTS_HTML.read_text(encoding="utf-8")
    script = DOTS_JS.read_text(encoding="utf-8")
    queried = set(_GET_BY_ID.findall(script))
    assert queried, "dots.js should query DOM elements"
    available = set(_HTML_ID.findall(html)) | set(_HTML_ID.findall(script))
    missing = sorted(queried - available)
    assert not missing, f"dots.js queries missing DOM ids: {missing}"


def test_dots_html_has_unique_ids_zero_cdn_and_no_daedalus_branding() -> None:
    """Standalone Dae-Wings HTML has unique IDs, valid title, zero CDN, and zero legacy copy."""
    html = DOTS_HTML.read_text(encoding="utf-8")
    assert "<title>Dae-Wings</title>" in html
    assert "Daedalus" not in html
    assert "cdn.jsdelivr.net" not in html
    assert "unpkg.com" not in html
    assert "https://fonts." not in html

    class _Structure(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: list[str] = []
            self.in_title = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            assert not self.in_title, "markup must not be injected into <title>"
            self.in_title = tag == "title"
            self.ids.extend(v for k, v in attrs if k == "id" and v is not None)

        def handle_endtag(self, tag: str) -> None:
            if tag == "title":
                self.in_title = False

    parser = _Structure()
    parser.feed(html)
    duplicates = sorted({i for i in parser.ids if parser.ids.count(i) > 1})
    assert not duplicates, f"duplicate HTML ids in dots.html: {duplicates}"


def test_every_static_reference_exists_on_disk() -> None:
    """Every `/static/...` URL referenced in Wings/Nebula HTML & CSS must exist locally."""
    refs = set(_STATIC_REF.findall(DOTS_HTML.read_text(encoding="utf-8")))
    refs |= set(_STATIC_REF.findall(DOTS_CSS.read_text(encoding="utf-8")))
    refs |= set(_STATIC_REF.findall(NEBULA_HTML.read_text(encoding="utf-8")))
    refs |= set(_STATIC_REF.findall(NEBULA_CSS.read_text(encoding="utf-8")))
    assert refs
    missing = [ref for ref in sorted(refs) if not (STATIC / ref.removeprefix("/static/")).is_file()]
    assert not missing, f"missing referenced static assets: {missing}"


def test_nebula_html_dom_ids_zero_cdn_and_api_routes(tmp_path: Path) -> None:
    """Nebula HTML/JS maintains valid unique IDs, zero CDN, and registered API paths."""
    from fastapi.testclient import TestClient

    from daedalus.config import Settings, WorkspaceSettings
    from daedalus.service.app import create_app

    html = NEBULA_HTML.read_text(encoding="utf-8")
    script = NEBULA_JS.read_text(encoding="utf-8")
    assert "Daedalus" not in html
    assert "cdn.jsdelivr.net" not in html
    assert "unpkg.com" not in html
    assert "https://fonts." not in html

    queried = set(_GET_BY_ID.findall(script))
    assert queried, "nebula.js should query DOM elements"
    available = set(_HTML_ID.findall(html)) | set(_HTML_ID.findall(script))
    missing = sorted(queried - available)
    assert not missing, f"nebula.js queries missing DOM ids: {missing}"

    with TestClient(
        create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "nebula-routes"))))
    ) as client:
        routes = {_normalise(p) for p in client.get("/openapi.json").json()["paths"]}
        resp = client.get("/wings/nebula")
        assert resp.status_code == 200

    calls = {
        _normalise(path)
        for path in _API_CALL.findall(script)
        if path.startswith("/api")
    }
    assert calls
    unmatched = sorted(
        call
        for call in calls
        if call not in routes and not any(r.startswith(call + "/") for r in routes)
    )
    assert not unmatched, f"nebula.js calls unregistered API paths: {unmatched}"


def test_every_api_literal_in_dots_js_matches_registered_routes(tmp_path: Path) -> None:
    """Static API literals called by dots.js must correspond to registered FastAPI routes."""
    from fastapi.testclient import TestClient

    from daedalus.config import Settings, WorkspaceSettings
    from daedalus.service.app import create_app

    with TestClient(
        create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "route-check"))))
    ) as client:
        routes = {_normalise(p) for p in client.get("/openapi.json").json()["paths"]}

    calls = {
        _normalise(path)
        for path in _API_CALL.findall(DOTS_JS.read_text(encoding="utf-8"))
        if path.startswith("/api")
    }
    assert calls
    # Prefix literals like "/api/dots/missions/" are concatenated with dynamic ids at runtime.
    unmatched = sorted(
        call
        for call in calls
        if call not in routes and not any(r.startswith(call + "/") for r in routes)
    )
    assert not unmatched, f"dots.js calls unregistered API paths: {unmatched}"


def test_vendored_manifest_digests_match_disk() -> None:
    """Every vendored asset in static/vendor/MANIFEST.json matches its pinned SHA-256 digest."""
    vendor_dir = STATIC / "vendor"
    manifest = json.loads((vendor_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    assets = manifest.get("assets", [])
    assert assets, "vendor manifest must list bundled offline font"
    for entry in assets:
        target = vendor_dir / entry["file"]
        assert target.is_file(), f"missing vendored asset {entry['file']}"
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == entry["sha256"], f"digest mismatch for {entry['file']}"


def test_wings_owlet_mascot_asset_and_stage_markup() -> None:
    """Bundled 3D owlet mascot PNG is lightweight RGBA with transparent corners and wired in dots.html."""
    import struct
    import zlib

    owlet = STATIC / "wings-owlet.png"
    assert owlet.is_file(), "wings-owlet.png missing"
    raw = owlet.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n")
    assert 10_000 < len(raw) < 400_000

    # Parse IHDR + IDAT via stdlib only (no PIL runtime dependency in .venv)
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    while pos < len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        if ctype == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[:10])
        elif ctype == b"IDAT":
            idat_chunks.append(data)
        elif ctype == b"IEND":
            break
        pos += 12 + length

    assert (width, height) == (512, 512)
    assert bit_depth == 8 and color_type == 6, "owlet PNG must be 8-bit RGBA"
    decompressed = zlib.decompress(b"".join(idat_chunks))
    # First scanline: filter_type=0 means pixel (0,0) RGBA alpha is at byte index 4
    filter_type = decompressed[0]
    if filter_type == 0:
        assert decompressed[4] == 0, "top-left corner pixel must be transparent"

    html = DOTS_HTML.read_text(encoding="utf-8")
    for marker in (
        'id="wings-mascot-stage"',
        'id="wings-mascot-bubble" role="status" aria-live="polite" hidden',
        'data-mascot-close',
        'id="wings-mascot-btn"',
        'id="wings-mascot-cta"',
        "/static/wings-owlet.png?v=wings-p6-4",
    ):
        assert marker in html, f"dots.html missing mascot marker: {marker}"
