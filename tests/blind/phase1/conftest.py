"""Self-contained fixtures and independent oracles for Phase 1 blind tests.

All helpers in this module are constructed strictly from the frozen public
specification (P1-REQ-01..32) and Python standard library primitives.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import threading
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from daedalus.config import ServiceSettings, Settings, WorkspaceSettings, load_settings
from daedalus.model.base import Completion, Message, ModelClient

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "src" / "daedalus"
SERVICE_ROOT = SRC_ROOT / "service"
STATIC_ROOT = SERVICE_ROOT / "static"
TEMPLATES_ROOT = SERVICE_ROOT / "templates"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def snapshot_tree_hashes(root: Path, subdirs: Sequence[str] = ("sources", "drafts")) -> dict[str, str]:
    """Capture deterministic relative-path -> SHA-256 map for verifying zero side effects."""
    out: dict[str, str] = {}
    for sub in subdirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file():
                out[p.relative_to(root).as_posix()] = sha256_file(p)
    return out


def make_isolated_settings(tmp_path: Path, name: str = "ws", *, auth_required: bool = False) -> Settings:
    ws = tmp_path / name
    ws.mkdir(parents=True, exist_ok=True)
    base = load_settings(None, workspace_root=str(ws))
    return Settings(
        workspace=WorkspaceSettings(root=str(ws)),
        quota=base.quota,
        execution=base.execution,
        policy=base.policy,
        identity=base.identity,
        service=ServiceSettings(host="127.0.0.1", port=0, auth_required=auth_required),
        providers=base.providers,
        default_role=base.default_role,
    )


def run_node_script(code: str, *, cwd: Path | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node runtime is required for frontend module black-box verification")
    return subprocess.run(
        [node, "--input-type=module", "-e", code],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class BlindScriptedModel(ModelClient):
    """Independent deterministic ModelClient for black-box engine and red-team tests."""

    name = "blind-scripted"

    def __init__(
        self,
        responses: Sequence[dict[str, Any] | str | Exception | Completion],
        *,
        model: str = "blind-model-v1",
        prompt_tokens: int = 80,
        completion_tokens: int = 40,
        default_response: dict[str, Any] | None = None,
    ) -> None:
        self._queue: list[Any] = list(responses)
        self.model = model
        self._pt = prompt_tokens
        self._ct = completion_tokens
        self._default = default_response
        self.recorded_calls: list[list[Message]] = []
        self.call_count = 0

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        del temperature, max_tokens, response_format_json
        self.call_count += 1
        self.recorded_calls.append(list(messages))
        if self._queue:
            item = self._queue.pop(0)
        elif self._default is not None:
            item = self._default
        else:
            item = {"action": "final", "thought": "done", "answer": "completed"}
        if isinstance(item, Exception):
            raise item
        if isinstance(item, Completion):
            return item
        text = item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)
        return Completion(
            text=text,
            model=self.model,
            prompt_tokens=self._pt,
            completion_tokens=self._ct,
        )


# ---------------------------------------------------------------------------
# Stdlib multi-format generators (C05 / C06 / C07 independent oracles)
# ---------------------------------------------------------------------------


def build_minimal_docx(sections: Sequence[tuple[str, str]]) -> bytes:
    """Build a standards-compliant .docx archive with Heading1 sections and paragraphs."""
    body_parts: list[str] = []
    for heading, para in sections:
        if heading:
            body_parts.append(
                "<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr>"
                f"<w:r><w:t>{xml_escape(heading)}</w:t></w:r></w:p>"
            )
        if para:
            body_parts.append(f"<w:p><w:r><w:t>{xml_escape(para)}</w:t></w:r></w:p>")
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body_parts)}</w:body></w:document>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def build_minimal_xlsx(sheets: Sequence[tuple[str, Sequence[Sequence[str]]]]) -> bytes:
    """Build a standards-compliant .xlsx archive with shared strings and named sheets."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _intern(val: str) -> int:
        if val not in ss_index:
            ss_index[val] = len(shared_strings)
            shared_strings.append(val)
        return ss_index[val]

    sheet_entries: list[str] = []
    rel_entries: list[str] = []
    ct_entries: list[str] = []
    sheet_xmls: dict[str, str] = {}

    for idx, (sheet_name, rows) in enumerate(sheets, start=1):
        sheet_entries.append(f'<sheet name="{xml_escape(sheet_name)}" sheetId="{idx}" r:id="rId{idx}"/>')
        rel_entries.append(
            f'<Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )
        ct_entries.append(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        row_parts: list[str] = []
        for r_idx, row in enumerate(rows, start=1):
            cell_parts: list[str] = []
            for c_idx, val in enumerate(row):
                col = chr(ord("A") + c_idx)
                si = _intern(str(val))
                cell_parts.append(f'<c r="{col}{r_idx}" t="s"><v>{si}</v></c>')
            row_parts.append(f'<row r="{r_idx}">{"".join(cell_parts)}</row>')
        sheet_xmls[f"xl/worksheets/sheet{idx}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{''.join(row_parts)}</sheetData></worksheet>"
        )

    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">'
        + "".join(f"<si><t>{xml_escape(s)}</t></si>" for s in shared_strings)
        + "</sst>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{''.join(sheet_entries)}</sheets></workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(rel_entries)
        + '<Relationship Id="rId99" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" '
        'Target="sharedStrings.xml"/>'
        "</Relationships>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/sharedStrings.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        + "".join(ct_entries)
        + "</Types>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        for path, xml_body in sheet_xmls.items():
            zf.writestr(path, xml_body)
    return buf.getvalue()


def build_minimal_pptx(slides: Sequence[tuple[str, str]]) -> bytes:
    """Build a standards-compliant .pptx archive with ordered slides."""
    buf = io.BytesIO()
    content_types = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
    ]
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx, (title, body) in enumerate(slides, start=1):
            content_types.append(
                f'<Override PartName="/ppt/slides/slide{idx}.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            )
            slide_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                f"<p:sp><p:txBody><a:p><a:r><a:t>{xml_escape(title)}</a:t></a:r></a:p></p:txBody></p:sp>"
                f"<p:sp><p:txBody><a:p><a:r><a:t>{xml_escape(body)}</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>"
            )
            zf.writestr(f"ppt/slides/slide{idx}.xml", slide_xml)
        content_types.append("</Types>")
        zf.writestr("[Content_Types].xml", "".join(content_types))
    return buf.getvalue()


def build_sample_eml(subject: str, sender: str, recipient: str, body: str) -> bytes:
    raw = (
        f"From: {sender}\r\n"
        f"To: {recipient}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Wed, 23 Dec 2026 09:30:00 +0800\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    )
    return raw.encode("utf-8")


def build_sample_srt(cues: Sequence[tuple[str, str, str]]) -> str:
    blocks: list[str] = []
    for idx, (start, end, text) in enumerate(cues, start=1):
        blocks.append(f"{idx}\n{start} --> {end}\n{text}\n")
    return "\n".join(blocks)


# ---------------------------------------------------------------------------
# Local loopback HTTP server fixture helper (C03 Failover / C06 web_fetch)
# ---------------------------------------------------------------------------


@dataclass
class ScriptedHttpResponse:
    status: int = 200
    body: bytes = b"{}"
    headers: dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})


class LoopbackHttpServer:
    """Thread-safe loopback HTTP server for fault-injection and clean-HTML tests."""

    def __init__(self, handler_fn: Callable[[str, str, dict[str, str], bytes], ScriptedHttpResponse]) -> None:
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> LoopbackHttpServer:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                hdrs = {k: v for k, v in self.headers.items()}
                parent.requests.append({"method": method, "path": self.path, "headers": hdrs, "body": body})
                resp = parent._handler_fn(method, self.path, hdrs, body)
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp.body)))
                self.end_headers()
                self.wfile.write(resp.body)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def pid_is_alive(pid: int) -> bool:
    """Return True if a local OS process PID is alive (not exited or reaped)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Check zombie state on Unix where os.kill(pid, 0) still succeeds on unreaped zombies.
    res = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False)
    stat = res.stdout.strip()
    return bool(stat) and not stat.startswith("Z")
